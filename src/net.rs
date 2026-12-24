use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::chain::{Block, BlockError, Blockchain};
use crate::crypto::Hash256;
use crate::lora::{fragment, reassemble, LoraFrame};
use crate::tx::Transaction;

const MAX_NET_MESSAGE_BYTES: usize = 8 * 1024 * 1024; // 8 MiB safety cap

#[derive(Debug, Error)]
pub enum NetError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("wire codec error: {0}")]
    Codec(#[from] bincode::Error),
    #[error("message exceeds maximum allowed size ({0} bytes)")]
    MessageTooLarge(usize),
    #[error("peer rejected request: {0}")]
    PeerRejected(String),
    #[error("unexpected response from peer")]
    UnexpectedResponse,
    #[error("block validation failed: {0}")]
    BlockValidation(#[from] BlockError),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum NetMessage {
    GetHeight,
    Height(u64),
    GetBlocks { from_height: u64 },
    Blocks(Vec<Block>),
    PushBlock(Block),
    BlockAccepted(u64),
    SubmitTx(Transaction),
    TxAccepted(Hash256),
    Rejected(String),
}

fn write_msg<W: Write>(stream: &mut W, msg: &NetMessage) -> Result<(), NetError> {
    let payload = bincode::serialize(msg)?;
    let len = (payload.len() as u32).to_be_bytes();
    stream.write_all(&len)?;
    stream.write_all(&payload)?;
    stream.flush()?;
    Ok(())
}

fn read_msg<R: Read>(stream: &mut R) -> Result<NetMessage, NetError> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_NET_MESSAGE_BYTES {
        return Err(NetError::MessageTooLarge(len));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf)?;
    Ok(bincode::deserialize(&buf)?)
}

/// A networked LexMesh node exposing:
/// - TCP peer sync (height queries, block download, validated block push, tx submit)
/// - LoRa-framed UDP gossip (200-byte MTU fragmented frames with CRC-16 reassembly)
pub struct PeerNode {
    pub chain: Arc<Mutex<Blockchain>>,
}

impl PeerNode {
    pub fn new(chain: Blockchain) -> Self {
        Self {
            chain: Arc::new(Mutex::new(chain)),
        }
    }

    /// Starts a background TCP peer server on `bind_addr` and returns the actual bound address.
    pub fn start_tcp_server(&self, bind_addr: &str) -> Result<SocketAddr, NetError> {
        let listener = TcpListener::bind(bind_addr)?;
        let local_addr = listener.local_addr()?;
        let chain = Arc::clone(&self.chain);

        thread::spawn(move || {
            for incoming in listener.incoming() {
                let Ok(mut stream) = incoming else { continue };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let chain = Arc::clone(&chain);
                thread::spawn(move || {
                    if let Ok(req) = read_msg(&mut stream) {
                        let resp = handle_request(&chain, req);
                        let _ = write_msg(&mut stream, &resp);
                    }
                });
            }
        });

        Ok(local_addr)
    }

    /// Starts a background UDP listener that accepts 200-byte LoRa-framed `LoraFrame`
    /// datagrams, verifies CRC-16, reassembles complete `Transaction`s, and inserts
    /// them into the node's mempool.
    pub fn start_lora_udp_receiver(&self, bind_addr: &str) -> Result<SocketAddr, NetError> {
        let socket = UdpSocket::bind(bind_addr)?;
        let local_addr = socket.local_addr()?;
        let chain = Arc::clone(&self.chain);

        thread::spawn(move || {
            let mut buf = [0u8; 512];
            let mut pending: BTreeMap<u32, Vec<LoraFrame>> = BTreeMap::new();

            while let Ok((n, _src)) = socket.recv_from(&mut buf) {
                let Ok(frame) = bincode::deserialize::<LoraFrame>(&buf[..n]) else {
                    continue;
                };
                let msg_id = frame.msg_id;
                let total = frame.total_chunks as usize;
                let entry = pending.entry(msg_id).or_default();
                if !entry.iter().any(|f| f.chunk_idx == frame.chunk_idx) {
                    entry.push(frame);
                }
                if entry.len() == total {
                    let frames = pending.remove(&msg_id).unwrap();
                    if let Ok(raw_tx) = reassemble(&frames) {
                        if let Ok(tx) = Transaction::from_wire_bytes(&raw_tx) {
                            if let Ok(mut guard) = chain.lock() {
                                guard.submit_tx(tx);
                            }
                        }
                    }
                }
            }
        });

        Ok(local_addr)
    }
}

fn handle_request(chain: &Arc<Mutex<Blockchain>>, req: NetMessage) -> NetMessage {
    let mut guard = match chain.lock() {
        Ok(g) => g,
        Err(_) => return NetMessage::Rejected("node lock poisoned".into()),
    };

    match req {
        NetMessage::GetHeight => NetMessage::Height(guard.height()),
        NetMessage::GetBlocks { from_height } => {
            let slice: Vec<Block> = guard
                .blocks
                .iter()
                .filter(|b| b.header.height >= from_height)
                .cloned()
                .collect();
            NetMessage::Blocks(slice)
        }
        NetMessage::PushBlock(block) => match guard.validate_and_apply_block(&block) {
            Ok(_) => NetMessage::BlockAccepted(block.header.height),
            Err(e) => NetMessage::Rejected(e.to_string()),
        },
        NetMessage::SubmitTx(tx) => {
            let hash = tx.tx_hash();
            guard.submit_tx(tx);
            NetMessage::TxAccepted(hash)
        }
        _ => NetMessage::Rejected("unsupported request".into()),
    }
}

/// Sends a single request over TCP to a peer node and reads its response.
fn rpc(peer: SocketAddr, req: &NetMessage) -> Result<NetMessage, NetError> {
    let mut stream = TcpStream::connect_timeout(&peer, Duration::from_secs(5))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    write_msg(&mut stream, req)?;
    read_msg(&mut stream)
}

/// Pushes a mined block to a peer; the peer independently validates PoW,
/// Falcon-512 signatures, tail emission, and state_root before accepting.
pub fn push_block_to_peer(peer: SocketAddr, block: &Block) -> Result<u64, NetError> {
    match rpc(peer, &NetMessage::PushBlock(block.clone()))? {
        NetMessage::BlockAccepted(h) => Ok(h),
        NetMessage::Rejected(reason) => Err(NetError::PeerRejected(reason)),
        _ => Err(NetError::UnexpectedResponse),
    }
}

/// Downloads and validates all missing blocks from `peer` into `chain`.
pub fn sync_from_peer(peer: SocketAddr, chain: &mut Blockchain) -> Result<usize, NetError> {
    let from_height = chain.height() + 1;
    match rpc(peer, &NetMessage::GetBlocks { from_height })? {
        NetMessage::Blocks(blocks) => Ok(chain.sync_blocks(&blocks)?),
        NetMessage::Rejected(reason) => Err(NetError::PeerRejected(reason)),
        _ => Err(NetError::UnexpectedResponse),
    }
}

/// Fragments a signed transaction into 200-byte LoRa frames (with CRC-16) and
/// transmits each frame over UDP to a peer's LoRa-UDP receiver.
pub fn send_tx_over_lora_udp(peer: SocketAddr, tx: &Transaction) -> Result<usize, NetError> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    let wire = tx.to_wire_bytes();
    let frames = fragment(&wire);
    let count = frames.len();
    for frame in frames {
        let bytes = bincode::serialize(&frame)?;
        socket.send_to(&bytes, peer)?;
    }
    Ok(count)
}
