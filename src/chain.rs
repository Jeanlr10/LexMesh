use serde::{Deserialize, Serialize};

use crate::crypto::{hash_bytes, Hash256};
use crate::state::{LedgerState, StateError, TxOutcome};
use crate::tx::{AccountId, Amount, Transaction, LEX_UNIT};

/// Perpetual tail-emission block reward (10.000000 LEX per block forever,
/// Monero-style, so miner incentives and 51%-attack resistance never decay).
pub const TAIL_EMISSION_REWARD: Amount = 10 * LEX_UNIT;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockHeader {
    pub height: u64,
    pub prev_hash: Hash256,
    pub tx_root: Hash256,
    pub state_root: Hash256,
    pub miner: AccountId,
    pub timestamp: u64,
    pub difficulty_bits: u8,
    pub nonce: u64,
}

impl BlockHeader {
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        bincode::serialize(self).expect("block header serialization is infallible")
    }

    pub fn hash(&self) -> Hash256 {
        hash_bytes(&self.to_wire_bytes())
    }

    pub fn meets_difficulty(&self) -> bool {
        leading_zero_bits(&self.hash()) >= self.difficulty_bits as u32
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

pub struct Blockchain {
    pub blocks: Vec<Block>,
    pub state: LedgerState,
    pub mempool: Vec<Transaction>,
    pub difficulty_bits: u8,
    pub total_emitted: Amount,
}

impl Blockchain {
    pub fn new(difficulty_bits: u8) -> Self {
        let state = LedgerState::new();
        let genesis_header = BlockHeader {
            height: 0,
            prev_hash: [0u8; 32],
            tx_root: [0u8; 32],
            state_root: state.state_root(),
            miner: 0,
            timestamp: 0,
            difficulty_bits: 0,
            nonce: 0,
        };
        Self {
            blocks: vec![Block {
                header: genesis_header,
                transactions: vec![],
            }],
            state,
            mempool: Vec::new(),
            difficulty_bits,
            total_emitted: 0,
        }
    }

    pub fn height(&self) -> u64 {
        self.blocks.last().unwrap().header.height
    }

    pub fn tip_hash(&self) -> Hash256 {
        self.blocks.last().unwrap().header.hash()
    }

    pub fn submit_tx(&mut self, tx: Transaction) {
        self.mempool.push(tx);
    }

    /// Applies all valid mempool transactions, pays perpetual tail-emission reward
    /// + fees to the miner, and solves BLAKE3 PoW.
    pub fn mine_block(
        &mut self,
        miner: AccountId,
        timestamp: u64,
    ) -> Result<(Block, Vec<TxOutcome>), StateError> {
        let next_height = self.height() + 1;
        let pending = std::mem::take(&mut self.mempool);

        let mut included = Vec::new();
        let mut outcomes = Vec::new();
        let mut total_fees: Amount = 0;

        for tx in pending {
            let outcome = self.state.apply_transaction(&tx, next_height)?;
            total_fees = total_fees.saturating_add(tx.fee);
            included.push(tx);
            outcomes.push(outcome);
        }

        // Credit perpetual tail emission + fees to miner if registered.
        if miner != 0 && self.state.accounts.contains_key(&miner) {
            self.state
                .credit_balance(miner, TAIL_EMISSION_REWARD.saturating_add(total_fees))?;
            self.total_emitted = self.total_emitted.saturating_add(TAIL_EMISSION_REWARD);
        }

        let tx_root = compute_tx_root(&included);
        let state_root = self.state.state_root();
        let mut header = BlockHeader {
            height: next_height,
            prev_hash: self.tip_hash(),
            tx_root,
            state_root,
            miner,
            timestamp,
            difficulty_bits: self.difficulty_bits,
            nonce: 0,
        };

        while !header.meets_difficulty() {
            header.nonce = header.nonce.wrapping_add(1);
        }

        let block = Block {
            header,
            transactions: included,
        };
        self.blocks.push(block.clone());
        Ok((block, outcomes))
    }
}

fn compute_tx_root(txs: &[Transaction]) -> Hash256 {
    if txs.is_empty() {
        return [0u8; 32];
    }
    let mut buf = Vec::with_capacity(txs.len() * 32);
    for tx in txs {
        buf.extend_from_slice(&tx.tx_hash());
    }
    hash_bytes(&buf)
}

fn leading_zero_bits(hash: &Hash256) -> u32 {
    let mut count = 0u32;
    for &byte in hash {
        if byte == 0 {
            count += 8;
        } else {
            count += byte.leading_zeros();
            break;
        }
    }
    count
}
