use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::crypto::{hash_bytes, Hash256};
use crate::state::{LedgerState, StateError, TxOutcome};
use crate::tx::{AccountId, Amount, Transaction, LEX_UNIT};

/// Perpetual tail-emission block reward (10.000000 LEX per block forever,
/// Monero-style, so miner incentives and 51%-attack resistance never decay).
pub const TAIL_EMISSION_REWARD: Amount = 10 * LEX_UNIT;

#[derive(Debug, Error)]
pub enum BlockError {
    #[error("unexpected block height: expected {expected}, got {got}")]
    InvalidHeight { expected: u64, got: u64 },
    #[error("previous block hash mismatch")]
    PrevHashMismatch,
    #[error("block difficulty {got} is below network minimum {min}")]
    InsufficientDifficulty { min: u8, got: u8 },
    #[error("block header fails BLAKE3 proof-of-work check")]
    InvalidProofOfWork,
    #[error("transaction root mismatch")]
    TxRootMismatch,
    #[error("state root mismatch after replaying block transactions")]
    StateRootMismatch,
    #[error("invalid transaction in block: {0}")]
    InvalidTransaction(#[from] StateError),
}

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

    /// Independently validates a block received from a peer (height, prev_hash,
    /// BLAKE3 PoW, tx_root, every Falcon-512 tx, tail-emission reward, and state_root)
    /// and commits it atomically only if all checks pass.
    pub fn validate_and_apply_block(&mut self, block: &Block) -> Result<Vec<TxOutcome>, BlockError> {
        let expected_height = self.height() + 1;
        if block.header.height != expected_height {
            return Err(BlockError::InvalidHeight {
                expected: expected_height,
                got: block.header.height,
            });
        }
        if block.header.prev_hash != self.tip_hash() {
            return Err(BlockError::PrevHashMismatch);
        }
        if block.header.difficulty_bits < self.difficulty_bits {
            return Err(BlockError::InsufficientDifficulty {
                min: self.difficulty_bits,
                got: block.header.difficulty_bits,
            });
        }
        if !block.header.meets_difficulty() {
            return Err(BlockError::InvalidProofOfWork);
        }
        if compute_tx_root(&block.transactions) != block.header.tx_root {
            return Err(BlockError::TxRootMismatch);
        }

        // Replay transactions on a scratch clone so invalid blocks never mutate local state.
        let mut candidate = self.state.clone();
        let mut outcomes = Vec::with_capacity(block.transactions.len());
        let mut total_fees: Amount = 0;

        for tx in &block.transactions {
            let outcome = candidate.apply_transaction(tx, block.header.height)?;
            total_fees = total_fees.saturating_add(tx.fee);
            outcomes.push(outcome);
        }

        let mut emitted = 0u64;
        if block.header.miner != 0 && candidate.accounts.contains_key(&block.header.miner) {
            candidate.credit_balance(
                block.header.miner,
                TAIL_EMISSION_REWARD.saturating_add(total_fees),
            )?;
            emitted = TAIL_EMISSION_REWARD;
        }

        if candidate.state_root() != block.header.state_root {
            return Err(BlockError::StateRootMismatch);
        }

        self.state = candidate;
        self.total_emitted = self.total_emitted.saturating_add(emitted);
        self.blocks.push(block.clone());
        Ok(outcomes)
    }

    /// Applies a contiguous slice of blocks received from a peer during chain sync.
    pub fn sync_blocks(&mut self, blocks: &[Block]) -> Result<usize, BlockError> {
        let mut applied = 0usize;
        for block in blocks {
            if block.header.height <= self.height() {
                continue;
            }
            self.validate_and_apply_block(block)?;
            applied += 1;
        }
        Ok(applied)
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

        let mut candidate = self.state.clone();
        let mut included = Vec::new();
        let mut outcomes = Vec::new();
        let mut total_fees: Amount = 0;

        for tx in pending {
            let outcome = candidate.apply_transaction(&tx, next_height)?;
            total_fees = total_fees.saturating_add(tx.fee);
            included.push(tx);
            outcomes.push(outcome);
        }

        let mut emitted = 0u64;
        if miner != 0 && candidate.accounts.contains_key(&miner) {
            candidate
                .credit_balance(miner, TAIL_EMISSION_REWARD.saturating_add(total_fees))?;
            emitted = TAIL_EMISSION_REWARD;
        }

        let tx_root = compute_tx_root(&included);
        let state_root = candidate.state_root();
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
        self.state = candidate;
        self.total_emitted = self.total_emitted.saturating_add(emitted);
        self.blocks.push(block.clone());
        Ok((block, outcomes))
    }
}

pub fn compute_tx_root(txs: &[Transaction]) -> Hash256 {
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
