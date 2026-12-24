use serde::{Deserialize, Serialize};

use crate::crypto::{hash_bytes, Hash256, Keypair, PublicKeyBytes, SignatureBytes};

/// Compact 4-byte account identifier assigned on registration so LoRa
/// transactions don't repeat 897-byte Falcon-512 public keys on every spend.
pub type AccountId = u32;

/// Base currency unit: 1.000000 LEX = 1_000_000 micro-LEX.
pub type Amount = u64;
pub const LEX_UNIT: Amount = 1_000_000;

/// Fractional share unit: 1.000000 share = 1_000_000 micro-shares.
pub type ShareUnits = u64;
pub const SHARE_UNIT: ShareUnits = 1_000_000;

pub fn format_lex(amount: Amount) -> String {
    format!("{}.{:06} LEX", amount / LEX_UNIT, amount % LEX_UNIT)
}

pub fn format_shares(shares: ShareUnits) -> String {
    format!("{}.{:06}", shares / SHARE_UNIT, shares % SHARE_UNIT)
}

/// Capped, one-time-use delegated spend authorization that can be written
/// to a USB drive or NFC tag.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VoucherAuthorization {
    pub issuer: AccountId,
    pub delegate_pubkey: PublicKeyBytes,
    pub max_amount: Amount,
    pub nonce: u64,
    pub expiry_height: u64,
}

impl VoucherAuthorization {
    pub fn signing_bytes(&self) -> Vec<u8> {
        bincode::serialize(self).expect("voucher auth serialization is infallible")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedVoucher {
    pub auth: VoucherAuthorization,
    pub issuer_sig: SignatureBytes,
}

impl SignedVoucher {
    pub fn create(
        issuer: AccountId,
        issuer_kp: &Keypair,
        delegate_pubkey: PublicKeyBytes,
        max_amount: Amount,
        nonce: u64,
        expiry_height: u64,
    ) -> Self {
        let auth = VoucherAuthorization {
            issuer,
            delegate_pubkey,
            max_amount,
            nonce,
            expiry_height,
        };
        let issuer_sig = issuer_kp.sign(&auth.signing_bytes());
        Self { auth, issuer_sig }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        bincode::serialize(self).expect("signed voucher serialization is infallible")
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, bincode::Error> {
        bincode::deserialize(bytes)
    }
}

/// Portable file format for writing a one-time capped payment voucher
/// (authorization + ephemeral delegate key) to a USB drive or NFC tag.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UsbNfcVoucherFile {
    pub voucher: SignedVoucher,
    pub delegate_secret_key: Vec<u8>,
}

impl UsbNfcVoucherFile {
    pub fn to_bytes(&self) -> Vec<u8> {
        bincode::serialize(self).expect("voucher file serialization is infallible")
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, bincode::Error> {
        bincode::deserialize(bytes)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum TxPayload {
    /// Registers a Falcon-512 public key and assigns a compact 4-byte AccountId.
    RegisterAccount { pubkey: PublicKeyBytes },

    /// Standard LEX transfer.
    Transfer { to: AccountId, amount: Amount },

    /// Standardized credit request; competing lender bots evaluate the borrower's
    /// on-chain CreditHistory and bid via LoanFund.
    LoanRequest {
        principal: Amount,
        max_interest_bps: u32,
        duration_blocks: u64,
        contract_id: Option<u64>,
    },

    /// Lender funds an open LoanRequest at an interest rate <= max_interest_bps.
    LoanFund { loan_id: u64, interest_bps: u32 },

    /// Borrower repays principal + interest directly to the current bondholder.
    LoanRepay { loan_id: u64, amount: Amount },

    /// Marks an overdue active loan as defaulted on the borrower's permanent record.
    LoanMarkDefault { loan_id: u64 },

    /// Transfers the creditor position of an active loan (turns a loan into a tradable bond).
    TransferBond { loan_id: u64, new_holder: AccountId },

    /// Issues natively divisible fractional equity shares.
    IssueEquity {
        symbol: String,
        total_shares: ShareUnits,
    },

    /// Transfers arbitrary fractional shares directly between self-custodied accounts.
    TransferEquity {
        asset_id: u64,
        to: AccountId,
        shares: ShareUnits,
    },

    /// Deposits LEX dividends into an equity asset's O(1) pro-rata accumulator.
    DepositDividend { asset_id: u64, amount: Amount },

    /// Pull-based pro-rata dividend claim for fractional shareholders.
    ClaimDividend { asset_id: u64 },

    /// Redeems a capped, one-time-use USB/NFC spend voucher for `actual_amount + fee <= max_amount`.
    /// Signed by the voucher's ephemeral delegate key; unspent change stays in issuer's wallet.
    SpendVoucher {
        voucher: SignedVoucher,
        actual_amount: Amount,
        recipient: AccountId,
    },

    /// Cryptographic fraud proof for offline voucher double-spending: submits two distinct
    /// delegate-signed `SpendVoucher` transactions sharing the same `(issuer, nonce)`,
    /// permanently recording a fraud strike on the issuer's on-chain credit history.
    ReportVoucherDoubleSpend {
        tx_a: Box<Transaction>,
        tx_b: Box<Transaction>,
    },

    /// Postage-paid certified mail: anchors the hash of a Lean-formalized contract
    /// (plus its template ID and parameter hash) on-chain.
    ContractOffer {
        recipient: AccountId,
        template_id: String,
        params_hash: Hash256,
        doc_hash: Hash256,
    },

    /// Recipient countersigns an anchored Lean contract offer, making it bilaterally binding.
    ContractCountersign { contract_id: u64 },
}

#[derive(Serialize)]
struct UnsignedTx<'a> {
    sender: AccountId,
    nonce: u64,
    fee: Amount,
    payload: &'a TxPayload,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Transaction {
    /// 0 for RegisterAccount and SpendVoucher (verified via embedded public key).
    pub sender: AccountId,
    pub nonce: u64,
    /// Transaction fee / contract "postage" paid to block miner.
    pub fee: Amount,
    pub payload: TxPayload,
    pub signature: SignatureBytes,
}

impl Transaction {
    pub fn sign_new(
        sender: AccountId,
        nonce: u64,
        fee: Amount,
        payload: TxPayload,
        signer: &Keypair,
    ) -> Self {
        let unsigned = UnsignedTx {
            sender,
            nonce,
            fee,
            payload: &payload,
        };
        let bytes = bincode::serialize(&unsigned).expect("unsigned tx serialization is infallible");
        let signature = signer.sign(&bytes);
        Self {
            sender,
            nonce,
            fee,
            payload,
            signature,
        }
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let unsigned = UnsignedTx {
            sender: self.sender,
            nonce: self.nonce,
            fee: self.fee,
            payload: &self.payload,
        };
        bincode::serialize(&unsigned).expect("unsigned tx serialization is infallible")
    }

    pub fn to_wire_bytes(&self) -> Vec<u8> {
        bincode::serialize(self).expect("tx wire serialization is infallible")
    }

    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, bincode::Error> {
        bincode::deserialize(bytes)
    }

    pub fn tx_hash(&self) -> Hash256 {
        hash_bytes(&self.to_wire_bytes())
    }
}
