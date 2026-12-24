use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::crypto::{hash_bytes, verify_signature, CryptoError, Hash256, PublicKeyBytes};
use crate::lean::check_template_integrity;
use crate::tx::{AccountId, Amount, ShareUnits, Transaction, TxPayload};

/// Scaling factor for O(1) fractional dividend accumulator math.
const DIVIDEND_SCALE: u128 = 1_000_000_000_000;

/// Minimum postage fee required to anchor a contract offer (anti-spam).
pub const MIN_CONTRACT_POSTAGE: Amount = 1_000; // 0.001000 LEX

#[derive(Debug, Error)]
pub enum StateError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("unknown account ID {0}")]
    UnknownAccount(AccountId),
    #[error("invalid nonce: expected {expected}, got {got}")]
    InvalidNonce { expected: u64, got: u64 },
    #[error("insufficient balance: need {needed}, have {available}")]
    InsufficientBalance { needed: Amount, available: Amount },
    #[error("invalid amount: must be greater than zero")]
    ZeroAmount,
    #[error("loan {0} not found")]
    LoanNotFound(u64),
    #[error("invalid loan state for operation")]
    InvalidLoanState,
    #[error("interest rate {offered} bps exceeds borrower max {max} bps")]
    InterestTooHigh { offered: u32, max: u32 },
    #[error("only the current bondholder can transfer this bond")]
    NotBondholder,
    #[error("loan {0} is not yet overdue (due at block {1})")]
    LoanNotOverdue(u64, u64),
    #[error("equity asset {0} not found")]
    AssetNotFound(u64),
    #[error("insufficient shares: need {needed}, have {available}")]
    InsufficientShares {
        needed: ShareUnits,
        available: ShareUnits,
    },
    #[error("voucher expired at block {expiry}, current block is {current}")]
    VoucherExpired { expiry: u64, current: u64 },
    #[error("voucher amount {actual} exceeds cap {max}")]
    VoucherExceedsCap { actual: Amount, max: Amount },
    #[error("voucher nonce {1} for issuer {0} was already spent")]
    VoucherAlreadySpent(AccountId, u64),
    #[error("contract {0} not found")]
    ContractNotFound(u64),
    #[error("only the designated recipient can countersign contract {0}")]
    NotContractRecipient(u64),
    #[error("contract {0} is already countersigned")]
    ContractAlreadyCountersigned(u64),
    #[error("contract postage too low: minimum is {MIN_CONTRACT_POSTAGE}")]
    PostageTooLow,
    #[error("borrower cannot fund their own loan (anti-wash-borrowing)")]
    SelfFundingNotAllowed,
    #[error("contract template '{0}' doc_hash does not match verified Lean 4 source")]
    TemplateHashMismatch(String),
    #[error("invalid voucher double-spend fraud proof: {0}")]
    InvalidFraudProof(&'static str),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CreditHistory {
    pub loans_repaid_on_time: u32,
    pub loans_repaid_late: u32,
    pub loans_defaulted: u32,
    pub voucher_fraud_strikes: u32,
    pub total_borrowed: Amount,
    pub total_repaid: Amount,
    /// Distinct independent lenders who funded this account (helps lender bots
    /// detect wash-borrowing / Sybil credit farming).
    pub distinct_lenders: BTreeSet<AccountId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Account {
    pub id: AccountId,
    pub pubkey: PublicKeyBytes,
    pub balance: Amount,
    pub nonce: u64,
    pub credit: CreditHistory,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoanStatus {
    Requested,
    Active,
    RepaidOnTime,
    RepaidLate,
    Defaulted,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Loan {
    pub id: u64,
    pub borrower: AccountId,
    pub original_lender: Option<AccountId>,
    /// Current owner of the creditor claim (transferable as a Bond!).
    pub bondholder: Option<AccountId>,
    pub principal: Amount,
    pub max_interest_bps: u32,
    pub interest_bps: u32,
    pub total_due: Amount,
    pub repaid: Amount,
    pub duration_blocks: u64,
    pub funded_height: Option<u64>,
    pub due_height: Option<u64>,
    pub contract_id: Option<u64>,
    pub status: LoanStatus,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EquityAsset {
    pub id: u64,
    pub symbol: String,
    pub issuer: AccountId,
    pub total_shares: ShareUnits,
    pub dividend_per_share_scaled: u128,
    pub balances: BTreeMap<AccountId, ShareUnits>,
    pub reward_debt: BTreeMap<AccountId, u128>,
    pub unclaimed_dividends: BTreeMap<AccountId, Amount>,
}

impl EquityAsset {
    fn settle_holder(&mut self, holder: AccountId) {
        let shares = *self.balances.get(&holder).unwrap_or(&0) as u128;
        let accumulated = shares.saturating_mul(self.dividend_per_share_scaled);
        let debt = *self.reward_debt.get(&holder).unwrap_or(&0);
        if accumulated > debt {
            let pending = ((accumulated - debt) / DIVIDEND_SCALE) as Amount;
            if pending > 0 {
                *self.unclaimed_dividends.entry(holder).or_insert(0) += pending;
            }
        }
        self.reward_debt.insert(holder, accumulated);
    }

    pub fn pending_dividend(&self, holder: AccountId) -> Amount {
        let shares = *self.balances.get(&holder).unwrap_or(&0) as u128;
        let accumulated = shares.saturating_mul(self.dividend_per_share_scaled);
        let debt = *self.reward_debt.get(&holder).unwrap_or(&0);
        let accrued = if accumulated > debt {
            ((accumulated - debt) / DIVIDEND_SCALE) as Amount
        } else {
            0
        };
        accrued + *self.unclaimed_dividends.get(&holder).unwrap_or(&0)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContractRecord {
    pub id: u64,
    pub proposer: AccountId,
    pub recipient: AccountId,
    pub template_id: String,
    pub params_hash: Hash256,
    pub doc_hash: Hash256,
    pub proposed_height: u64,
    pub countersigned_height: Option<u64>,
}

#[derive(Clone, Debug)]
pub enum TxOutcome {
    AccountRegistered(AccountId),
    Transferred,
    LoanRequested(u64),
    LoanFunded(u64),
    LoanRepaid { loan_id: u64, remaining: Amount },
    LoanDefaulted(u64),
    BondTransferred { loan_id: u64, new_holder: AccountId },
    EquityIssued(u64),
    EquityTransferred,
    DividendDeposited {
        paid_to_bondholders: Amount,
        paid_to_shareholders: Amount,
    },
    DividendClaimed(Amount),
    VoucherSpent { issuer: AccountId, amount: Amount },
    VoucherDoubleSpendSlashed { issuer: AccountId, nonce: u64 },
    ContractOffered(u64),
    ContractCountersigned(u64),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LedgerState {
    pub next_account_id: AccountId,
    pub next_loan_id: u64,
    pub next_asset_id: u64,
    pub next_contract_id: u64,
    pub accounts: BTreeMap<AccountId, Account>,
    pub loans: BTreeMap<u64, Loan>,
    pub assets: BTreeMap<u64, EquityAsset>,
    pub contracts: BTreeMap<u64, ContractRecord>,
    pub used_voucher_nonces: BTreeSet<(AccountId, u64)>,
    pub reported_voucher_frauds: BTreeSet<(AccountId, u64)>,
}

impl LedgerState {
    pub fn new() -> Self {
        Self {
            next_account_id: 1,
            next_loan_id: 1,
            next_asset_id: 1,
            next_contract_id: 1,
            ..Default::default()
        }
    }

    pub fn state_root(&self) -> Hash256 {
        let bytes = bincode::serialize(self).expect("state serialization is infallible");
        hash_bytes(&bytes)
    }

    pub fn credit_balance(&mut self, account_id: AccountId, amount: Amount) -> Result<(), StateError> {
        let acc = self
            .accounts
            .get_mut(&account_id)
            .ok_or(StateError::UnknownAccount(account_id))?;
        acc.balance = acc.balance.saturating_add(amount);
        Ok(())
    }

    fn debit_balance(&mut self, account_id: AccountId, amount: Amount) -> Result<(), StateError> {
        let acc = self
            .accounts
            .get_mut(&account_id)
            .ok_or(StateError::UnknownAccount(account_id))?;
        if acc.balance < amount {
            return Err(StateError::InsufficientBalance {
                needed: amount,
                available: acc.balance,
            });
        }
        acc.balance -= amount;
        Ok(())
    }

    /// Validates Falcon-512 signature(s), nonces, and applies the state transition atomically.
    pub fn apply_transaction(
        &mut self,
        tx: &Transaction,
        current_height: u64,
    ) -> Result<TxOutcome, StateError> {
        let sig_msg = tx.signing_bytes();

        // Signature & nonce checks depend on whether the tx is self-registering,
        // a delegated one-time voucher, or a standard registered-account tx.
        match &tx.payload {
            TxPayload::RegisterAccount { pubkey } => {
                verify_signature(&sig_msg, &tx.signature, pubkey)?;
                let id = self.next_account_id;
                self.next_account_id += 1;
                self.accounts.insert(
                    id,
                    Account {
                        id,
                        pubkey: pubkey.clone(),
                        balance: 0,
                        nonce: 0,
                        credit: CreditHistory::default(),
                    },
                );
                return Ok(TxOutcome::AccountRegistered(id));
            }
            TxPayload::SpendVoucher {
                voucher,
                actual_amount,
                recipient,
            } => {
                if *actual_amount == 0 {
                    return Err(StateError::ZeroAmount);
                }
                if current_height > voucher.auth.expiry_height {
                    return Err(StateError::VoucherExpired {
                        expiry: voucher.auth.expiry_height,
                        current: current_height,
                    });
                }
                let total_debit = actual_amount
                    .checked_add(tx.fee)
                    .ok_or(StateError::VoucherExceedsCap {
                        actual: Amount::MAX,
                        max: voucher.auth.max_amount,
                    })?;
                if total_debit > voucher.auth.max_amount {
                    return Err(StateError::VoucherExceedsCap {
                        actual: total_debit,
                        max: voucher.auth.max_amount,
                    });
                }
                let nonce_key = (voucher.auth.issuer, voucher.auth.nonce);
                if self.used_voucher_nonces.contains(&nonce_key) {
                    return Err(StateError::VoucherAlreadySpent(
                        voucher.auth.issuer,
                        voucher.auth.nonce,
                    ));
                }

                // 1) Verify issuer's Falcon-512 signature on the voucher authorization.
                let issuer_pk = self
                    .accounts
                    .get(&voucher.auth.issuer)
                    .ok_or(StateError::UnknownAccount(voucher.auth.issuer))?
                    .pubkey
                    .clone();
                verify_signature(
                    &voucher.auth.signing_bytes(),
                    &voucher.issuer_sig,
                    &issuer_pk,
                )?;

                // 2) Verify delegate's Falcon-512 signature on the spend transaction.
                verify_signature(&sig_msg, &tx.signature, &voucher.auth.delegate_pubkey)?;

                if !self.accounts.contains_key(recipient) {
                    return Err(StateError::UnknownAccount(*recipient));
                }

                self.debit_balance(voucher.auth.issuer, total_debit)?;
                self.credit_balance(*recipient, *actual_amount)?;
                self.used_voucher_nonces.insert(nonce_key);

                return Ok(TxOutcome::VoucherSpent {
                    issuer: voucher.auth.issuer,
                    amount: *actual_amount,
                });
            }
            _ => {}
        }

        // Standard registered-account transaction: verify Falcon-512 signature & nonce.
        let (sender_pk, expected_nonce) = {
            let acc = self
                .accounts
                .get(&tx.sender)
                .ok_or(StateError::UnknownAccount(tx.sender))?;
            (acc.pubkey.clone(), acc.nonce)
        };
        if tx.nonce != expected_nonce {
            return Err(StateError::InvalidNonce {
                expected: expected_nonce,
                got: tx.nonce,
            });
        }
        verify_signature(&sig_msg, &tx.signature, &sender_pk)?;

        // Execute on a cloned scratch state? Here we validate before mutating,
        // and debit fee + bump nonce cleanly.
        let mut next_state = self.clone();
        next_state.debit_balance(tx.sender, tx.fee)?;
        next_state
            .accounts
            .get_mut(&tx.sender)
            .unwrap()
            .nonce += 1;

        let outcome = match &tx.payload {
            TxPayload::Transfer { to, amount } => {
                if *amount == 0 {
                    return Err(StateError::ZeroAmount);
                }
                if !next_state.accounts.contains_key(to) {
                    return Err(StateError::UnknownAccount(*to));
                }
                next_state.debit_balance(tx.sender, *amount)?;
                next_state.credit_balance(*to, *amount)?;
                TxOutcome::Transferred
            }

            TxPayload::LoanRequest {
                principal,
                max_interest_bps,
                duration_blocks,
                contract_id,
            } => {
                if *principal == 0 {
                    return Err(StateError::ZeroAmount);
                }
                if let Some(cid) = contract_id {
                    if !next_state.contracts.contains_key(cid) {
                        return Err(StateError::ContractNotFound(*cid));
                    }
                }
                let loan_id = next_state.next_loan_id;
                next_state.next_loan_id += 1;
                next_state.loans.insert(
                    loan_id,
                    Loan {
                        id: loan_id,
                        borrower: tx.sender,
                        original_lender: None,
                        bondholder: None,
                        principal: *principal,
                        max_interest_bps: *max_interest_bps,
                        interest_bps: 0,
                        total_due: 0,
                        repaid: 0,
                        duration_blocks: *duration_blocks,
                        funded_height: None,
                        due_height: None,
                        contract_id: *contract_id,
                        status: LoanStatus::Requested,
                    },
                );
                TxOutcome::LoanRequested(loan_id)
            }

            TxPayload::LoanFund {
                loan_id,
                interest_bps,
            } => {
                let (borrower, principal, max_bps, duration) = {
                    let loan = next_state
                        .loans
                        .get(loan_id)
                        .ok_or(StateError::LoanNotFound(*loan_id))?;
                    if loan.status != LoanStatus::Requested {
                        return Err(StateError::InvalidLoanState);
                    }
                    if loan.borrower == tx.sender {
                        return Err(StateError::SelfFundingNotAllowed);
                    }
                    if *interest_bps > loan.max_interest_bps {
                        return Err(StateError::InterestTooHigh {
                            offered: *interest_bps,
                            max: loan.max_interest_bps,
                        });
                    }
                    (
                        loan.borrower,
                        loan.principal,
                        loan.max_interest_bps,
                        loan.duration_blocks,
                    )
                };
                let _ = max_bps;

                next_state.debit_balance(tx.sender, principal)?;
                next_state.credit_balance(borrower, principal)?;

                let interest = ((principal as u128) * (*interest_bps as u128) / 10_000) as Amount;
                let total_due = principal.saturating_add(interest);

                let loan = next_state.loans.get_mut(loan_id).unwrap();
                loan.original_lender = Some(tx.sender);
                loan.bondholder = Some(tx.sender);
                loan.interest_bps = *interest_bps;
                loan.total_due = total_due;
                loan.funded_height = Some(current_height);
                loan.due_height = Some(current_height + duration);
                loan.status = LoanStatus::Active;

                let borrower_acc = next_state.accounts.get_mut(&borrower).unwrap();
                borrower_acc.credit.total_borrowed += principal;
                borrower_acc.credit.distinct_lenders.insert(tx.sender);

                TxOutcome::LoanFunded(*loan_id)
            }

            TxPayload::LoanRepay { loan_id, amount } => {
                if *amount == 0 {
                    return Err(StateError::ZeroAmount);
                }
                let (borrower, bondholder, remaining, due_height) = {
                    let loan = next_state
                        .loans
                        .get(loan_id)
                        .ok_or(StateError::LoanNotFound(*loan_id))?;
                    if loan.status != LoanStatus::Active {
                        return Err(StateError::InvalidLoanState);
                    }
                    let bh = loan.bondholder.ok_or(StateError::InvalidLoanState)?;
                    let rem = loan.total_due.saturating_sub(loan.repaid);
                    (loan.borrower, bh, rem, loan.due_height.unwrap_or(0))
                };

                // Clamp repayment so borrower never overpays beyond total_due.
                let pay = (*amount).min(remaining);
                next_state.debit_balance(tx.sender, pay)?;
                next_state.credit_balance(bondholder, pay)?;

                let new_remaining = remaining - pay;
                let loan = next_state.loans.get_mut(loan_id).unwrap();
                loan.repaid += pay;

                let borrower_acc = next_state.accounts.get_mut(&borrower).unwrap();
                borrower_acc.credit.total_repaid += pay;

                if new_remaining == 0 {
                    if current_height <= due_height {
                        loan.status = LoanStatus::RepaidOnTime;
                        borrower_acc.credit.loans_repaid_on_time += 1;
                    } else {
                        loan.status = LoanStatus::RepaidLate;
                        borrower_acc.credit.loans_repaid_late += 1;
                    }
                }

                TxOutcome::LoanRepaid {
                    loan_id: *loan_id,
                    remaining: new_remaining,
                }
            }

            TxPayload::LoanMarkDefault { loan_id } => {
                let (borrower, due_height) = {
                    let loan = next_state
                        .loans
                        .get(loan_id)
                        .ok_or(StateError::LoanNotFound(*loan_id))?;
                    if loan.status != LoanStatus::Active {
                        return Err(StateError::InvalidLoanState);
                    }
                    let due = loan.due_height.unwrap_or(0);
                    if current_height <= due {
                        return Err(StateError::LoanNotOverdue(*loan_id, due));
                    }
                    (loan.borrower, due)
                };
                let _ = due_height;
                next_state.loans.get_mut(loan_id).unwrap().status = LoanStatus::Defaulted;
                next_state
                    .accounts
                    .get_mut(&borrower)
                    .unwrap()
                    .credit
                    .loans_defaulted += 1;
                TxOutcome::LoanDefaulted(*loan_id)
            }

            TxPayload::TransferBond {
                loan_id,
                new_holder,
            } => {
                if !next_state.accounts.contains_key(new_holder) {
                    return Err(StateError::UnknownAccount(*new_holder));
                }
                let loan = next_state
                    .loans
                    .get_mut(loan_id)
                    .ok_or(StateError::LoanNotFound(*loan_id))?;
                if loan.status != LoanStatus::Active {
                    return Err(StateError::InvalidLoanState);
                }
                if loan.bondholder != Some(tx.sender) {
                    return Err(StateError::NotBondholder);
                }
                loan.bondholder = Some(*new_holder);
                TxOutcome::BondTransferred {
                    loan_id: *loan_id,
                    new_holder: *new_holder,
                }
            }

            TxPayload::IssueEquity {
                symbol,
                total_shares,
            } => {
                if *total_shares == 0 {
                    return Err(StateError::ZeroAmount);
                }
                let asset_id = next_state.next_asset_id;
                next_state.next_asset_id += 1;
                let mut balances = BTreeMap::new();
                balances.insert(tx.sender, *total_shares);
                next_state.assets.insert(
                    asset_id,
                    EquityAsset {
                        id: asset_id,
                        symbol: symbol.clone(),
                        issuer: tx.sender,
                        total_shares: *total_shares,
                        dividend_per_share_scaled: 0,
                        balances,
                        reward_debt: BTreeMap::new(),
                        unclaimed_dividends: BTreeMap::new(),
                    },
                );
                TxOutcome::EquityIssued(asset_id)
            }

            TxPayload::TransferEquity {
                asset_id,
                to,
                shares,
            } => {
                if *shares == 0 {
                    return Err(StateError::ZeroAmount);
                }
                if !next_state.accounts.contains_key(to) {
                    return Err(StateError::UnknownAccount(*to));
                }
                let asset = next_state
                    .assets
                    .get_mut(asset_id)
                    .ok_or(StateError::AssetNotFound(*asset_id))?;

                // Settle accrued dividends for both sender and recipient before moving shares.
                asset.settle_holder(tx.sender);
                asset.settle_holder(*to);

                let sender_shares = *asset.balances.get(&tx.sender).unwrap_or(&0);
                if sender_shares < *shares {
                    return Err(StateError::InsufficientShares {
                        needed: *shares,
                        available: sender_shares,
                    });
                }

                let new_sender = sender_shares - *shares;
                let new_recipient = *asset.balances.get(to).unwrap_or(&0) + *shares;
                asset.balances.insert(tx.sender, new_sender);
                asset.balances.insert(*to, new_recipient);

                let acc = asset.dividend_per_share_scaled;
                asset
                    .reward_debt
                    .insert(tx.sender, (new_sender as u128).saturating_mul(acc));
                asset
                    .reward_debt
                    .insert(*to, (new_recipient as u128).saturating_mul(acc));

                TxOutcome::EquityTransferred
            }

            TxPayload::DepositDividend { asset_id, amount } => {
                if *amount == 0 {
                    return Err(StateError::ZeroAmount);
                }
                let issuer = next_state
                    .assets
                    .get(asset_id)
                    .ok_or(StateError::AssetNotFound(*asset_id))?
                    .issuer;
                next_state.debit_balance(tx.sender, *amount)?;

                // Enforce EquityWaterfall-v1 strictly in consensus:
                // Pay all unpaid senior bondholders of the equity issuer BEFORE
                // any surplus flows to equity shareholders.
                let mut remaining_revenue = *amount;
                let mut paid_to_bondholders: Amount = 0;

                let senior_loan_ids: Vec<u64> = next_state
                    .loans
                    .iter()
                    .filter(|(_, loan)| {
                        loan.borrower == issuer
                            && matches!(loan.status, LoanStatus::Active | LoanStatus::Defaulted)
                            && loan.total_due > loan.repaid
                    })
                    .map(|(id, _)| *id)
                    .collect();

                for lid in senior_loan_ids {
                    if remaining_revenue == 0 {
                        break;
                    }
                    let (bondholder, owed, due_height) = {
                        let loan = next_state.loans.get(&lid).unwrap();
                        let bh = match loan.bondholder {
                            Some(bh) => bh,
                            None => continue,
                        };
                        (
                            bh,
                            loan.total_due.saturating_sub(loan.repaid),
                            loan.due_height.unwrap_or(0),
                        )
                    };
                    let pay = remaining_revenue.min(owed);
                    if pay == 0 {
                        continue;
                    }
                    next_state.credit_balance(bondholder, pay)?;
                    remaining_revenue -= pay;
                    paid_to_bondholders = paid_to_bondholders.saturating_add(pay);

                    let loan = next_state.loans.get_mut(&lid).unwrap();
                    loan.repaid = loan.repaid.saturating_add(pay);
                    let borrower_acc = next_state.accounts.get_mut(&issuer).unwrap();
                    borrower_acc.credit.total_repaid =
                        borrower_acc.credit.total_repaid.saturating_add(pay);

                    if loan.repaid >= loan.total_due && loan.status == LoanStatus::Active {
                        if current_height <= due_height {
                            loan.status = LoanStatus::RepaidOnTime;
                            borrower_acc.credit.loans_repaid_on_time += 1;
                        } else {
                            loan.status = LoanStatus::RepaidLate;
                            borrower_acc.credit.loans_repaid_late += 1;
                        }
                    }
                }

                let paid_to_shareholders = remaining_revenue;
                if paid_to_shareholders > 0 {
                    let asset = next_state
                        .assets
                        .get_mut(asset_id)
                        .ok_or(StateError::AssetNotFound(*asset_id))?;
                    let delta = (paid_to_shareholders as u128)
                        .saturating_mul(DIVIDEND_SCALE)
                        / (asset.total_shares as u128);
                    asset.dividend_per_share_scaled =
                        asset.dividend_per_share_scaled.saturating_add(delta);
                }

                TxOutcome::DividendDeposited {
                    paid_to_bondholders,
                    paid_to_shareholders,
                }
            }

            TxPayload::ClaimDividend { asset_id } => {
                let claimable = {
                    let asset = next_state
                        .assets
                        .get_mut(asset_id)
                        .ok_or(StateError::AssetNotFound(*asset_id))?;
                    asset.settle_holder(tx.sender);
                    let amt = asset.unclaimed_dividends.remove(&tx.sender).unwrap_or(0);
                    amt
                };
                if claimable > 0 {
                    next_state.credit_balance(tx.sender, claimable)?;
                }
                TxOutcome::DividendClaimed(claimable)
            }

            TxPayload::ContractOffer {
                recipient,
                template_id,
                params_hash,
                doc_hash,
            } => {
                if tx.fee < MIN_CONTRACT_POSTAGE {
                    return Err(StateError::PostageTooLow);
                }
                if check_template_integrity(template_id, doc_hash).is_err() {
                    return Err(StateError::TemplateHashMismatch(template_id.clone()));
                }
                if !next_state.accounts.contains_key(recipient) {
                    return Err(StateError::UnknownAccount(*recipient));
                }
                let contract_id = next_state.next_contract_id;
                next_state.next_contract_id += 1;
                next_state.contracts.insert(
                    contract_id,
                    ContractRecord {
                        id: contract_id,
                        proposer: tx.sender,
                        recipient: *recipient,
                        template_id: template_id.clone(),
                        params_hash: *params_hash,
                        doc_hash: *doc_hash,
                        proposed_height: current_height,
                        countersigned_height: None,
                    },
                );
                TxOutcome::ContractOffered(contract_id)
            }

            TxPayload::ContractCountersign { contract_id } => {
                let contract = next_state
                    .contracts
                    .get_mut(contract_id)
                    .ok_or(StateError::ContractNotFound(*contract_id))?;
                if contract.recipient != tx.sender {
                    return Err(StateError::NotContractRecipient(*contract_id));
                }
                if contract.countersigned_height.is_some() {
                    return Err(StateError::ContractAlreadyCountersigned(*contract_id));
                }
                contract.countersigned_height = Some(current_height);
                TxOutcome::ContractCountersigned(*contract_id)
            }

            TxPayload::ReportVoucherDoubleSpend { tx_a, tx_b } => {
                if tx_a.tx_hash() == tx_b.tx_hash() {
                    return Err(StateError::InvalidFraudProof(
                        "both transactions are identical",
                    ));
                }
                let (v_a, v_b) = match (&tx_a.payload, &tx_b.payload) {
                    (
                        TxPayload::SpendVoucher { voucher: va, .. },
                        TxPayload::SpendVoucher { voucher: vb, .. },
                    ) => (va, vb),
                    _ => {
                        return Err(StateError::InvalidFraudProof(
                            "both proofs must be SpendVoucher transactions",
                        ));
                    }
                };
                if v_a.auth.issuer != v_b.auth.issuer || v_a.auth.nonce != v_b.auth.nonce {
                    return Err(StateError::InvalidFraudProof(
                        "vouchers do not share the same (issuer, nonce)",
                    ));
                }
                let key = (v_a.auth.issuer, v_a.auth.nonce);
                if next_state.reported_voucher_frauds.contains(&key) {
                    return Err(StateError::InvalidFraudProof(
                        "double-spend for this voucher nonce was already reported",
                    ));
                }

                // Verify issuer's Falcon-512 signature on both vouchers AND delegate's
                // Falcon-512 signature on both conflicting SpendVoucher transactions.
                let issuer_pk = next_state
                    .accounts
                    .get(&v_a.auth.issuer)
                    .ok_or(StateError::UnknownAccount(v_a.auth.issuer))?
                    .pubkey
                    .clone();
                verify_signature(&v_a.auth.signing_bytes(), &v_a.issuer_sig, &issuer_pk)?;
                verify_signature(&v_b.auth.signing_bytes(), &v_b.issuer_sig, &issuer_pk)?;
                verify_signature(
                    &tx_a.signing_bytes(),
                    &tx_a.signature,
                    &v_a.auth.delegate_pubkey,
                )?;
                verify_signature(
                    &tx_b.signing_bytes(),
                    &tx_b.signature,
                    &v_b.auth.delegate_pubkey,
                )?;

                next_state.reported_voucher_frauds.insert(key);
                let issuer_acc = next_state.accounts.get_mut(&v_a.auth.issuer).unwrap();
                issuer_acc.credit.voucher_fraud_strikes += 1;
                issuer_acc.credit.loans_defaulted += 1;

                TxOutcome::VoucherDoubleSpendSlashed {
                    issuer: v_a.auth.issuer,
                    nonce: v_a.auth.nonce,
                }
            }

            TxPayload::RegisterAccount { .. } | TxPayload::SpendVoucher { .. } => unreachable!(),
        };

        *self = next_state;
        Ok(outcome)
    }
}
