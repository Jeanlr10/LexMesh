use crate::state::{LedgerState, Loan, LoanStatus};
use crate::tx::{AccountId, Amount, LEX_UNIT};

/// Pluggable underwriting interface: any lender can run their own proprietary
/// risk model against LexMesh's standardized on-chain CreditHistory.
pub trait LenderAlgorithm {
    fn name(&self) -> &'static str;
    fn account_id(&self) -> AccountId;
    /// Returns `Some(interest_bps)` if the algorithm chooses to bid on `loan`,
    /// or `None` to decline.
    fn evaluate(&self, state: &LedgerState, loan: &Loan) -> Option<u32>;
}

/// Risk-averse lender: requires zero defaults and independent lender diversity
/// (to resist wash-borrowing) for larger credit lines, offering low prime rates.
pub struct ConservativeLender {
    pub id: AccountId,
    pub starter_cap: Amount,
}

impl ConservativeLender {
    pub fn new(id: AccountId) -> Self {
        Self {
            id,
            starter_cap: 5 * LEX_UNIT,
        }
    }
}

impl LenderAlgorithm for ConservativeLender {
    fn name(&self) -> &'static str {
        "ConservativeLender"
    }

    fn account_id(&self) -> AccountId {
        self.id
    }

    fn evaluate(&self, state: &LedgerState, loan: &Loan) -> Option<u32> {
        if loan.status != LoanStatus::Requested || loan.borrower == self.id {
            return None;
        }
        let lender_balance = state.accounts.get(&self.id)?.balance;
        if lender_balance < loan.principal {
            return None;
        }

        let credit = &state.accounts.get(&loan.borrower)?.credit;
        if credit.loans_defaulted > 0 {
            return None;
        }

        let offered_bps = if credit.loans_repaid_on_time >= 2 && credit.distinct_lenders.len() >= 2 {
            // Prime borrower with proven multi-lender history.
            450 // 4.50%
        } else if loan.principal <= self.starter_cap && credit.loans_repaid_late == 0 {
            // Starter micro-credit line for new borrowers.
            850 // 8.50%
        } else {
            return None;
        };

        if offered_bps <= loan.max_interest_bps {
            Some(offered_bps)
        } else {
            None
        }
    }
}

/// Higher-risk / yield-seeking lender: prices risk dynamically across newer or
/// less-established borrowers, demanding higher rates for thin credit files.
pub struct YieldSeekerLender {
    pub id: AccountId,
    pub max_exposure: Amount,
}

impl YieldSeekerLender {
    pub fn new(id: AccountId) -> Self {
        Self {
            id,
            max_exposure: 50 * LEX_UNIT,
        }
    }
}

impl LenderAlgorithm for YieldSeekerLender {
    fn name(&self) -> &'static str {
        "YieldSeekerLender"
    }

    fn account_id(&self) -> AccountId {
        self.id
    }

    fn evaluate(&self, state: &LedgerState, loan: &Loan) -> Option<u32> {
        if loan.status != LoanStatus::Requested || loan.borrower == self.id {
            return None;
        }
        if loan.principal > self.max_exposure {
            return None;
        }
        let lender_balance = state.accounts.get(&self.id)?.balance;
        if lender_balance < loan.principal {
            return None;
        }

        let credit = &state.accounts.get(&loan.borrower)?.credit;
        if credit.loans_defaulted > 1 {
            return None;
        }

        let mut rate_bps: u32 = 750; // 7.50% base
        if credit.distinct_lenders.is_empty() {
            rate_bps += 350; // thin-file premium
        } else if credit.loans_repaid_on_time >= 1 {
            rate_bps = rate_bps.saturating_sub(150); // repeat-borrower discount
        }
        if credit.loans_repaid_late > 0 {
            rate_bps += 250 * credit.loans_repaid_late;
        }
        if credit.loans_defaulted == 1 {
            rate_bps += 600;
        }

        if rate_bps <= loan.max_interest_bps {
            Some(rate_bps)
        } else {
            None
        }
    }
}

pub struct Bid {
    pub lender_name: &'static str,
    pub lender_id: AccountId,
    pub interest_bps: u32,
}

/// Runs all competing lender algorithms against a LoanRequest and returns
/// all bids sorted by lowest interest rate (best deal for borrower first).
pub fn collect_bids(
    bots: &[&dyn LenderAlgorithm],
    state: &LedgerState,
    loan: &Loan,
) -> Vec<Bid> {
    let mut bids: Vec<Bid> = bots
        .iter()
        .filter_map(|bot| {
            bot.evaluate(state, loan).map(|bps| Bid {
                lender_name: bot.name(),
                lender_id: bot.account_id(),
                interest_bps: bps,
            })
        })
        .collect();
    bids.sort_by_key(|b| b.interest_bps);
    bids
}
