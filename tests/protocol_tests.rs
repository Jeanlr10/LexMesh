use lexmesh::chain::{Blockchain, TAIL_EMISSION_REWARD};
use lexmesh::crypto::{hash_bytes, Keypair};
use lexmesh::lender_bot::{collect_bids, ConservativeLender, LenderAlgorithm, YieldSeekerLender};
use lexmesh::lora::{fragment, reassemble};
use lexmesh::state::{LoanStatus, StateError, MIN_CONTRACT_POSTAGE};
use lexmesh::tx::{SignedVoucher, Transaction, TxPayload, LEX_UNIT, SHARE_UNIT};

fn setup_funded_chain() -> (Blockchain, Vec<Keypair>) {
    let mut chain = Blockchain::new(4);
    let kps: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
    for kp in &kps {
        chain.submit_tx(Transaction::sign_new(
            0,
            0,
            0,
            TxPayload::RegisterAccount {
                pubkey: kp.public_key_bytes(),
            },
            kp,
        ));
    }
    // Mine 5 blocks to miner #1 (50 LEX tail emission)
    for h in 1..=5 {
        chain.mine_block(1, h).unwrap();
    }
    assert_eq!(chain.total_emitted, 5 * TAIL_EMISSION_REWARD);

    // Fund accounts #2, #3, #4 with 10 LEX each
    for (i, to) in [2u32, 3u32, 4u32].into_iter().enumerate() {
        chain.submit_tx(Transaction::sign_new(
            1,
            i as u64,
            0,
            TxPayload::Transfer {
                to,
                amount: 10 * LEX_UNIT,
            },
            &kps[0],
        ));
    }
    chain.mine_block(1, 6).unwrap();
    (chain, kps)
}

#[test]
fn loan_default_records_permanently_and_blocks_conservative_lender() {
    let (mut chain, kps) = setup_funded_chain();

    // Borrower #2 requests 4 LEX for 2 blocks
    chain.submit_tx(Transaction::sign_new(
        2,
        0,
        0,
        TxPayload::LoanRequest {
            principal: 4 * LEX_UNIT,
            max_interest_bps: 1000,
            duration_blocks: 2,
            contract_id: None,
        },
        &kps[1],
    ));
    chain.mine_block(1, 10).unwrap();

    // Self-funding must be rejected (anti-wash-borrowing)
    let self_fund = Transaction::sign_new(
        2,
        1,
        0,
        TxPayload::LoanFund {
            loan_id: 1,
            interest_bps: 500,
        },
        &kps[1],
    );
    assert!(matches!(
        chain.state.apply_transaction(&self_fund, 11),
        Err(StateError::SelfFundingNotAllowed)
    ));

    // Lender #3 funds the loan
    chain.submit_tx(Transaction::sign_new(
        3,
        0,
        0,
        TxPayload::LoanFund {
            loan_id: 1,
            interest_bps: 850,
        },
        &kps[2],
    ));
    chain.mine_block(1, 11).unwrap();

    // Advance past due_height (funded at 8, due at 10)
    chain.mine_block(1, 12).unwrap();
    chain.mine_block(1, 13).unwrap();
    chain.mine_block(1, 14).unwrap();

    // Mark loan defaulted
    chain.submit_tx(Transaction::sign_new(
        3,
        1,
        0,
        TxPayload::LoanMarkDefault { loan_id: 1 },
        &kps[2],
    ));
    chain.mine_block(1, 15).unwrap();

    assert_eq!(chain.state.loans.get(&1).unwrap().status, LoanStatus::Defaulted);
    assert_eq!(chain.state.accounts.get(&2).unwrap().credit.loans_defaulted, 1);

    // Borrower #2 requests another small loan; ConservativeLender must refuse!
    chain.submit_tx(Transaction::sign_new(
        2,
        1,
        0,
        TxPayload::LoanRequest {
            principal: 2 * LEX_UNIT,
            max_interest_bps: 2000,
            duration_blocks: 10,
            contract_id: None,
        },
        &kps[1],
    ));
    chain.mine_block(1, 16).unwrap();

    let bot_c = ConservativeLender::new(3);
    let bot_y = YieldSeekerLender::new(4);
    let bots: Vec<&dyn LenderAlgorithm> = vec![&bot_c, &bot_y];
    let bids = collect_bids(&bots, &chain.state, chain.state.loans.get(&2).unwrap());
    assert_eq!(bids.len(), 1);
    assert_eq!(bids[0].lender_name, "YieldSeekerLender");
    assert!(bids[0].interest_bps > 1000, "risk premium should apply after default");
}

#[test]
fn voucher_cap_expiry_and_one_time_use_enforced() {
    let (mut chain, kps) = setup_funded_chain();
    let delegate_kp = Keypair::generate();
    let cap = 3 * LEX_UNIT;
    let expiry = chain.height() + 5;

    let voucher = SignedVoucher::create(
        2,
        &kps[1],
        delegate_kp.public_key_bytes(),
        cap,
        99,
        expiry,
    );

    // Exceeding cap must fail
    let over_cap = Transaction::sign_new(
        0,
        0,
        0,
        TxPayload::SpendVoucher {
            voucher: voucher.clone(),
            actual_amount: cap + 1,
            recipient: 3,
        },
        &delegate_kp,
    );
    assert!(matches!(
        chain.state.apply_transaction(&over_cap, chain.height() + 1),
        Err(StateError::VoucherExceedsCap { .. })
    ));

    // Expired voucher must fail
    let valid_spend = Transaction::sign_new(
        0,
        0,
        0,
        TxPayload::SpendVoucher {
            voucher: voucher.clone(),
            actual_amount: 1 * LEX_UNIT,
            recipient: 3,
        },
        &delegate_kp,
    );
    assert!(matches!(
        chain.state.apply_transaction(&valid_spend, expiry + 1),
        Err(StateError::VoucherExpired { .. })
    ));

    // Valid spend succeeds & only debits 1 LEX (leaving 9 LEX in issuer #2's wallet)
    chain
        .state
        .apply_transaction(&valid_spend, chain.height() + 1)
        .unwrap();
    assert_eq!(chain.state.accounts.get(&2).unwrap().balance, 9 * LEX_UNIT);
    assert_eq!(chain.state.accounts.get(&3).unwrap().balance, 11 * LEX_UNIT);

    // Replay / double-spend must fail
    assert!(matches!(
        chain.state.apply_transaction(&valid_spend, chain.height() + 2),
        Err(StateError::VoucherAlreadySpent(2, 99))
    ));
}

#[test]
fn fractional_equity_dividends_and_lora_wire_roundtrip() {
    let (mut chain, kps) = setup_funded_chain();

    // Account #2 issues 10 shares, sends 0.5 shares (5%) to #3 and 2.5 shares (25%) to #4
    chain.submit_tx(Transaction::sign_new(
        2,
        0,
        0,
        TxPayload::IssueEquity {
            symbol: "MESH".to_string(),
            total_shares: 10 * SHARE_UNIT,
        },
        &kps[1],
    ));
    chain.submit_tx(Transaction::sign_new(
        2,
        1,
        0,
        TxPayload::TransferEquity {
            asset_id: 1,
            to: 3,
            shares: 500_000, // 0.5 shares (5%)
        },
        &kps[1],
    ));
    chain.submit_tx(Transaction::sign_new(
        2,
        2,
        0,
        TxPayload::TransferEquity {
            asset_id: 1,
            to: 4,
            shares: 2_500_000, // 2.5 shares (25%)
        },
        &kps[1],
    ));
    // Deposit 10 LEX dividend -> #3 gets 0.5 LEX, #4 gets 2.5 LEX, #2 keeps 7.0 LEX
    let div_tx = Transaction::sign_new(
        2,
        3,
        0,
        TxPayload::DepositDividend {
            asset_id: 1,
            amount: 10 * LEX_UNIT,
        },
        &kps[1],
    );

    // Also test LoRa fragmentation + reassembly on the real Falcon-512 signed tx!
    let wire = div_tx.to_wire_bytes();
    let frames = fragment(&wire);
    let recovered = reassemble(&frames).unwrap();
    let decoded_tx = Transaction::from_wire_bytes(&recovered).unwrap();

    chain.submit_tx(decoded_tx);
    chain.mine_block(1, 20).unwrap();

    assert_eq!(chain.state.assets.get(&1).unwrap().pending_dividend(3), 500_000);
    assert_eq!(chain.state.assets.get(&1).unwrap().pending_dividend(4), 2_500_000);
    assert_eq!(chain.state.assets.get(&1).unwrap().pending_dividend(2), 7_000_000);

    // Contract postage check
    let low_postage = Transaction::sign_new(
        3,
        0,
        MIN_CONTRACT_POSTAGE - 1,
        TxPayload::ContractOffer {
            recipient: 4,
            template_id: "StandardLoan-v1".to_string(),
            params_hash: hash_bytes(b"p"),
            doc_hash: hash_bytes(b"d"),
        },
        &kps[2],
    );
    assert!(matches!(
        chain.state.apply_transaction(&low_postage, 21),
        Err(StateError::PostageTooLow)
    ));
}
