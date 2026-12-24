use std::thread;
use std::time::Duration;

use lexmesh::chain::{BlockError, Blockchain, TAIL_EMISSION_REWARD};
use lexmesh::crypto::{hash_bytes, Keypair};
use lexmesh::lean::{canonical_template_hash, STANDARD_LOAN_TEMPLATE_ID};
use lexmesh::lender_bot::{collect_bids, ConservativeLender, LenderAlgorithm, YieldSeekerLender};
use lexmesh::lora::{fragment, reassemble};
use lexmesh::net::{push_block_to_peer, send_tx_over_lora_udp, sync_from_peer, NetError, PeerNode};
use lexmesh::state::{LoanStatus, StateError, TxOutcome, MIN_CONTRACT_POSTAGE};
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
    let valid_hash = canonical_template_hash(STANDARD_LOAN_TEMPLATE_ID).unwrap();
    let low_postage = Transaction::sign_new(
        3,
        0,
        MIN_CONTRACT_POSTAGE - 1,
        TxPayload::ContractOffer {
            recipient: 4,
            template_id: STANDARD_LOAN_TEMPLATE_ID.to_string(),
            params_hash: hash_bytes(b"p"),
            doc_hash: valid_hash,
        },
        &kps[2],
    );
    assert!(matches!(
        chain.state.apply_transaction(&low_postage, 21),
        Err(StateError::PostageTooLow)
    ));

    // Tampered doc_hash for a standard Lean 4 template must be rejected
    let tampered_template = Transaction::sign_new(
        3,
        0,
        MIN_CONTRACT_POSTAGE,
        TxPayload::ContractOffer {
            recipient: 4,
            template_id: STANDARD_LOAN_TEMPLATE_ID.to_string(),
            params_hash: hash_bytes(b"p"),
            doc_hash: hash_bytes(b"tampered lean source"),
        },
        &kps[2],
    );
    assert!(matches!(
        chain.state.apply_transaction(&tampered_template, 21),
        Err(StateError::TemplateHashMismatch(_))
    ));
}

#[test]
fn voucher_fee_cannot_bypass_max_amount_cap() {
    let (mut chain, kps) = setup_funded_chain();
    let delegate_kp = Keypair::generate();
    let cap = 3 * LEX_UNIT;

    let voucher = SignedVoucher::create(
        2,
        &kps[1],
        delegate_kp.public_key_bytes(),
        cap,
        77,
        chain.height() + 50,
    );

    // Attack: actual_amount is 1 micro-LEX (<= cap), but fee tries to drain issuer's account!
    let fee_drain_attack = Transaction::sign_new(
        0,
        0,
        cap, // 1 + cap > cap!
        TxPayload::SpendVoucher {
            voucher: voucher.clone(),
            actual_amount: 1,
            recipient: 3,
        },
        &delegate_kp,
    );
    assert!(matches!(
        chain.state.apply_transaction(&fee_drain_attack, chain.height() + 1),
        Err(StateError::VoucherExceedsCap { .. })
    ));

    // Valid spend where actual_amount + fee == max_amount succeeds cleanly
    let exact_cap = Transaction::sign_new(
        0,
        0,
        1_000,
        TxPayload::SpendVoucher {
            voucher,
            actual_amount: cap - 1_000,
            recipient: 3,
        },
        &delegate_kp,
    );
    chain
        .state
        .apply_transaction(&exact_cap, chain.height() + 1)
        .unwrap();
    assert_eq!(chain.state.accounts.get(&2).unwrap().balance, 7 * LEX_UNIT);
}

#[test]
fn dividend_waterfall_pays_senior_bondholders_before_shareholders() {
    let (mut chain, kps) = setup_funded_chain();

    // Account #2 issues equity and transfers 50% to shareholder #4
    chain.submit_tx(Transaction::sign_new(
        2,
        0,
        0,
        TxPayload::IssueEquity {
            symbol: "BONDCO".to_string(),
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
            to: 4,
            shares: 5 * SHARE_UNIT,
        },
        &kps[1],
    ));

    // Account #2 takes a 4 LEX senior loan at 10% (total due = 4.4 LEX) funded by #3
    chain.submit_tx(Transaction::sign_new(
        2,
        2,
        0,
        TxPayload::LoanRequest {
            principal: 4 * LEX_UNIT,
            max_interest_bps: 1000,
            duration_blocks: 50,
            contract_id: None,
        },
        &kps[1],
    ));
    chain.mine_block(1, 20).unwrap();

    chain.submit_tx(Transaction::sign_new(
        3,
        0,
        0,
        TxPayload::LoanFund {
            loan_id: 1,
            interest_bps: 1000,
        },
        &kps[2],
    ));
    chain.mine_block(1, 21).unwrap();

    // Deposit 2.0 LEX dividend (< 4.4 LEX senior debt): 100% goes to bondholder #3, 0 to shareholders!
    let bondholder_before = chain.state.accounts.get(&3).unwrap().balance;
    let outcome1 = chain
        .state
        .apply_transaction(
            &Transaction::sign_new(
                2,
                3,
                0,
                TxPayload::DepositDividend {
                    asset_id: 1,
                    amount: 2 * LEX_UNIT,
                },
                &kps[1],
            ),
            22,
        )
        .unwrap();
    assert!(matches!(
        outcome1,
        TxOutcome::DividendDeposited {
            paid_to_bondholders: 2_000_000,
            paid_to_shareholders: 0
        }
    ));
    assert_eq!(chain.state.assets.get(&1).unwrap().pending_dividend(4), 0);
    assert_eq!(
        chain.state.accounts.get(&3).unwrap().balance,
        bondholder_before + 2 * LEX_UNIT
    );

    // Deposit 5.4 LEX more: 2.4 LEX finishes paying off senior bondholder #3,
    // and the remaining 3.0 LEX flows to equity (so 50% shareholder #4 gets 1.5 LEX).
    let outcome2 = chain
        .state
        .apply_transaction(
            &Transaction::sign_new(
                2,
                4,
                0,
                TxPayload::DepositDividend {
                    asset_id: 1,
                    amount: 5_400_000,
                },
                &kps[1],
            ),
            23,
        )
        .unwrap();
    assert!(matches!(
        outcome2,
        TxOutcome::DividendDeposited {
            paid_to_bondholders: 2_400_000,
            paid_to_shareholders: 3_000_000
        }
    ));
    assert_eq!(
        chain.state.loans.get(&1).unwrap().status,
        LoanStatus::RepaidOnTime
    );
    assert_eq!(
        chain.state.assets.get(&1).unwrap().pending_dividend(4),
        1_500_000
    );
}

#[test]
fn offline_voucher_double_spend_fraud_proof_slashes_issuer_reputation() {
    let (mut chain, kps) = setup_funded_chain();
    let delegate_kp = Keypair::generate();

    let voucher = SignedVoucher::create(
        2,
        &kps[1],
        delegate_kp.public_key_bytes(),
        4 * LEX_UNIT,
        55,
        chain.height() + 50,
    );

    // Issuer/holder signs two conflicting offline spends for the SAME voucher nonce 55!
    let spend_merchant_a = Transaction::sign_new(
        0,
        0,
        0,
        TxPayload::SpendVoucher {
            voucher: voucher.clone(),
            actual_amount: 3 * LEX_UNIT,
            recipient: 3,
        },
        &delegate_kp,
    );
    let spend_merchant_b = Transaction::sign_new(
        0,
        0,
        0,
        TxPayload::SpendVoucher {
            voucher,
            actual_amount: 3 * LEX_UNIT,
            recipient: 4,
        },
        &delegate_kp,
    );

    // Merchant A redeems first on-chain
    chain
        .state
        .apply_transaction(&spend_merchant_a, chain.height() + 1)
        .unwrap();

    // Merchant B submits cryptographic fraud proof with both conflicting signed txs
    let fraud_tx = Transaction::sign_new(
        4,
        0,
        0,
        TxPayload::ReportVoucherDoubleSpend {
            tx_a: Box::new(spend_merchant_a),
            tx_b: Box::new(spend_merchant_b),
        },
        &kps[3],
    );
    let outcome = chain
        .state
        .apply_transaction(&fraud_tx, chain.height() + 2)
        .unwrap();
    assert!(matches!(
        outcome,
        TxOutcome::VoucherDoubleSpendSlashed {
            issuer: 2,
            nonce: 55
        }
    ));
    let credit = &chain.state.accounts.get(&2).unwrap().credit;
    assert_eq!(credit.voucher_fraud_strikes, 1);
    assert_eq!(credit.loans_defaulted, 1);
}

#[test]
fn p2p_tcp_block_validation_and_lora_udp_gossip() {
    // Node A and Node B start from identical genesis with difficulty 4.
    let node_a = PeerNode::new(Blockchain::new(4));
    let node_b = PeerNode::new(Blockchain::new(4));

    let addr_a_tcp = node_a.start_tcp_server("127.0.0.1:0").unwrap();
    let addr_a_udp = node_a.start_lora_udp_receiver("127.0.0.1:0").unwrap();
    let addr_b_tcp = node_b.start_tcp_server("127.0.0.1:0").unwrap();

    // Broadcast a Falcon-512 RegisterAccount tx over real LoRa-framed UDP to Node A!
    let miner_kp = Keypair::generate();
    let reg_tx = Transaction::sign_new(
        0,
        0,
        0,
        TxPayload::RegisterAccount {
            pubkey: miner_kp.public_key_bytes(),
        },
        &miner_kp,
    );
    let sent_frames = send_tx_over_lora_udp(addr_a_udp, &reg_tx).unwrap();
    assert!(sent_frames >= 5);

    // Wait briefly for UDP frames to be reassembled into Node A's mempool
    for _ in 0..50 {
        if !node_a.chain.lock().unwrap().mempool.is_empty() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(node_a.chain.lock().unwrap().mempool.len(), 1);

    // Node A mines Block #1 and pushes it to Node B over TCP
    let (block1, _) = node_a.chain.lock().unwrap().mine_block(1, 100).unwrap();
    let accepted_height = push_block_to_peer(addr_b_tcp, &block1).unwrap();
    assert_eq!(accepted_height, 1);
    assert_eq!(node_b.chain.lock().unwrap().height(), 1);
    assert_eq!(
        node_b.chain.lock().unwrap().state.state_root(),
        node_a.chain.lock().unwrap().state.state_root()
    );

    // Node A mines Block #2; Node B syncs via GetBlocks TCP RPC
    let (_block2, _) = node_a.chain.lock().unwrap().mine_block(1, 101).unwrap();
    let synced = sync_from_peer(addr_a_tcp, &mut node_b.chain.lock().unwrap()).unwrap();
    assert_eq!(synced, 1);
    assert_eq!(node_b.chain.lock().unwrap().height(), 2);

    // Tampered block (forged state_root) pushed to Node B MUST be rejected!
    let (mut bad_block, _) = node_a.chain.lock().unwrap().mine_block(1, 102).unwrap();
    bad_block.header.state_root[0] ^= 0xFF;
    // Re-mine PoW so only state_root is invalid
    while !bad_block.header.meets_difficulty() {
        bad_block.header.nonce = bad_block.header.nonce.wrapping_add(1);
    }
    let err = push_block_to_peer(addr_b_tcp, &bad_block).unwrap_err();
    assert!(matches!(err, NetError::PeerRejected(_)));
    assert_eq!(node_b.chain.lock().unwrap().height(), 2);

    // Direct validation check confirms exact BlockError::StateRootMismatch
    let direct_err = node_b
        .chain
        .lock()
        .unwrap()
        .validate_and_apply_block(&bad_block)
        .unwrap_err();
    assert!(matches!(direct_err, BlockError::StateRootMismatch));
}
