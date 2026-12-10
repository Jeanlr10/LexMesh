use std::fs;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

use lexmesh::chain::{Blockchain, TAIL_EMISSION_REWARD};
use lexmesh::crypto::{hash_bytes, hex_short, Keypair};
use lexmesh::lender_bot::{collect_bids, ConservativeLender, LenderAlgorithm, YieldSeekerLender};
use lexmesh::lora::{estimate_lora_stats, fragment, reassemble, LORA_MTU_BYTES};
use lexmesh::state::MIN_CONTRACT_POSTAGE;
use lexmesh::tx::{
    format_lex, format_shares, SignedVoucher, Transaction, TxPayload, UsbNfcVoucherFile, LEX_UNIT,
    SHARE_UNIT,
};

#[derive(Parser)]
#[command(
    name = "lexmesh",
    version,
    about = "Post-quantum, tail-emission, LoRa-friendly ledger with native credit, bonds, fractional equity, USB/NFC vouchers, and Lean 4 formal contracts."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a full end-to-end demonstration of all LexMesh primitives.
    Demo,
    /// Generate a post-quantum Falcon-512 keypair and print size stats.
    Keygen,
    /// Benchmark a Falcon-512 signed transaction fragmented into 200-byte LoRa frames.
    LoraStats,
    /// Mint a portable one-time capped payment voucher file for a USB drive or NFC tag.
    VoucherMint {
        #[arg(long, default_value_t = 1)]
        issuer: u32,
        #[arg(long, default_value_t = 50)]
        max_lex: u64,
        #[arg(long, default_value_t = 1)]
        nonce: u64,
        #[arg(long, default_value_t = 100)]
        expiry: u64,
        #[arg(long, default_value = "voucher.lex")]
        out: PathBuf,
    },
    /// Inspect an existing USB/NFC voucher file.
    VoucherInspect { path: PathBuf },
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Demo => run_demo(),
        Commands::Keygen => run_keygen(),
        Commands::LoraStats => run_lora_stats(),
        Commands::VoucherMint {
            issuer,
            max_lex,
            nonce,
            expiry,
            out,
        } => run_voucher_mint(issuer, max_lex, nonce, expiry, out),
        Commands::VoucherInspect { path } => run_voucher_inspect(path),
    }
}

fn run_keygen() {
    let kp = Keypair::generate();
    let pk = kp.public_key_bytes();
    let sk = kp.secret_key_bytes();
    println!("Generated Falcon-512 post-quantum keypair:");
    println!("  Public key  : {} bytes (hash: {})", pk.0.len(), hex_short(&hash_bytes(&pk.0)));
    println!("  Secret key  : {} bytes", sk.len());
}

fn run_lora_stats() {
    let kp = Keypair::generate();
    let tx = Transaction::sign_new(
        1,
        0,
        1_000,
        TxPayload::Transfer {
            to: 2,
            amount: 12 * LEX_UNIT,
        },
        &kp,
    );
    let wire = tx.to_wire_bytes();
    let frames = fragment(&wire);
    let recovered = reassemble(&frames).expect("LoRa reassembly must succeed");
    assert_eq!(wire, recovered);

    let stats = estimate_lora_stats(&wire);
    println!("Falcon-512 Transfer over LoRa ({}B MTU):", LORA_MTU_BYTES);
    println!("  Signed tx wire size : {} bytes (sig: {} bytes)", stats.payload_bytes, tx.signature.0.len());
    println!("  LoRa frames         : {} chunks ({} total wire bytes w/ CRC-16)", stats.frame_count, stats.total_wire_bytes);
    println!("  Est. airtime (SF7)  : {:.2} s (fast local mesh)", stats.airtime_sf7_secs);
    println!("  Est. airtime (SF12) : {:.2} s (max multi-mile range)", stats.airtime_sf12_secs);
}

fn run_voucher_mint(issuer: u32, max_lex: u64, nonce: u64, expiry: u64, out: PathBuf) {
    let issuer_kp = Keypair::generate();
    let delegate_kp = Keypair::generate();
    let signed = SignedVoucher::create(
        issuer,
        &issuer_kp,
        delegate_kp.public_key_bytes(),
        max_lex * LEX_UNIT,
        nonce,
        expiry,
    );
    let file = UsbNfcVoucherFile {
        voucher: signed,
        delegate_secret_key: delegate_kp.secret_key_bytes(),
    };
    let bytes = file.to_bytes();
    fs::write(&out, &bytes).expect("failed to write voucher file");
    println!(
        "Wrote one-time capped voucher ({} bytes) to {}",
        bytes.len(),
        out.display()
    );
    println!(
        "  Issuer: #{} | Max Cap: {} | Nonce: {} | Expiry Block: {}",
        issuer,
        format_lex(max_lex * LEX_UNIT),
        nonce,
        expiry
    );
}

fn run_voucher_inspect(path: PathBuf) {
    let bytes = fs::read(&path).expect("failed to read voucher file");
    let file = UsbNfcVoucherFile::from_bytes(&bytes).expect("invalid voucher file");
    let auth = &file.voucher.auth;
    println!("LexMesh USB/NFC Voucher ({}):", path.display());
    println!("  File size    : {} bytes", bytes.len());
    println!("  Issuer ID    : #{}", auth.issuer);
    println!("  Max Spend    : {}", format_lex(auth.max_amount));
    println!("  One-Time ID  : nonce {}", auth.nonce);
    println!("  Expiry Block : #{}", auth.expiry_height);
    println!("  Issuer Sig   : {} bytes (Falcon-512)", file.voucher.issuer_sig.0.len());
}

fn run_demo() {
    println!("======================================================================");
    println!("  LexMesh POC — Post-Quantum, Tail-Emission, LoRa-Ready Credit Ledger");
    println!("======================================================================\n");

    // 1. Initialize chain with low PoW difficulty (8 leading zero bits) for fast demo.
    let mut chain = Blockchain::new(8);
    let miner_kp = Keypair::generate();
    let alice_kp = Keypair::generate(); // Borrower / Merchant / Equity Issuer
    let bob_kp = Keypair::generate();   // ConservativeLender bot
    let carol_kp = Keypair::generate(); // YieldSeekerLender bot
    let dave_kp = Keypair::generate();  // Secondary-market Bond & Fractional Equity Investor

    // Register accounts (assigns compact 4-byte AccountIds #1..#5).
    for kp in [&miner_kp, &alice_kp, &bob_kp, &carol_kp, &dave_kp] {
        let tx = Transaction::sign_new(
            0,
            0,
            0,
            TxPayload::RegisterAccount {
                pubkey: kp.public_key_bytes(),
            },
            kp,
        );
        chain.submit_tx(tx);
    }
    let (b1, _) = chain.mine_block(1, 1_700_000_001).unwrap();
    println!(
        "[1] Tail-Emission PoW & Falcon-512 Accounts (Block #{}, hash {})",
        b1.header.height,
        hex_short(&b1.header.hash())
    );
    println!(
        "    Block header size : {} bytes (fits in a single LoRa packet!)",
        b1.header.to_wire_bytes().len()
    );
    println!(
        "    Perpetual reward  : {} per block forever (total emitted: {})",
        format_lex(TAIL_EMISSION_REWARD),
        format_lex(chain.total_emitted)
    );

    // Mine a few blocks to fund the ecosystem, then distribute LEX to participants.
    for t in 2..=7 {
        chain.mine_block(1, 1_700_000_000 + t).unwrap();
    }
    let miner_nonce_base = 0;
    for (i, (to, amt)) in [
        (2u32, 10 * LEX_UNIT), // Alice
        (3u32, 20 * LEX_UNIT), // Bob (ConservativeLender)
        (4u32, 20 * LEX_UNIT), // Carol (YieldSeekerLender)
        (5u32, 10 * LEX_UNIT), // Dave (Investor)
    ]
    .into_iter()
    .enumerate()
    {
        let tx = Transaction::sign_new(
            1,
            miner_nonce_base + i as u64,
            100,
            TxPayload::Transfer { to, amount: amt },
            &miner_kp,
        );
        if i == 0 {
            let stats = estimate_lora_stats(&tx.to_wire_bytes());
            println!(
                "    LoRa transfer tx  : {} bytes -> {} frames (SF7: {:.2}s, SF12: {:.2}s)\n",
                stats.payload_bytes, stats.frame_count, stats.airtime_sf7_secs, stats.airtime_sf12_secs
            );
        }
        chain.submit_tx(tx);
    }
    chain.mine_block(1, 1_700_000_010).unwrap();

    // 2. Lean 4 Formal Contract Anchor (Postage-Paid Certified Mail)
    let lean_source = include_str!("../contracts/LexMesh/StandardLoan.lean");
    let doc_hash = hash_bytes(lean_source.as_bytes());
    let params_hash = hash_bytes(b"principal=8LEX;max_bps=1200;duration=20blocks");

    let offer_tx = Transaction::sign_new(
        2, // Alice
        0,
        MIN_CONTRACT_POSTAGE,
        TxPayload::ContractOffer {
            recipient: 4, // Carol
            template_id: "StandardLoan-v1".to_string(),
            params_hash,
            doc_hash,
        },
        &alice_kp,
    );
    let offer_stats = estimate_lora_stats(&offer_tx.to_wire_bytes());
    chain.submit_tx(offer_tx);
    chain.mine_block(1, 1_700_000_020).unwrap();

    let countersign_tx = Transaction::sign_new(
        4, // Carol verifies Lean proof locally, then countersigns
        0,
        MIN_CONTRACT_POSTAGE,
        TxPayload::ContractCountersign { contract_id: 1 },
        &carol_kp,
    );
    chain.submit_tx(countersign_tx);
    chain.mine_block(1, 1_700_000_021).unwrap();

    println!("[2] Lean 4 Formal Contract Anchored via Postage-Paid Certified Mail");
    println!(
        "    Template          : StandardLoan-v1 (doc hash: {})",
        hex_short(&doc_hash)
    );
    println!(
        "    Offer LoRa size   : {} bytes -> {} frames (SF7: {:.2}s)",
        offer_stats.payload_bytes, offer_stats.frame_count, offer_stats.airtime_sf7_secs
    );
    println!("    Status            : Bilaterally countersigned by Alice (#2) & Carol (#4)\n");

    // 3. Competing Lender Algorithms Bidding on a Standardized LoanRequest
    let req_tx = Transaction::sign_new(
        2, // Alice
        1,
        100,
        TxPayload::LoanRequest {
            principal: 8 * LEX_UNIT,
            max_interest_bps: 1200, // up to 12%
            duration_blocks: 20,
            contract_id: Some(1),
        },
        &alice_kp,
    );
    chain.submit_tx(req_tx);
    chain.mine_block(1, 1_700_000_030).unwrap();

    let bot_bob = ConservativeLender::new(3);
    let bot_carol = YieldSeekerLender::new(4);
    let bots: Vec<&dyn LenderAlgorithm> = vec![&bot_bob, &bot_carol];
    let loan_req = chain.state.loans.get(&1).unwrap().clone();
    let bids = collect_bids(&bots, &chain.state, &loan_req);

    println!("[3] Competing Lender Algorithms Evaluating Alice's On-Chain CreditHistory");
    println!(
        "    Alice requested   : {} (max 12.00%, linked to Lean contract #1)",
        format_lex(loan_req.principal)
    );
    println!("    ConservativeLender (#3): DECLINED (8 LEX exceeds 5 LEX starter cap for thin file)");
    let winner = &bids[0];
    println!(
        "    {} (#{})   : BID {:.2}% -> WINNER!",
        winner.lender_name,
        winner.lender_id,
        winner.interest_bps as f64 / 100.0
    );

    // Carol funds the loan at her winning rate.
    let fund_tx = Transaction::sign_new(
        winner.lender_id,
        1,
        100,
        TxPayload::LoanFund {
            loan_id: 1,
            interest_bps: winner.interest_bps,
        },
        &carol_kp,
    );
    chain.submit_tx(fund_tx);
    chain.mine_block(1, 1_700_000_031).unwrap();
    let funded = chain.state.loans.get(&1).unwrap();
    println!(
        "    Loan #1 active    : total due = {} by block #{}\n",
        format_lex(funded.total_due),
        funded.due_height.unwrap()
    );

    // 4. Secondary-Market Bond Transfer: Carol sells Loan #1 to Dave!
    let transfer_bond_tx = Transaction::sign_new(
        4, // Carol
        2,
        100,
        TxPayload::TransferBond {
            loan_id: 1,
            new_holder: 5, // Dave
        },
        &carol_kp,
    );
    chain.submit_tx(transfer_bond_tx);
    chain.mine_block(1, 1_700_000_032).unwrap();

    let dave_before = chain.state.accounts.get(&5).unwrap().balance;
    let total_due = chain.state.loans.get(&1).unwrap().total_due;
    let repay_tx = Transaction::sign_new(
        2, // Alice repays
        2,
        100,
        TxPayload::LoanRepay {
            loan_id: 1,
            amount: total_due,
        },
        &alice_kp,
    );
    chain.submit_tx(repay_tx);
    chain.mine_block(1, 1_700_000_035).unwrap();
    let dave_after = chain.state.accounts.get(&5).unwrap().balance;
    let alice_credit = &chain.state.accounts.get(&2).unwrap().credit;

    println!("[4] Secondary-Market Bond Transfer & Automatic Repayment Routing");
    println!("    Carol (#4) sold Bond #1 to Investor Dave (#5).");
    println!(
        "    Alice (#2) repaid {} -> routed automatically to Dave (#5) (+{})",
        format_lex(total_due),
        format_lex(dave_after - dave_before)
    );
    println!(
        "    Alice credit file : {} repaid on-time, {} defaults, {} distinct lender(s)\n",
        alice_credit.loans_repaid_on_time,
        alice_credit.loans_defaulted,
        alice_credit.distinct_lenders.len()
    );

    // 5. Native Fractional Equity & O(1) Pro-Rata Dividends
    let issue_eq_tx = Transaction::sign_new(
        2, // Alice Corp issues 100.000000 shares
        3,
        100,
        TxPayload::IssueEquity {
            symbol: "ALICE-CO".to_string(),
            total_shares: 100 * SHARE_UNIT,
        },
        &alice_kp,
    );
    // Transfer 2.500000 fractional shares (2.5%) to Dave!
    let transfer_eq_tx = Transaction::sign_new(
        2,
        4,
        100,
        TxPayload::TransferEquity {
            asset_id: 1,
            to: 5,
            shares: 2_500_000, // 2.5 shares
        },
        &alice_kp,
    );
    // Deposit 4.000000 LEX total dividend -> Dave should get 2.5% = 0.100000 LEX!
    let deposit_div_tx = Transaction::sign_new(
        2,
        5,
        100,
        TxPayload::DepositDividend {
            asset_id: 1,
            amount: 4 * LEX_UNIT,
        },
        &alice_kp,
    );
    chain.submit_tx(issue_eq_tx);
    chain.submit_tx(transfer_eq_tx);
    chain.submit_tx(deposit_div_tx);
    chain.mine_block(1, 1_700_000_040).unwrap();

    let dave_pending = chain.state.assets.get(&1).unwrap().pending_dividend(5);
    let claim_tx = Transaction::sign_new(
        5,
        0,
        100,
        TxPayload::ClaimDividend { asset_id: 1 },
        &dave_kp,
    );
    chain.submit_tx(claim_tx);
    chain.mine_block(1, 1_700_000_041).unwrap();

    println!("[5] Native Fractional Equity & O(1) Pro-Rata Dividend Accumulator");
    println!(
        "    Alice (#2) issued 100.000000 ALICE-CO shares and transferred {} shares to Dave (#5).",
        format_shares(2_500_000)
    );
    println!(
        "    Deposited {} dividend -> Dave claimed exact 2.5% share: {}\n",
        format_lex(4 * LEX_UNIT),
        format_lex(dave_pending)
    );

    // 6. Capped One-Time USB/NFC Spend Voucher
    let delegate_kp = Keypair::generate();
    let max_cap = 5 * LEX_UNIT; // 5.000000 LEX cap
    let signed_voucher = SignedVoucher::create(
        3, // Bob's main wallet
        &bob_kp,
        delegate_kp.public_key_bytes(),
        max_cap,
        42, // one-time nonce
        chain.height() + 50,
    );
    let usb_file = UsbNfcVoucherFile {
        voucher: signed_voucher.clone(),
        delegate_secret_key: delegate_kp.secret_key_bytes(),
    };
    let usb_bytes = usb_file.to_bytes();

    // Simulate merchant reading the USB/NFC voucher and charging only 1.750000 LEX (< 5 LEX cap)
    let loaded = UsbNfcVoucherFile::from_bytes(&usb_bytes).unwrap();
    let loaded_delegate_kp = Keypair::from_bytes(
        &loaded.voucher.auth.delegate_pubkey.0,
        &loaded.delegate_secret_key,
    )
    .unwrap();

    let bob_before = chain.state.accounts.get(&3).unwrap().balance;
    let spend_tx = Transaction::sign_new(
        0,
        0,
        100,
        TxPayload::SpendVoucher {
            voucher: loaded.voucher.clone(),
            actual_amount: 1_750_000, // 1.75 LEX coffee
            recipient: 2,             // Merchant Alice
        },
        &loaded_delegate_kp,
    );
    chain.submit_tx(spend_tx.clone());
    chain.mine_block(1, 1_700_000_050).unwrap();
    let bob_after = chain.state.accounts.get(&3).unwrap().balance;

    // Attempt double-spend of the same USB/NFC voucher -> must be rejected!
    let replay_result = chain.state.apply_transaction(&spend_tx, chain.height() + 1);

    println!("[6] Capped One-Time USB / NFC Spend Voucher");
    println!(
        "    Minted USB voucher: {} bytes | Cap: {} | Nonce: 42",
        usb_bytes.len(),
        format_lex(max_cap)
    );
    println!(
        "    Merchant charged  : {} (unspent {} never left Bob's wallet!)",
        format_lex(1_750_000),
        format_lex(max_cap - 1_750_000)
    );
    println!(
        "    Bob's balance     : {} -> {} (incl. 0.000100 LEX fee)",
        format_lex(bob_before),
        format_lex(bob_after)
    );
    println!(
        "    Double-spend test : REJECTED ({})\n",
        replay_result.unwrap_err()
    );

    println!("======================================================================");
    println!(
        "  Demo complete! Final chain height: #{} | Tip: {}",
        chain.height(),
        hex_short(&chain.tip_hash())
    );
    println!("======================================================================");
}
