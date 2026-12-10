# LexMesh

A proof-of-concept **post-quantum, tail-emission, LoRa-friendly ledger** with native credit rails, tradable bonds, fractional equity, one-time capped USB/NFC payment vouchers, and **Lean 4** formally verified contracts.

Built in the spirit of ARPANET-style distributed centrality: lightweight enough to broadcast transactions and contract signatures over \$20 solar-powered LoRa radios, while providing mathematically unambiguous financial and contractual primitives without heavy centralized intermediaries.

## Core Primitives

1. **Post-Quantum Signatures (`FN-DSA` / Falcon-512) + Compact Account IDs**
   - Uses NIST-standardized `Falcon-512` (~666-byte detached signatures) and `BLAKE3` hashing.
   - Accounts register once to receive a 4-byte `AccountId`, keeping typical signed transactions around **~730–800 bytes**.
2. **LoRa 200-Byte MTU Framing (`src/lora.rs`)**
   - Binary wire codec with 200-byte packet fragmentation, per-chunk `CRC-16/CCITT` checksums, out-of-order reassembly, and SF7/SF12 airtime estimation.
   - Compact ~112-byte block headers fit inside a **single LoRa packet** for off-grid light clients.
3. **Perpetual Tail Emission (`src/chain.rs`)**
   - Monero-style constant block reward (`10.000000 LEX` per block forever) so mining incentives and 51%-attack resistance never decay to zero.
4. **Native Credit Bureau & Competing Lender Algorithms (`src/lender_bot.rs`)**
   - Loans are first-class ledger objects that automatically build a standardized, portable `CreditHistory` (on-time repayments, late repayments, defaults, and `distinct_lenders` to resist wash-borrowing).
   - Risk assessment is **not** hardcoded into the protocol: independent lender bots (`ConservativeLender`, `YieldSeekerLender`, or custom algorithms) compete to price and fund `LoanRequest`s.
5. **Tradable Bonds & Fractional Equity (`src/state.rs`)**
   - Active loan claims can be transferred via `TransferBond`, automatically redirecting repayments to the new bondholder.
   - Fractional equity (`1.000000` share = `1,000,000` micro-shares) supports self-custodied transfers and O(1) pull-based pro-rata dividend accumulators.
6. **Capped One-Time USB / NFC Vouchers (`src/tx.rs`)**
   - Mint a portable `voucher.lex` authorization (`max_amount`, `one_time_nonce`, `expiry_height`, ephemeral delegate key).
   - Unspent change never leaves the issuer's main wallet, and the nonce is permanently burned after a single spend.
7. **Postage-Paid Certified Mail & Lean 4 Formal Contracts (`contracts/`)**
   - Wallets anchor bilateral contract hashes on-chain (paying anti-spam postage) referencing pre-proven **Lean 4** contract templates (`StandardLoan.lean`, `EquityWaterfall.lean`, `SpendVoucher.lean`) verified client-side before countersigning.

## Quick Start

```bash
# Run the full end-to-end demo (PoW, LoRa framing, Lean contract anchor,
# competing lender bots, bond transfer, fractional dividends, USB/NFC voucher)
cargo run -- demo

# Run all unit & integration tests
cargo test

# Benchmark a Falcon-512 signed transaction over 200-byte LoRa frames
cargo run -- lora-stats

# Mint and inspect a portable USB/NFC voucher file
cargo run -- voucher-mint --issuer 1 --max-lex 25 --nonce 7 --expiry 500 --out coffee.lex
cargo run -- voucher-inspect coffee.lex
```

## Verifying the Lean 4 Contract Templates

If you have [Lean 4](https://lean-lang.org/) (`elan` / `lake`) installed:

```bash
cd contracts
lake build
```

This mechanically verifies the safety theorems in:
- `contracts/LexMesh/StandardLoan.lean` (no overpayment, repayment routes strictly to current bondholder, bond transfers preserve debt)
- `contracts/LexMesh/EquityWaterfall.lean` (revenue conservation, senior bondholders paid strictly before equity)
- `contracts/LexMesh/SpendVoucher.lean` (strict `max_amount` cap enforcement, double-spend impossibility)

## License

MIT
