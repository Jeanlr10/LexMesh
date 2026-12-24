use std::path::Path;
use std::process::Command;

use crate::crypto::{hash_bytes, Hash256};

pub const STANDARD_LOAN_TEMPLATE_ID: &str = "StandardLoan-v1";
pub const EQUITY_WATERFALL_TEMPLATE_ID: &str = "EquityWaterfall-v1";
pub const SPEND_VOUCHER_TEMPLATE_ID: &str = "SpendVoucher-v1";

pub const STANDARD_LOAN_SOURCE: &str = include_str!("../contracts/LexMesh/StandardLoan.lean");
pub const EQUITY_WATERFALL_SOURCE: &str = include_str!("../contracts/LexMesh/EquityWaterfall.lean");
pub const SPEND_VOUCHER_SOURCE: &str = include_str!("../contracts/LexMesh/SpendVoucher.lean");

/// Returns the canonical BLAKE3 hash of a built-in Lean 4 contract template, if known.
pub fn canonical_template_hash(template_id: &str) -> Option<Hash256> {
    match template_id {
        STANDARD_LOAN_TEMPLATE_ID => Some(hash_bytes(STANDARD_LOAN_SOURCE.as_bytes())),
        EQUITY_WATERFALL_TEMPLATE_ID => Some(hash_bytes(EQUITY_WATERFALL_SOURCE.as_bytes())),
        SPEND_VOUCHER_TEMPLATE_ID => Some(hash_bytes(SPEND_VOUCHER_SOURCE.as_bytes())),
        _ => None,
    }
}

/// Checks whether a `(template_id, doc_hash)` pair matches a verified built-in Lean 4 template.
/// Returns `Ok(true)` if it matches a built-in template, `Ok(false)` for a custom template ID,
/// and `Err(())` if it claims a built-in template ID with a mismatched/tampered `doc_hash`.
pub fn check_template_integrity(template_id: &str, doc_hash: &Hash256) -> Result<bool, ()> {
    if let Some(expected) = canonical_template_hash(template_id) {
        if &expected == doc_hash {
            Ok(true)
        } else {
            Err(())
        }
    } else {
        Ok(false)
    }
}

/// Invokes the local Lean 4 (`lake build`) verifier client-side to mechanically
/// type-check all proofs in `contracts_dir` before a wallet countersigns a contract.
pub fn verify_lean_contracts_locally(contracts_dir: &Path) -> Result<String, String> {
    let output = Command::new("lake")
        .arg("build")
        .current_dir(contracts_dir)
        .output()
        .map_err(|e| format!("failed to invoke `lake` (is Lean 4 installed?): {e}"))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    } else {
        Err(format!(
            "Lean 4 verification failed:\n{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}
