/-!
# LexMesh Capped One-Time USB/NFC Spend Voucher (Template: `SpendVoucher-v1`)

Formalizes a delegated, single-use bearer payment authorization with a strict
maximum spending limit and expiration block height.
-/

namespace LexMesh.SpendVoucher

structure VoucherState where
  issuer       : Nat
  maxAmount    : Nat
  expiryHeight : Nat
  spent        : Bool
  deriving Repr

def spendVoucher (v : VoucherState) (actualAmount currentHeight : Nat) :
    Option (VoucherState × Nat) :=
  if v.spent then
    none
  else if currentHeight > v.expiryHeight then
    none
  else if actualAmount = 0 ∨ actualAmount > v.maxAmount then
    none
  else
    some ({ v with spent := true }, actualAmount)

/-- Safety Theorem 1: Any accepted voucher spend strictly obeys `maxAmount`. -/
theorem spend_respects_cap (v v' : VoucherState) (amt height paid : Nat)
    (h : spendVoucher v amt height = some (v', paid)) :
    paid ≤ v.maxAmount := by
  unfold spendVoucher at h
  split at h
  · cases h
  · split at h
    · cases h
    · split at h
      · cases h
      · injection h with h_eq
        have h_paid : amt = paid := congrArg Prod.snd h_eq
        omega

/-- Safety Theorem 2: Double-spending a voucher is impossible once redeemed. -/
theorem spend_is_one_time (v v' : VoucherState) (amt1 amt2 h1 h2 paid : Nat)
    (h : spendVoucher v amt1 h1 = some (v', paid)) :
    spendVoucher v' amt2 h2 = none := by
  unfold spendVoucher at h
  split at h
  · cases h
  · split at h
    · cases h
    · split at h
      · cases h
      · injection h with h_eq
        have h_state : { v with spent := true } = v' := congrArg Prod.fst h_eq
        subst h_state
        simp [spendVoucher]

end LexMesh.SpendVoucher
