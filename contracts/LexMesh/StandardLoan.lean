/-!
# LexMesh Standard Loan & Transferable Bond Contract (Template: `StandardLoan-v1`)

Formalizes a fixed-rate loan whose creditor claim can be transferred on a
secondary market (turning the loan into a tradable bond), and proves core
safety invariants checked client-side before countersigning.
-/

namespace LexMesh.StandardLoan

structure LoanState where
  borrower    : Nat
  bondholder  : Nat
  totalDue    : Nat
  repaid      : Nat
  h_bounded   : repaid ≤ totalDue
  deriving Repr

/-- Clamped repayment: pays `min amount remaining` to the current bondholder. -/
def repay (s : LoanState) (amount : Nat) : LoanState × (Nat × Nat) :=
  let remaining := s.totalDue - s.repaid
  let paid := Nat.min amount remaining
  let next : LoanState := {
    borrower   := s.borrower
    bondholder := s.bondholder
    totalDue   := s.totalDue
    repaid     := s.repaid + paid
    h_bounded  := by
      have h1 : paid ≤ remaining := Nat.min_le_right amount remaining
      have h2 : s.repaid ≤ s.totalDue := s.h_bounded
      omega
  }
  (next, (s.bondholder, paid))

/-- Transfers the creditor position (bond) to a new holder without altering debt. -/
def transferBond (s : LoanState) (newHolder : Nat) : LoanState :=
  { s with bondholder := newHolder }

/-- Safety Theorem 1: A borrower can never be forced to overpay beyond `totalDue`. -/
theorem repay_no_overpayment (s : LoanState) (amount : Nat) :
    (repay s amount).1.repaid ≤ s.totalDue :=
  (repay s amount).1.h_bounded

/-- Safety Theorem 2: Repayment always routes to the current bondholder. -/
theorem repay_credits_current_bondholder (s : LoanState) (amount : Nat) :
    (repay s amount).2.1 = s.bondholder :=
  rfl

/-- Safety Theorem 3: Secondary-market bond transfers never alter `totalDue` or `repaid`. -/
theorem transferBond_preserves_debt (s : LoanState) (newHolder : Nat) :
    (transferBond s newHolder).totalDue = s.totalDue ∧
    (transferBond s newHolder).repaid = s.repaid :=
  ⟨rfl, rfl⟩

end LexMesh.StandardLoan
