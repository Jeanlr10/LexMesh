/-!
# LexMesh Senior-Debt / Fractional-Equity Waterfall (Template: `EquityWaterfall-v1`)

Formalizes corporate payout priority: incoming revenue pays senior bondholders
first, and only the surplus flows to fractional equity shareholders.
-/

namespace LexMesh.EquityWaterfall

structure WaterfallResult where
  paidToBondholders  : Nat
  paidToShareholders : Nat
  deriving Repr

def distributeWaterfall (revenue seniorDebtDue : Nat) : WaterfallResult :=
  let toBonds := Nat.min revenue seniorDebtDue
  let toEquity := revenue - toBonds
  { paidToBondholders := toBonds, paidToShareholders := toEquity }

/-- Safety Theorem 1: Conservation of funds (no LEX created or destroyed). -/
theorem waterfall_conserves_revenue (revenue seniorDebtDue : Nat) :
    let r := distributeWaterfall revenue seniorDebtDue
    r.paidToBondholders + r.paidToShareholders = revenue := by
  simp [distributeWaterfall]
  have h : Nat.min revenue seniorDebtDue ≤ revenue := Nat.min_le_left revenue seniorDebtDue
  omega

/-- Safety Theorem 2: Shareholders receive zero until senior bondholders are 100% paid. -/
theorem senior_debt_strict_priority (revenue seniorDebtDue : Nat) :
    let r := distributeWaterfall revenue seniorDebtDue
    r.paidToShareholders > 0 → r.paidToBondholders = seniorDebtDue := by
  simp [distributeWaterfall, Nat.min_def]
  split <;> omega

end LexMesh.EquityWaterfall
