import Std

/- The order-v1 amount contract (INV-05). These proofs cover only the pure
   integer oracle, not the CLI parser, Rust code, or database behavior. -/
namespace LocalOrder

def maxQuantity : Int := 2147483647
def maxAmount : Int := 9223372036854775807

abbrev AmountBounds (quantity unitPriceMinor : Int) : Prop :=
  1 ≤ quantity ∧ quantity ≤ maxQuantity ∧
  0 ≤ unitPriceMinor ∧ unitPriceMinor ≤ maxAmount ∧
  quantity * unitPriceMinor ≤ maxAmount

def amountOracle (quantity unitPriceMinor : Int) : Option Int :=
  if AmountBounds quantity unitPriceMinor then
    some (quantity * unitPriceMinor)
  else
    none

theorem amountOracle_eq_some_iff (quantity unitPriceMinor amount : Int) :
    amountOracle quantity unitPriceMinor = some amount ↔
      AmountBounds quantity unitPriceMinor ∧ amount = quantity * unitPriceMinor := by
  by_cases bounds : AmountBounds quantity unitPriceMinor
  · rw [amountOracle, if_pos bounds]
    constructor
    · intro accepted
      exact ⟨bounds, (Option.some.inj accepted).symm⟩
    · intro valid
      exact congrArg some valid.2.symm
  · rw [amountOracle, if_neg bounds]
    constructor
    · intro accepted
      cases accepted
    · intro valid
      exact (bounds valid.1).elim

theorem amountOracle_total_bounds {quantity unitPriceMinor amount : Int}
    (accepted : amountOracle quantity unitPriceMinor = some amount) :
    0 ≤ amount ∧ amount ≤ maxAmount := by
  obtain ⟨⟨quantityLower, _, priceLower, _, totalUpper⟩, amountEq⟩ :=
    (amountOracle_eq_some_iff quantity unitPriceMinor amount).mp accepted
  rw [amountEq]
  cases quantity with
  | negSucc q => cases quantityLower
  | ofNat q =>
    cases unitPriceMinor with
    | negSucc p => cases priceLower
    | ofNat p => exact ⟨Int.ofNat_nonneg (q * p), totalUpper⟩

end LocalOrder

private def parseMagnitude? (digits : List Char) : Option Nat :=
  if !digits.isEmpty && digits.all Char.isDigit then
    some (digits.foldl (fun n d => n * 10 + (d.toNat - '0'.toNat)) 0)
  else
    none

private def parseInt? (arg : String) : Option Int :=
  match arg.toList with
  | '-' :: digits => (parseMagnitude? digits).map (fun n => -(Int.ofNat n))
  | '+' :: digits => (parseMagnitude? digits).map Int.ofNat
  | digits => (parseMagnitude? digits).map Int.ofNat

private def parsePairs? (args : List String) : Option (List (Int × Int)) :=
  go args []
where
  go : List String → List (Int × Int) → Option (List (Int × Int))
    | [], pairs => some pairs.reverse
    | q :: p :: rest, pairs => do
      let quantity ← parseInt? q
      let price ← parseInt? p
      go rest ((quantity, price) :: pairs)
    | [_], _ => none

-- Use `lean --run -- spec/lean/LocalOrder.lean ...` to pass negative arguments.
def main (args : List String) : IO UInt32 := do
  match parsePairs? args with
  | none =>
    IO.eprintln "expected pairs of signed decimal integers: quantity unit_price_minor"
    return 2
  | some pairs =>
    for (quantity, price) in pairs do
      match LocalOrder.amountOracle quantity price with
      | some amount => IO.println s!"ok:{amount}"
      | none => IO.println "reject"
    return 0
