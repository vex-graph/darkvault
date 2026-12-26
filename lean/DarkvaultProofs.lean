/-
  DarkvaultProofs.lean
  Formal Lean 4 invariants for vex.security (darkvault).
  Zero external dependencies (compiles with vanilla `lean` installed via elan).
-/

namespace Darkvault

/-- Fixed-bucket padded size matching VexFrame.paddedSize in vault/VexFrame.vex. -/
def fixedPaddedSize (bucket payloadLen : Nat) : Nat :=
  let innerMin := 4 + payloadLen
  if bucket = 0 then
    0
  else
    let rem := innerMin % bucket
    if rem = 0 then innerMin else innerMin + (bucket - rem)

/--
  Theorem 1 (Length-Hiding Fixed Bucket):
  Any two messages that fit within a single bucket (4 + len <= bucket)
  produce the exact same padded inner size == bucket.
  For example, "hello" (5 bytes) and a 900-byte message both pad to 1024 bytes.
-/
theorem fixed_bucket_hides_length
    (bucket len1 len2 : Nat)
    (hbucket : bucket > 0)
    (h1 : 4 + len1 ≤ bucket)
    (h2 : 4 + len2 ≤ bucket) :
    fixedPaddedSize bucket len1 = fixedPaddedSize bucket len2 := by
  have helper : ∀ l : Nat, 4 + l ≤ bucket → fixedPaddedSize bucket l = bucket := by
    intro l hl
    unfold fixedPaddedSize
    have hne : bucket ≠ 0 := Nat.ne_of_gt hbucket
    simp only [hne, ↓reduceIte]
    cases Nat.eq_or_lt_of_le hl with
    | inl heq =>
      rw [heq, Nat.mod_self]
      simp
    | inr hlt =>
      have hmod : (4 + l) % bucket = 4 + l := Nat.mod_eq_of_lt hlt
      have hpos : 4 + l ≠ 0 := by omega
      rw [hmod]
      simp only [hpos, ↓reduceIte]
      omega
  rw [helper len1 h1, helper len2 h2]

/--
  Theorem 1b (Fixed-Bucket Lower Bound):
  For any positive bucket size, fixedPaddedSize never truncates the 4-byte
  length prefix plus payload.
-/
theorem fixed_bucket_covers_payload
    (bucket payloadLen : Nat)
    (hbucket : bucket > 0) :
    4 + payloadLen ≤ fixedPaddedSize bucket payloadLen := by
  unfold fixedPaddedSize
  have hne : bucket ≠ 0 := Nat.ne_of_gt hbucket
  simp only [hne, ↓reduceIte]
  split
  · omega
  · have hlt : (4 + payloadLen) % bucket < bucket := Nat.mod_lt _ hbucket
    omega

/-- Padme rounding step: round length up to a multiple of `step` (power of two). -/
def alignUp (length step : Nat) : Nat :=
  if step = 0 then length
  else
    let rem := length % step
    if rem = 0 then length else length + (step - rem)

/-- Padme padded size with minimum floor bucket matching VexFrame.paddedSize. -/
def padmeWithFloor (bucket length step : Nat) : Nat :=
  max (alignUp length step) bucket

/--
  Theorem 2 (Padme Floor & Overhead Bound):
  Padme rounding with floor `bucket` always covers the inner plaintext length
  AND never exceeds `max (length + step) bucket`.
-/
theorem padme_floor_bounds
    (bucket length step : Nat)
    (hstep : step > 0) :
    length ≤ padmeWithFloor bucket length step ∧
    padmeWithFloor bucket length step ≤ max (length + step) bucket := by
  have halign : length ≤ alignUp length step ∧ alignUp length step ≤ length + step := by
    unfold alignUp
    have hne : step ≠ 0 := Nat.ne_of_gt hstep
    simp only [hne, ↓reduceIte]
    split
    · omega
    · have hlt : length % step < step := Nat.mod_lt length hstep
      omega
  unfold padmeWithFloor
  constructor
  · omega
  · omega

/-- Abstract state of VexKeyslotTable's active slot counter. -/
structure KeyslotState where
  activeCount : Nat
  invariant   : activeCount ≥ 1

/-- Revoke transition mirroring VexKeyslotTable.revoke in vault/VexKeyslotTable.vex. -/
def revokeSlot (s : KeyslotState) : KeyslotState :=
  if h : s.activeCount > 1 then
    { activeCount := s.activeCount - 1, invariant := by omega }
  else
    s

/--
  Theorem 3 (Physical-Only Never-Zero Invariant):
  No sequence of revokeSlot calls can ever drop activeCount below 1.
-/
theorem revoke_preserves_nonzero (s : KeyslotState) :
    (revokeSlot s).activeCount ≥ 1 :=
  (revokeSlot s).invariant

/-- Enroll transition mirroring VexKeyslotTable.enroll. -/
def enrollSlot (s : KeyslotState) : KeyslotState :=
  { activeCount := s.activeCount + 1, invariant := by have := s.invariant; omega }

theorem enroll_preserves_nonzero (s : KeyslotState) :
    (enrollSlot s).activeCount ≥ 1 :=
  (enrollSlot s).invariant

/-- Abstract state of one VexBurnBook slot. -/
structure BurnSlot where
  burned : Bool

def consumeBurnSlot (slot : BurnSlot) : Bool × BurnSlot :=
  if slot.burned then
    (false, slot)
  else
    (true, { burned := true })

/--
  Theorem 4 (Burn Monotonicity & Single-Use):
  Consuming an unburned slot succeeds once, and consuming the resulting slot
  a second time is guaranteed to return false.
-/
theorem burn_single_use (slot : BurnSlot) (h : slot.burned = false) :
    let (ok1, slot1) := consumeBurnSlot slot
    let (ok2, _) := consumeBurnSlot slot1
    ok1 = true ∧ ok2 = false := by
  simp [consumeBurnSlot, h]

/-- Abstract replay-floor state mirroring VexOtp in vault/VexOtp.vex. -/
structure RollingOtpState where
  hasAccepted      : Bool
  lastAcceptedStep : Nat

/-- Step admission check mirroring VexOtp.verify's replay guard. -/
def admitOtpStep (s : RollingOtpState) (step : Nat) : Bool × RollingOtpState :=
  if s.hasAccepted && step ≤ s.lastAcceptedStep then
    (false, s)
  else
    (true, { hasAccepted := true, lastAcceptedStep := step })

/--
  Theorem 5 (Rolling OTP Monotonic Replay Rejection):
  Once a step is accepted, any subsequent verification at the same or earlier
  step (step2 <= step) is guaranteed to be rejected.
-/
theorem rolling_otp_no_replay
    (s : RollingOtpState)
    (step step2 : Nat)
    (hAdmit : (admitOtpStep s step).1 = true)
    (hle : step2 ≤ step) :
    (admitOtpStep (admitOtpStep s step).2 step2).1 = false := by
  unfold admitOtpStep at hAdmit ⊢
  split at hAdmit
  · contradiction
  · rename_i hcond
    simp [hcond, hle]

/--
  Theorem 6 (HKDF Domain Separation Disjointness):
  Distinct subsystem domain labels always produce distinct HKDF info inputs,
  so subsystem keys (vex.wire.v1, vex.darkbase.v1, etc.) never collide on input.
-/
theorem hkdf_domain_separation
    (d1 d2 : String)
    (hne : d1 ≠ d2) :
    "darkvault." ++ d1 ≠ "darkvault." ++ d2 := by
  intro heq
  apply hne
  have hbytes : ("darkvault." ++ d1).toList = ("darkvault." ++ d2).toList :=
    congrArg String.toList heq
  simp only [String.toList_append] at hbytes
  have hlist : d1.toList = d2.toList := List.append_cancel_left hbytes
  exact String.ext hlist

end Darkvault
