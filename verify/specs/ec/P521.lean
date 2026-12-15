import specs.ec.ECDSA

/-!
# Chapter 6: NIST P-521 (`secp521r1`)

**NIST P-521** (also standardized as `secp521r1`) is the 521-bit prime-field
short Weierstrass elliptic curve targeting the 256-bit security level. This
chapter records its domain parameters $(p, a, b, G, n, h)$, verifies their
structural properties by exact kernel arithmetic, and instantiates Chapter 3's
curve-generic ECDSA specification to 132-byte fixed-width P-521 signatures —
including the 7-bit right shift required because $521$ is not a multiple of $8$.

**References.**
- **NIST SP 800-186** (February 2023), **§4.2.1.5** — Curve **P-521** domain
  parameters over $\mathbb{F}_p$.
- **FIPS 186-5** (February 2023), **§6.1–§6.4** — ECDSA domain parameters,
  key generation, per-message nonce, signature generation (§6.4.1), and
  signature verification (§6.4.2).
-/

namespace Specs.EC

/-!
## 6.1 Field Prime $p$, Group Order $n$, and Cofactor $h$ (NIST SP 800-186 §4.2.1.5)

Unlike P-256 and P-384 (which use generalized Mersenne primes), NIST P-521 uses
a **true Mersenne prime**:
$$p = 2^{521} - 1.$$
In binary, $p$ consists of $521$ consecutive one-bits with no interior borrows.
In particular, $p \equiv -1 \pmod{2^{64}}$, so its low 64-bit Montgomery inverse
is simply $n_0 = -p^{-1} \bmod 2^{64} = 1$, and because $2^{521} \equiv 1
\pmod p$, the 9-limb Montgomery radix $R = 2^{576}$ reduces to $2^{55} \bmod p$.

Because $521$ is neither a multiple of $64$ nor a multiple of $8$:
- In **64-bit limb form**, $p$ occupies $\lceil 521 / 64 \rceil = 9$ limbs
  ($576$ bits): eight all-ones limbs and a 9-bit top limb `0x1ff` with $55$
  leading zero bits.
- In **fixed-width big-endian byte form**, $p$ and every scalar in
  $\mathbb{F}_n$ occupy $\lceil 521 / 8 \rceil = 66$ bytes ($528$ bits), with
  $7$ leading zero bits in the most-significant byte (`0x00` or `0x01`).

![NIST P-521 Mersenne prime 9 × 64-bit limb and 66-byte encoding layout](diagrams/p521-prime-layout.svg)

The curve also has **cofactor $h = \#E(\mathbb{F}_p) / n = 1$**: the entire
group $E(\mathbb{F}_p)$ has prime order $n$, so there are no non-trivial small
subgroups, small-subgroup confinement attacks cannot occur, and every point
$Q \in E(\mathbb{F}_p)$ automatically satisfies $n \cdot Q = \mathcal{O}$. Both
$p$ and $n$ are proved prime unconditionally (without custom axioms) in
`proofs/ec/algo/P521Prime.lean`.
-/

/-- The NIST P-521 prime field modulus $p$ (NIST SP 800-186 §4.2.1.5), equal to
    the Mersenne prime $2^{521} - 1$. -/
def p521_p : Nat :=
  0x01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff

private theorem two_pow_split3 (a b c d : Nat) (h : d = a + b + c) :
    2 ^ d = 2 ^ a * 2 ^ b * 2 ^ c := by
  subst h
  rw [Nat.pow_add, Nat.pow_add]

private theorem two_pow_520_eq :
    2 ^ 520 = 2 ^ 256 * 2 ^ 256 * 2 ^ 8 :=
  two_pow_split3 256 256 8 520 rfl

private theorem two_pow_521_eq :
    2 ^ 521 = 2 ^ 256 * 2 ^ 256 * 2 ^ 9 :=
  two_pow_split3 256 256 9 521 rfl

/-- Mersenne formula for the NIST P-521 field modulus:
    $$p = 2^{521} - 1.$$ -/
theorem p521_p_eq_mersenne : p521_p = 2 ^ 521 - 1 := by
  rw [two_pow_521_eq]
  decide

/-- The prime order $n$ of the base point $G$ (and, since $h = 1$, of the full
    curve group $E(\mathbb{F}_p)$), per NIST SP 800-186 §4.2.1.5. -/
def p521_n : Nat :=
  0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409

/-- The cofactor $h = \#E(\mathbb{F}_p) / n = 1$ (NIST SP 800-186 §4.2.1.5). -/
def p521_h : Nat := 1

/-- Bit length of the field modulus $p$ and group order $n$. -/
def p521_bits : Nat := 521

/-- Fixed byte width of a P-521 field element or scalar
    ($\lceil 521 / 8 \rceil = 66$ bytes, with $7$ leading zero bits). -/
def p521_bytes : Nat := 66

instance : NeZero p521_p := ⟨by decide⟩
instance : NeZero p521_n := ⟨by decide⟩

/-!
## 6.2 Curve Coefficients and Base Point $G$ (NIST SP 800-186 §4.2.1.5)

The linear coefficient is fixed to $a = -3 \pmod p$ for faster **Jacobian
point doubling**: the tangent numerator $3X^2 + a Z^4$ factors as
$$3X^2 - 3Z^4 = 3(X - Z^2)(X + Z^2),$$
saving field squarings and multiplications on every doubling step.

The constant coefficient $b$ and base point $G = (G_x, G_y)$ were chosen via
the "verifiably random" SHA-1 seed-hashing procedure documented in NIST SP
800-186 §4.2.1.5 (derived from the published 160-bit seed $S$, so the curve has
no obvious special algebraic structure beyond $a = -3$).
-/

/-- Linear coefficient $a = p - 3 \equiv -3 \pmod p$. -/
def p521_a : Fp p521_p :=
  ⟨p521_p - 3, by decide⟩

/-- Constant coefficient $b \in \mathbb{F}_p$ (NIST SP 800-186 §4.2.1.5). -/
def p521_b : Fp p521_p :=
  ⟨0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00,
   by decide⟩

/-- The NIST P-521 short Weierstrass curve $y^2 = x^3 - 3x + b$ over $\mathbb{F}_p$. -/
def p521Curve : WeierstrassCurve p521_p :=
  { a := p521_a, b := p521_b }

/-- Base point $x$-coordinate $G_x \in \mathbb{F}_p$ (NIST SP 800-186 §4.2.1.5). -/
def p521_Gx : Fp p521_p :=
  ⟨0x00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66,
   by decide⟩

/-- Base point $y$-coordinate $G_y \in \mathbb{F}_p$ (NIST SP 800-186 §4.2.1.5). -/
def p521_Gy : Fp p521_p :=
  ⟨0x011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650,
   by decide⟩

/-- The NIST P-521 base point (generator) $G = (G_x, G_y)$. -/
def p521G : AffinePoint p521_p :=
  .affine p521_Gx p521_Gy

/-!
## 6.3 Domain Parameter Sanity Proofs

Each theorem below is checked directly by Lean's kernel:
- **$p > 3$ and $4a^3 + 27b^2 \neq 0$:** `p521Curve` is a non-singular short
  Weierstrass curve, and $G$ lies on it.
- **$p \equiv 3 \pmod 4$:** every quadratic residue $x \in \mathbb{F}_p$ has
  direct square roots $\pm x^{(p+1)/4} \bmod p$ (used in point decompression
  and hash-to-curve).
- **$n < p < 2n$:** reducing a field representative $R_x \in [0, p)$ modulo $n$
  in ECDSA requires **at most one subtraction of $n$**. By Hasse's bound, the
  difference $p - n$ is only $259$ bits wide, so the wrap-around sliver $[n, p)$
  accounts for just
  $$\frac{p - n}{p} \approx 9.58 \times 10^{-80} \approx 2^{-262.49}$$
  of all field elements — yet the implementation must still handle it correctly,
  and our formal proofs verify both cases.
-/

/-- The field modulus satisfies $p > 3$. -/
theorem p521_p_gt_three : 3 < p521_p := by decide

/-- The group order satisfies $n > 1$. -/
theorem p521_n_gt_one : 1 < p521_n := by decide

/-- The field modulus satisfies $p \equiv 3 \pmod 4$. -/
theorem p521_p_mod_four : p521_p % 4 = 3 := by decide

/-- The field modulus $p$ is exactly 521 bits wide: $2^{520} \le p < 2^{521}$. -/
theorem p521_p_bit_bounds : 2 ^ 520 ≤ p521_p ∧ p521_p < 2 ^ 521 := by
  rw [two_pow_520_eq, two_pow_521_eq]
  decide

/-- The group order $n$ is exactly 521 bits wide: $2^{520} \le n < 2^{521}$. -/
theorem p521_n_bit_bounds : 2 ^ 520 ≤ p521_n ∧ p521_n < 2 ^ 521 := by
  rw [two_pow_520_eq, two_pow_521_eq]
  decide

/-- The binary bit length of `p521_n` is $521$. -/
theorem bitLen_p521_n : bitLen p521_n = 521 := by
  have hlo : 2 ^ (521 - 1) ≤ p521_n := by
    rw [show (521 - 1 : Nat) = 520 from rfl]
    exact p521_n_bit_bounds.1
  exact bitLen_eq_of_bounds (k := 521) (by omega) hlo p521_n_bit_bounds.2

/-- The fixed byte width of a P-521 scalar is $66$. -/
theorem byteLen_p521_n : byteLen p521_n = 66 := by
  delta byteLen
  rw [bitLen_p521_n]

/-- For P-521, the group order $n$ is strictly less than the field prime $p$. -/
theorem p521_n_lt_p : p521_n < p521_p := by decide

/-- For P-521, $p < 2n$, so reducing any field representative $x \in [0, p)$
    modulo $n$ requires subtracting $n$ at most once. -/
theorem p521_p_lt_two_n : p521_p < 2 * p521_n := by decide

/-- The coefficient $a = p - 3$ equals $-3$ in $\mathbb{F}_p$. -/
theorem p521_a_eq_neg_three : p521_a = -(3 : Fp p521_p) := by decide

/-- The curve P-521 has nonzero discriminant:
    $\Delta = -16(4a^3 + 27b^2) \not\equiv 0 \pmod p$. -/
theorem p521_discriminant_nonzero : p521Curve.discriminant ≠ 0 := by decide

/-- Non-singularity of `p521Curve`. -/
theorem p521_isNonsingular : p521Curve.isNonsingular := p521_discriminant_nonzero

/-- The base point $G = (G_x, G_y)$ satisfies $G_y^2 = G_x^3 + a G_x + b$
    in $\mathbb{F}_p$. -/
theorem p521_generator_onCurve : p521Curve.onCurve p521G := by decide

/-!
## 6.4 Fixed-Width P-521 ECDSA Specializations (FIPS 186-5 §6.4)

Unlike P-256 and P-384, $\mathrm{bitlen}(n) = 521$ is **not** byte-aligned:
$8 \times 65 = 520 < 521 < 528 = 8 \times 66$. Consequently, FIPS 186-5 §6.4
digest truncation splits into two cases (matching `digest_to_scalar` in
`crypto/fipsmodule/ecdsa/ecdsa.cc.inc`, which shifts right by
`8 - (521 & 0x7) = 7` bits):

- **$|H| \ge 66$ bytes ($8|H| \ge 528 > 521$):** keep the first $66$ bytes
  ($528$ bits) and discard the $528 - 521 = 7$ least-significant bits by
  dividing by $2^7 = 128$ (equivalently, `>>> 7` via
  `Nat.shiftRight_eq_div_pow`), then reduce modulo $n$ (at most one subtraction
  of $n$).
- **$|H| \le 65$ bytes ($8|H| \le 520 < 521$):** retain all bytes unchanged with
  no shift. This covers standard SHA-512 ($64$ bytes $= 512$ bits), whose
  integer value is strictly less than $2^{512} < 2^{520} \le n$ and therefore
  already reduced modulo $n$.

Every fixed-width signature $r \parallel s$ is exactly $2 \times 66 = 132$ bytes
long.
-/

/-- Two-case characterization of FIPS 186-5 §6.4 digest truncation for P-521
    ($\mathrm{bitlen}(n) = 521$, $\mathrm{byteLen}(n) = 66$): digests of at
    least $66$ bytes are truncated to $66$ bytes and shifted right by
    $8 \cdot 66 - 521 = 7$ bits; shorter digests ($\le 65$ bytes) are kept
    unchanged. -/
theorem digestToNat_p521 (digest : List UInt8) :
    digestToNat p521_n digest =
      if 66 ≤ digest.length then
        fromBigEndian (digest.take 66) / 2 ^ 7
      else
        fromBigEndian digest := by
  have h := digestToNat_eq_two_step p521_n digest
  simp only [byteLen_p521_n, bitLen_p521_n] at h
  by_cases hlen : 66 ≤ digest.length
  · have ht : (digest.take 66).length = 66 := List.length_take_of_le hlen
    rw [h, ht, ite_eq_left (by decide : 8 * 66 > 521), ite_eq_left hlen]
  · have hle : digest.length ≤ 66 := by omega
    have ht : digest.take 66 = digest := List.take_of_length_le hle
    have hngt : ¬ (8 * digest.length > 521) := by omega
    rw [h, ht, ite_eq_right hngt, ite_eq_right hlen]

/-- For a digest of at least $66$ bytes, P-521 digest truncation takes the first
    $66$ bytes and shifts right by $7$ bits (retaining the leftmost $521$ bits). -/
theorem digestToNat_p521_of_ge {digest : List UInt8} (hlen : 66 ≤ digest.length) :
    digestToNat p521_n digest = fromBigEndian (digest.take 66) / 2 ^ 7 := by
  rw [digestToNat_p521, ite_eq_left hlen]

/-- For a digest of fewer than $66$ bytes (at most $520$ bits, including 64-byte
    SHA-512), P-521 digest truncation retains the full digest unshifted. -/
theorem digestToNat_p521_of_lt {digest : List UInt8} (hlen : digest.length < 66) :
    digestToNat p521_n digest = fromBigEndian digest := by
  rw [digestToNat_p521, ite_eq_right (Nat.not_le.mpr hlen)]

/-- Two-case characterization of `digestToScalar p521_n`, reducing the
    truncated (and, when $|H| \ge 66$, 7-bit right-shifted) digest modulo
    `p521_n`. -/
theorem digestToScalar_p521 (digest : List UInt8) :
    digestToScalar p521_n digest =
      Fp.ofNat p521_n
        (if 66 ≤ digest.length then
          fromBigEndian (digest.take 66) / 2 ^ 7
        else
          fromBigEndian digest) := by
  delta digestToScalar
  rw [digestToNat_p521]

/-- For a digest of at least $66$ bytes, `digestToScalar p521_n` takes the first
    $66$ bytes, shifts right by $7$ bits, and reduces modulo `p521_n`. -/
theorem digestToScalar_p521_of_ge {digest : List UInt8} (hlen : 66 ≤ digest.length) :
    digestToScalar p521_n digest =
      Fp.ofNat p521_n (fromBigEndian (digest.take 66) / 2 ^ 7) := by
  rw [digestToScalar_p521, ite_eq_left hlen]

/-- P-521 ECDSA signature generation with explicit nonce $k \in [1, n - 1]$.
    Returns `none` when $k = 0$, $r = 0$, or $s = 0$ (requiring a fresh nonce). -/
def p521EcdsaSignWithNonce (d k : Fp p521_n) (digest : List UInt8) :
    Option (Fp p521_n × Fp p521_n) :=
  ecdsaSignWithNonce p521Curve p521G d k digest

/-- P-521 ECDSA signature generation producing a 132-byte fixed-width big-endian
    signature $r \parallel s$ (66 bytes each). -/
def p521EcdsaSignWithNonceBytes (d k : Fp p521_n) (digest : List UInt8) :
    Option (List UInt8) :=
  (p521EcdsaSignWithNonce d k digest).map fun (r, s) => encodeFixedSig r s

/-- P-521 ECDSA signature verification on decoded scalar components $(r, s)$. -/
def p521EcdsaVerify (Q : AffinePoint p521_p) (digest : List UInt8)
    (r s : Fp p521_n) : Bool :=
  ecdsaVerify p521Curve p521G Q digest r s

/-- P-521 ECDSA signature verification on a 132-byte fixed-width big-endian
    signature $r \parallel s$ (66 bytes for $r$, 66 bytes for $s$). -/
def p521EcdsaVerifyBytes (Q : AffinePoint p521_p) (digest sig : List UInt8) : Bool :=
  match decodeFixedSig p521_n sig with
  | none => false
  | some (r, s) => p521EcdsaVerify Q digest r s

/-- Every fixed-width P-521 ECDSA signature is exactly 132 bytes long. -/
theorem p521_encodeFixedSig_length (r s : Fp p521_n) :
    (encodeFixedSig r s).length = 132 := by
  rw [encodeFixedSig_length, byteLen_p521_n]

end Specs.EC
