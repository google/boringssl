import specs.ec.ECDSA

/-!
# Chapter 5: NIST P-384 (`secp384r1`)

**NIST P-384** (also standardized as `secp384r1`) is the 384-bit prime-field
short Weierstrass elliptic curve targeting the 192-bit security level. This
chapter records its domain parameters $(p, a, b, G, n, h)$, verifies their
structural properties by exact kernel arithmetic, and instantiates Chapter 3's
curve-generic ECDSA specification to 96-byte fixed-width P-384 signatures.

**References.**
- **NIST SP 800-186** (February 2023), **§4.2.1.4** — Curve **P-384** domain
  parameters over $\mathbb{F}_p$.
- **FIPS 186-5** (February 2023), **§6.1–§6.4** — ECDSA domain parameters,
  key generation, per-message nonce, signature generation (§6.4.1), and
  signature verification (§6.4.2).
-/

namespace Specs.EC

/-!
## 5.1 Field Prime $p$, Group Order $n$, and Cofactor $h$ (NIST SP 800-186 §4.2.1.4)

Like P-256, NIST chose $p$ as a **generalized Mersenne (Solinas) prime** built
from signed powers of $2^{32}$:
$$p = 2^{384} - 2^{128} - 2^{96} + 2^{32} - 1.$$
Every term sits on a 32-bit word boundary, enabling fast word-aligned modular
reduction without multi-precision division (and making the low 64-bit
Montgomery inverse compact: $p \bmod 2^{64} = 2^{32} - 1$, so
$n_0 = -p^{-1} \bmod 2^{64} = 2^{32} + 1$). The diagram below aligns the signed
powers of two directly above the 12 × 32-bit hexadecimal words of $p$, showing
how the borrows create the `fffffffe` and `00000000` words.

![NIST P-384 generalized Mersenne prime 32-bit word layout](diagrams/p384-prime-layout.svg)

The curve also has **cofactor $h = \#E(\mathbb{F}_p) / n = 1$**: the entire
group $E(\mathbb{F}_p)$ has prime order $n$, so there are no non-trivial small
subgroups, small-subgroup confinement attacks cannot occur, and every point
$Q \in E(\mathbb{F}_p)$ automatically satisfies $n \cdot Q = \mathcal{O}$. Both
$p$ and $n$ are proved prime unconditionally (without custom axioms) in
`proofs/ec/algo/P384Prime.lean`.
-/

/-- The NIST P-384 prime field modulus $p$ (NIST SP 800-186 §4.2.1.4), equal to
    the generalized Mersenne prime $2^{384} - 2^{128} - 2^{96} + 2^{32} - 1$. -/
def p384_p : Nat :=
  0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff

set_option exponentiation.threshold 512 in
/-- Generalized Mersenne formula for the NIST P-384 field modulus:
    $$p = 2^{384} - 2^{128} - 2^{96} + 2^{32} - 1.$$ -/
theorem p384_p_eq_formula :
    p384_p = 2 ^ 384 - 2 ^ 128 - 2 ^ 96 + 2 ^ 32 - 1 := by
  decide

/-- The prime order $n$ of the base point $G$ (and, since $h = 1$, of the full
    curve group $E(\mathbb{F}_p)$), per NIST SP 800-186 §4.2.1.4. -/
def p384_n : Nat :=
  0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973

/-- The cofactor $h = \#E(\mathbb{F}_p) / n = 1$ (NIST SP 800-186 §4.2.1.4). -/
def p384_h : Nat := 1

/-- Bit length of the field modulus $p$ and group order $n$. -/
def p384_bits : Nat := 384

/-- Fixed byte width of a P-384 field element or scalar ($384 / 8 = 48$ bytes). -/
def p384_bytes : Nat := 48

instance : NeZero p384_p := ⟨by decide⟩
instance : NeZero p384_n := ⟨by decide⟩

/-!
## 5.2 Curve Coefficients and Base Point $G$ (NIST SP 800-186 §4.2.1.4)

The linear coefficient is fixed to $a = -3 \pmod p$ for faster **Jacobian
point doubling**: the tangent numerator $3X^2 + a Z^4$ factors as
$$3X^2 - 3Z^4 = 3(X - Z^2)(X + Z^2),$$
saving field squarings and multiplications on every doubling step.

The constant coefficient $b$ and base point $G = (G_x, G_y)$ were chosen via
the "verifiably random" SHA-1 seed-hashing procedure documented in NIST SP
800-186 §4.2.1.4 (derived from the published 160-bit seed $S$, so the curve has
no obvious special algebraic structure beyond $a = -3$).
-/

/-- Linear coefficient $a = p - 3 \equiv -3 \pmod p$. -/
def p384_a : Fp p384_p :=
  ⟨p384_p - 3, by decide⟩

/-- Constant coefficient $b \in \mathbb{F}_p$ (NIST SP 800-186 §4.2.1.4). -/
def p384_b : Fp p384_p :=
  ⟨0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef,
   by decide⟩

/-- The NIST P-384 short Weierstrass curve $y^2 = x^3 - 3x + b$ over $\mathbb{F}_p$. -/
def p384Curve : WeierstrassCurve p384_p :=
  { a := p384_a, b := p384_b }

/-- Base point $x$-coordinate $G_x \in \mathbb{F}_p$ (NIST SP 800-186 §4.2.1.4). -/
def p384_Gx : Fp p384_p :=
  ⟨0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
   by decide⟩

/-- Base point $y$-coordinate $G_y \in \mathbb{F}_p$ (NIST SP 800-186 §4.2.1.4). -/
def p384_Gy : Fp p384_p :=
  ⟨0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f,
   by decide⟩

/-- The NIST P-384 base point (generator) $G = (G_x, G_y)$. -/
def p384G : AffinePoint p384_p :=
  .affine p384_Gx p384_Gy

/-!
## 5.3 Domain Parameter Sanity Proofs

Each theorem below is checked directly by Lean's kernel:
- **$p > 3$ and $4a^3 + 27b^2 \neq 0$:** `p384Curve` is a non-singular short
  Weierstrass curve, and $G$ lies on it.
- **$p \equiv 3 \pmod 4$:** every quadratic residue $x \in \mathbb{F}_p$ has
  direct square roots $\pm x^{(p+1)/4} \bmod p$ (used in point decompression
  and hash-to-curve).
- **$n < p < 2n$:** reducing a field representative $R_x \in [0, p)$ modulo $n$
  in ECDSA requires **at most one subtraction of $n$**. By Hasse's bound, the
  difference $p - n$ is only $190$ bits wide, so the wrap-around sliver $[n, p)$
  accounts for just
  $$\frac{p - n}{p} \approx 3.52 \times 10^{-59} \approx 2^{-194.18}$$
  of all field elements — yet the implementation must still handle it correctly,
  and our formal proofs verify both cases.
-/

/-- The field modulus satisfies $p > 3$. -/
theorem p384_p_gt_three : 3 < p384_p := by decide

/-- The group order satisfies $n > 1$. -/
theorem p384_n_gt_one : 1 < p384_n := by decide

/-- The field modulus satisfies $p \equiv 3 \pmod 4$. -/
theorem p384_p_mod_four : p384_p % 4 = 3 := by decide

set_option exponentiation.threshold 512 in
/-- The field modulus $p$ is exactly 384 bits wide: $2^{383} \le p < 2^{384}$. -/
theorem p384_p_bit_bounds : 2 ^ 383 ≤ p384_p ∧ p384_p < 2 ^ 384 := by decide

set_option exponentiation.threshold 512 in
/-- The group order $n$ is exactly 384 bits wide: $2^{383} \le n < 2^{384}$. -/
theorem p384_n_bit_bounds : 2 ^ 383 ≤ p384_n ∧ p384_n < 2 ^ 384 := by decide

set_option exponentiation.threshold 512 in
/-- The binary bit length of `p384_n` is $384$. -/
theorem bitLen_p384_n : bitLen p384_n = 384 :=
  bitLen_eq_of_bounds (k := 384) (by omega) p384_n_bit_bounds.1 p384_n_bit_bounds.2

/-- The fixed byte width of a P-384 scalar is $48$. -/
theorem byteLen_p384_n : byteLen p384_n = 48 := by
  unfold byteLen
  rw [bitLen_p384_n]

/-- For P-384, the group order $n$ is strictly less than the field prime $p$. -/
theorem p384_n_lt_p : p384_n < p384_p := by decide

/-- For P-384, $p < 2n$, so reducing any field representative $x \in [0, p)$
    modulo $n$ requires subtracting $n$ at most once. -/
theorem p384_p_lt_two_n : p384_p < 2 * p384_n := by decide

/-- The coefficient $a = p - 3$ equals $-3$ in $\mathbb{F}_p$. -/
theorem p384_a_eq_neg_three : p384_a = -(3 : Fp p384_p) := by decide

/-- The curve P-384 has nonzero discriminant:
    $\Delta = -16(4a^3 + 27b^2) \not\equiv 0 \pmod p$. -/
theorem p384_discriminant_nonzero : p384Curve.discriminant ≠ 0 := by decide

/-- Non-singularity of `p384Curve`. -/
theorem p384_isNonsingular : p384Curve.isNonsingular := p384_discriminant_nonzero

/-- The base point $G = (G_x, G_y)$ satisfies $G_y^2 = G_x^3 + a G_x + b$
    in $\mathbb{F}_p$. -/
theorem p384_generator_onCurve : p384Curve.onCurve p384G := by decide

/-!
## 5.4 Fixed-Width P-384 ECDSA Specializations (FIPS 186-5 §6.4)

Because $\mathrm{bitlen}(n) = 384 = 8 \times 48$ is byte-aligned, digest
truncation simply keeps the first 48 bytes (leaving shorter digests unchanged),
and every fixed-width signature $r \parallel s$ is exactly $2 \times 48 = 96$
bytes long.
-/

/-- For P-384 ($\mathrm{bitlen}(n) = 384 = 8 \times 48$), digest truncation
    simply takes the first 48 bytes (keeping shorter digests unchanged). -/
theorem digestToNat_p384 (digest : List UInt8) :
    digestToNat p384_n digest = fromBigEndian (digest.take 48) := by
  have h := digestToNat_eq_two_step p384_n digest
  simp only [byteLen_p384_n, bitLen_p384_n] at h
  have hle : ¬ (8 * (digest.take 48).length > 384) := by
    have := List.length_take_le 48 digest
    omega
  simpa only [hle, ↓reduceIte] using h

/-- P-384 ECDSA signature generation with explicit nonce $k \in [1, n - 1]$.
    Returns `none` when $k = 0$, $r = 0$, or $s = 0$ (requiring a fresh nonce). -/
def p384EcdsaSignWithNonce (d k : Fp p384_n) (digest : List UInt8) :
    Option (Fp p384_n × Fp p384_n) :=
  ecdsaSignWithNonce p384Curve p384G d k digest

/-- P-384 ECDSA signature generation producing a 96-byte fixed-width big-endian
    signature $r \parallel s$ (48 bytes each). -/
def p384EcdsaSignWithNonceBytes (d k : Fp p384_n) (digest : List UInt8) :
    Option (List UInt8) :=
  (p384EcdsaSignWithNonce d k digest).map fun (r, s) => encodeFixedSig r s

/-- P-384 ECDSA signature verification on decoded scalar components $(r, s)$. -/
def p384EcdsaVerify (Q : AffinePoint p384_p) (digest : List UInt8)
    (r s : Fp p384_n) : Bool :=
  ecdsaVerify p384Curve p384G Q digest r s

/-- P-384 ECDSA signature verification on a 96-byte fixed-width big-endian
    signature $r \parallel s$ (48 bytes for $r$, 48 bytes for $s$). -/
def p384EcdsaVerifyBytes (Q : AffinePoint p384_p) (digest sig : List UInt8) : Bool :=
  match decodeFixedSig p384_n sig with
  | none => false
  | some (r, s) => p384EcdsaVerify Q digest r s

/-- Every fixed-width P-384 ECDSA signature is exactly 96 bytes long. -/
theorem p384_encodeFixedSig_length (r s : Fp p384_n) :
    (encodeFixedSig r s).length = 96 := by
  rw [encodeFixedSig_length, byteLen_p384_n]

end Specs.EC
