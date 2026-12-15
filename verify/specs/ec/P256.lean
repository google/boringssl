import specs.ec.ECDSA

/-!
# Chapter 4: NIST P-256 (`secp256r1`)

**NIST P-256** (also standardized as `secp256r1` and `prime256v1`) is the
256-bit prime-field short Weierstrass elliptic curve targeting the 128-bit
security level. This chapter records its domain parameters $(p, a, b, G, n, h)$,
verifies their structural properties by exact kernel arithmetic, and
instantiates Chapter 3's curve-generic ECDSA specification to 64-byte
fixed-width P-256 signatures.

**References.**
- **NIST SP 800-186** (February 2023), **§4.2.1.3** — Curve **P-256** domain
  parameters over $\mathbb{F}_p$.
- **FIPS 186-5** (February 2023), **§6.1–§6.4** — ECDSA domain parameters,
  key generation, per-message nonce, signature generation (§6.4.1), and
  signature verification (§6.4.2).
-/

namespace Specs.EC

/-!
## 4.1 Field Prime $p$, Group Order $n$, and Cofactor $h$ (NIST SP 800-186 §4.2.1.3)

NIST chose $p$ as a **generalized Mersenne (Solinas) prime** built from signed
powers of $2^{32}$:
$$p = 2^{256} - 2^{224} + 2^{192} + 2^{96} - 1.$$
Because every term falls on a 32-bit word boundary, modular reduction can
replace expensive multi-precision division with a small sequence of word-aligned
additions and subtractions (and on 64-bit platforms, Montgomery reduction also
benefits from $p \equiv -1 \pmod{2^{64}}$, making the Montgomery inverse
$n_0 = -p^{-1} \bmod 2^{64} = 1$). The diagram below shows how the borrows in
the signed-power formula produce the 8 × 32-bit hexadecimal words of $p$.

![NIST P-256 generalized Mersenne prime 32-bit word layout](diagrams/p256-prime-layout.svg)

The curve also has **cofactor $h = \#E(\mathbb{F}_p) / n = 1$**: the entire
group $E(\mathbb{F}_p)$ has prime order $n$, leaving no non-trivial small
subgroups. Consequently, small-subgroup confinement attacks do not exist, and
every point $Q \in E(\mathbb{F}_p)$ automatically satisfies
$n \cdot Q = \mathcal{O}$. Both $p$ and $n$ are proved prime unconditionally
(without custom axioms) in `proofs/ec/algo/P256Prime.lean`.
-/

/-- The NIST P-256 prime field modulus $p$ (NIST SP 800-186 §4.2.1.3), equal to
    the generalized Mersenne prime $2^{256} - 2^{224} + 2^{192} + 2^{96} - 1$. -/
def p256_p : Nat :=
  0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff

/-- Generalized Mersenne formula for the NIST P-256 field modulus:
    $$p = 2^{256} - 2^{224} + 2^{192} + 2^{96} - 1.$$ -/
theorem p256_p_eq_formula :
    p256_p = 2 ^ 256 - 2 ^ 224 + 2 ^ 192 + 2 ^ 96 - 1 := by
  decide

/-- The prime order $n$ of the base point $G$ (and, since $h = 1$, of the full
    curve group $E(\mathbb{F}_p)$), per NIST SP 800-186 §4.2.1.3. -/
def p256_n : Nat :=
  0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551

/-- The cofactor $h = \#E(\mathbb{F}_p) / n = 1$ (NIST SP 800-186 §4.2.1.3). -/
def p256_h : Nat := 1

/-- Bit length of the field modulus $p$ and group order $n$. -/
def p256_bits : Nat := 256

/-- Fixed byte width of a P-256 field element or scalar ($256 / 8 = 32$ bytes). -/
def p256_bytes : Nat := 32

instance : NeZero p256_p := ⟨by decide⟩
instance : NeZero p256_n := ⟨by decide⟩

/-!
## 4.2 Curve Coefficients and Base Point $G$ (NIST SP 800-186 §4.2.1.3)

The linear coefficient is fixed to $a = -3 \pmod p$ for faster **Jacobian
point doubling**: the tangent numerator $3X^2 + a Z^4$ factors as
$$3X^2 - 3Z^4 = 3(X - Z^2)(X + Z^2),$$
saving field squarings and multiplications on every doubling step (which
dominates scalar multiplication).

The constant coefficient $b$ and base point $G = (G_x, G_y)$ were chosen via
the "verifiably random" SHA-1 seed-hashing procedure documented in NIST SP
800-186 §4.2.1.3 (derived from the published 160-bit seed $S$, so the curve has
no obvious special algebraic structure beyond $a = -3$).
-/

/-- Linear coefficient $a = p - 3 \equiv -3 \pmod p$. -/
def p256_a : Fp p256_p :=
  ⟨p256_p - 3, by decide⟩

/-- Constant coefficient $b \in \mathbb{F}_p$ (NIST SP 800-186 §4.2.1.3). -/
def p256_b : Fp p256_p :=
  ⟨0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b,
   by decide⟩

/-- The NIST P-256 short Weierstrass curve $y^2 = x^3 - 3x + b$ over $\mathbb{F}_p$. -/
def p256Curve : WeierstrassCurve p256_p :=
  { a := p256_a, b := p256_b }

/-- Base point $x$-coordinate $G_x \in \mathbb{F}_p$ (NIST SP 800-186 §4.2.1.3). -/
def p256_Gx : Fp p256_p :=
  ⟨0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
   by decide⟩

/-- Base point $y$-coordinate $G_y \in \mathbb{F}_p$ (NIST SP 800-186 §4.2.1.3). -/
def p256_Gy : Fp p256_p :=
  ⟨0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5,
   by decide⟩

/-- The NIST P-256 base point (generator) $G = (G_x, G_y)$. -/
def p256G : AffinePoint p256_p :=
  .affine p256_Gx p256_Gy

/-!
## 4.3 Domain Parameter Sanity Proofs

Each theorem below is checked directly by Lean's kernel:
- **$p > 3$ and $4a^3 + 27b^2 \neq 0$:** `p256Curve` is a non-singular short
  Weierstrass curve, and $G$ lies on it.
- **$p \equiv 3 \pmod 4$:** every quadratic residue $x \in \mathbb{F}_p$ has
  direct square roots $\pm x^{(p+1)/4} \bmod p$ (used in point decompression
  and hash-to-curve).
- **$n < p < 2n$:** reducing a field representative $R_x \in [0, p)$ modulo $n$
  in ECDSA requires **at most one subtraction of $n$**. By Hasse's bound, the
  difference $p - n$ is only $127$ bits wide, so the wrap-around sliver $[n, p)$
  accounts for just
  $$\frac{p - n}{p} \approx 7.70 \times 10^{-40} \approx 2^{-129.93}$$
  of all field elements — yet the implementation must still handle it correctly,
  and our formal proofs verify both cases.
-/

/-- The field modulus satisfies $p > 3$. -/
theorem p256_p_gt_three : 3 < p256_p := by decide

/-- The group order satisfies $n > 1$. -/
theorem p256_n_gt_one : 1 < p256_n := by decide

/-- The field modulus satisfies $p \equiv 3 \pmod 4$. -/
theorem p256_p_mod_four : p256_p % 4 = 3 := by decide

/-- The field modulus $p$ is exactly 256 bits wide: $2^{255} \le p < 2^{256}$. -/
theorem p256_p_bit_bounds : 2 ^ 255 ≤ p256_p ∧ p256_p < 2 ^ 256 := by decide

/-- The group order $n$ is exactly 256 bits wide: $2^{255} \le n < 2^{256}$. -/
theorem p256_n_bit_bounds : 2 ^ 255 ≤ p256_n ∧ p256_n < 2 ^ 256 := by decide

/-- The binary bit length of `p256_n` is $256$. -/
theorem bitLen_p256_n : bitLen p256_n = 256 :=
  bitLen_eq_of_bounds (k := 256) (by omega) p256_n_bit_bounds.1 p256_n_bit_bounds.2

/-- The fixed byte width of a P-256 scalar is $32$. -/
theorem byteLen_p256_n : byteLen p256_n = 32 := by
  unfold byteLen
  rw [bitLen_p256_n]

/-- For P-256, the group order $n$ is strictly less than the field prime $p$. -/
theorem p256_n_lt_p : p256_n < p256_p := by decide

/-- For P-256, $p < 2n$, so reducing any field representative $x \in [0, p)$
    modulo $n$ requires subtracting $n$ at most once. -/
theorem p256_p_lt_two_n : p256_p < 2 * p256_n := by decide

/-- The coefficient $a = p - 3$ equals $-3$ in $\mathbb{F}_p$. -/
theorem p256_a_eq_neg_three : p256_a = -(3 : Fp p256_p) := by decide

/-- The curve P-256 has nonzero discriminant:
    $\Delta = -16(4a^3 + 27b^2) \not\equiv 0 \pmod p$. -/
theorem p256_discriminant_nonzero : p256Curve.discriminant ≠ 0 := by decide

/-- Non-singularity of `p256Curve`. -/
theorem p256_isNonsingular : p256Curve.isNonsingular := p256_discriminant_nonzero

/-- The base point $G = (G_x, G_y)$ satisfies $G_y^2 = G_x^3 + a G_x + b$
    in $\mathbb{F}_p$. -/
theorem p256_generator_onCurve : p256Curve.onCurve p256G := by decide

/-!
## 4.4 Fixed-Width P-256 ECDSA Specializations (FIPS 186-5 §6.4)

Because $\mathrm{bitlen}(n) = 256 = 8 \times 32$ is byte-aligned, digest
truncation simply keeps the first 32 bytes (leaving shorter digests unchanged),
and every fixed-width signature $r \parallel s$ is exactly $2 \times 32 = 64$
bytes long.
-/

/-- For P-256 ($\mathrm{bitlen}(n) = 256 = 8 \times 32$), digest truncation
    simply takes the first 32 bytes (keeping shorter digests unchanged). -/
theorem digestToNat_p256 (digest : List UInt8) :
    digestToNat p256_n digest = fromBigEndian (digest.take 32) := by
  have h := digestToNat_eq_two_step p256_n digest
  simp only [byteLen_p256_n, bitLen_p256_n] at h
  have hle : ¬ (8 * (digest.take 32).length > 256) := by
    have := List.length_take_le 32 digest
    omega
  simpa only [hle, ↓reduceIte] using h

/-- P-256 ECDSA signature generation with explicit nonce $k \in [1, n - 1]$.
    Returns `none` when $k = 0$, $r = 0$, or $s = 0$ (requiring a fresh nonce). -/
def p256EcdsaSignWithNonce (d k : Fp p256_n) (digest : List UInt8) :
    Option (Fp p256_n × Fp p256_n) :=
  ecdsaSignWithNonce p256Curve p256G d k digest

/-- P-256 ECDSA signature generation producing a 64-byte fixed-width big-endian
    signature $r \parallel s$ (32 bytes each). -/
def p256EcdsaSignWithNonceBytes (d k : Fp p256_n) (digest : List UInt8) :
    Option (List UInt8) :=
  (p256EcdsaSignWithNonce d k digest).map fun (r, s) => encodeFixedSig r s

/-- P-256 ECDSA signature verification on decoded scalar components $(r, s)$. -/
def p256EcdsaVerify (Q : AffinePoint p256_p) (digest : List UInt8)
    (r s : Fp p256_n) : Bool :=
  ecdsaVerify p256Curve p256G Q digest r s

/-- P-256 ECDSA signature verification on a 64-byte fixed-width big-endian
    signature $r \parallel s$ (32 bytes for $r$, 32 bytes for $s$). -/
def p256EcdsaVerifyBytes (Q : AffinePoint p256_p) (digest sig : List UInt8) : Bool :=
  match decodeFixedSig p256_n sig with
  | none => false
  | some (r, s) => p256EcdsaVerify Q digest r s

/-- Every fixed-width P-256 ECDSA signature is exactly 64 bytes long. -/
theorem p256_encodeFixedSig_length (r s : Fp p256_n) :
    (encodeFixedSig r s).length = 64 := by
  rw [encodeFixedSig_length, byteLen_p256_n]

end Specs.EC
