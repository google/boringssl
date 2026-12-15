import specs.ec.Field

/-!
# Chapter 2: Short Weierstrass Elliptic Curves over $\mathbb{F}_p$

An **elliptic curve** in short Weierstrass form over a prime field
$\mathbb{F}_p$ ($p > 3$) is the set of solutions to a depressed cubic equation
together with one idealized **point at infinity** $\mathcal{O}$:
$$E(\mathbb{F}_p) = \{\, (x, y) \in \mathbb{F}_p^2 \mid y^2 = x^3 + ax + b \,\} \cup \{\mathcal{O}\}.$$
When $p > 3$, both $2$ and $3$ are invertible in $\mathbb{F}_p$, so every
general Weierstrass cubic can be transformed into this short form by completing
the square in $y$ (dividing by $2$) and depressing the cubic in $x$ (dividing
by $3$).

This chapter defines the curve equation, non-singularity, the affine
chord-and-tangent addition law, and canonical scalar multiplication, and proves
that the group operations keep points on the curve.

**References.**
- **NIST SP 800-186** (February 2023), *Recommendations for Discrete
  Logarithm-based Cryptography: Elliptic Curve Domain Parameters*:
  - **§2** — Notation, point at infinity $\mathcal{O}$, and curve group
    operations.
  - **§3.1** — Non-binary curves (short Weierstrass form $y^2 = x^3 + ax + b$
    over $\mathbb{F}_p$ with non-singularity condition
    $4a^3 + 27b^2 \not\equiv 0 \pmod p$). Binary curves (§3.2) are outside the
    scope of this specification.
  - **Appendix A** — Explicit affine chord-and-tangent addition and doubling
    formulas.
-/

namespace Specs.EC

/-!
## 2.1 Curve Equation, Non-Singularity, and Affine Points (NIST SP 800-186 §3.1)

A short Weierstrass curve is determined solely by its two field coefficients
$a, b \in \mathbb{F}_p$. An **affine point** is either the point at infinity
$\mathcal{O}$ (which serves as the group identity — geometrically, the point
where all vertical lines meet in the projective plane) or a finite coordinate
pair $(x, y) \in \mathbb{F}_p^2$.
-/

/-- A short Weierstrass curve $y^2 = x^3 + ax + b$ over $\mathbb{F}_p$. -/
structure WeierstrassCurve (p : Nat) where
  /-- Linear coefficient $a \in \mathbb{F}_p$. -/
  a : Fp p
  /-- Constant coefficient $b \in \mathbb{F}_p$. -/
  b : Fp p
  deriving DecidableEq, Repr

/-- An affine point over $\mathbb{F}_p$: either the identity element
    $\mathcal{O}$ (`infinity`) or a finite coordinate pair
    $(x, y) \in \mathbb{F}_p^2$ (`affine x y`). -/
inductive AffinePoint (p : Nat) where
  /-- The point at infinity $\mathcal{O}$ (group identity). -/
  | infinity
  /-- A finite affine point $(x, y) \in \mathbb{F}_p \times \mathbb{F}_p$. -/
  | affine (x y : Fp p)
  deriving DecidableEq, Repr

private theorem fp_ext {p : Nat} {x y : Fp p} (h : x.val = y.val) : x = y := by
  cases x; cases y; simp at h; subst h; rfl

private theorem fp_ext_int {p : Nat} {x y : Fp p} (h : (x.val : Int) = (y.val : Int)) : x = y :=
  fp_ext (by omega)

private theorem fp_add_left_cancel {p : Nat} {a x y : Fp p} (h : a + x = a + y) : x = y := by
  haveI : NeZero p := ⟨Nat.ne_of_gt a.pos⟩
  have hza : ∀ z : Fp p, 0 + z = z := fun z => by rw [Fp.add_comm, Fp.add_zero]
  have hna : (-a) + a = 0 := by rw [Fp.add_comm, Fp.add_neg]
  calc x = 0 + x := (hza x).symm
    _ = ((-a) + a) + x := by rw [hna]
    _ = (-a) + (a + x) := Fp.add_assoc _ _ _
    _ = (-a) + (a + y) := by rw [h]
    _ = ((-a) + a) + y := (Fp.add_assoc _ _ _).symm
    _ = 0 + y := by rw [hna]
    _ = y := hza y

private theorem fp_neg_neg {p : Nat} (x : Fp p) : -(-x) = x := by
  haveI : NeZero p := ⟨Nat.ne_of_gt x.pos⟩
  apply fp_add_left_cancel (a := -x)
  rw [Fp.add_neg, Fp.add_comm, Fp.add_neg]

namespace AffinePoint

variable {p : Nat}

/-- Point negation: $-\mathcal{O} = \mathcal{O}$ and $-(x, y) = (x, -y)$,
    corresponding to reflection across the $x$-axis. -/
def neg : AffinePoint p → AffinePoint p
  | .infinity => .infinity
  | .affine x y => .affine x (-y)

instance : Neg (AffinePoint p) := ⟨AffinePoint.neg⟩

/-- Negation is an involution: $-(-P) = P$. -/
@[simp] theorem neg_neg (P : AffinePoint p) : -(-P) = P := by
  cases P with
  | infinity => rfl
  | affine x y => exact congrArg (AffinePoint.affine x) (fp_neg_neg y)

end AffinePoint

namespace WeierstrassCurve

variable {p : Nat}

/-!
For the points of $E$ to form a group, the curve must be **non-singular**
(smooth). For $p > 2$, this holds precisely when the cubic $f(x) = x^3 + ax + b$
has no repeated roots (in $\overline{\mathbb{F}}_p$), which occurs if and only if
$4a^3 + 27b^2 \neq 0$ in $\mathbb{F}_p$. If a root is repeated, the curve
develops either a **node** (self-intersection with two distinct tangent
directions, e.g. $y^2 = x^3 - 3x + 2$ at $(1, 0)$) or a **cusp** (sharp pinch
point, e.g. $y^2 = x^3$ at $(0, 0)$), where both partial derivatives of
$y^2 - x^3 - ax - b$ vanish and no unique tangent line exists.

![Smooth versus singular Weierstrass curves](diagrams/weierstrass-singularity.svg)

The classical **Weierstrass discriminant** of $E$ is
$$\Delta = -16(4a^3 + 27b^2).$$
Both parts of the $-16$ factor have a concrete origin:
- **The minus sign** comes from the ordinary polynomial discriminant of the
  depressed cubic $f(x) = x^3 + ax + b = (x - e_1)(x - e_2)(x - e_3)$, namely
  $\mathrm{disc}(f) = (e_1 - e_2)^2(e_1 - e_3)^2(e_2 - e_3)^2 = -(4a^3 + 27b^2)$.
  Over $\mathbb{R}$, this makes $\Delta > 0$ when $f$ has three distinct real
  roots (two curve components) and $\Delta < 0$ when it has one real root and a
  complex-conjugate pair (one component).
- **The factor of $16$** comes from specializing the discriminant of the
  *general* Weierstrass equation
  $y^2 + a_1 xy + a_3 y = x^3 + a_2 x^2 + a_4 x + a_6$, which covers every
  characteristic. Completing the square without dividing by $2$ gives
  $(2y + a_1 x + a_3)^2 = 4x^3 + b_2 x^2 + 2b_4 x + b_6$, where
  $b_2 = a_1^2 + 4a_2$, $b_4 = 2a_4 + a_1 a_3$, and $b_6 = a_3^2 + 4a_6$. The
  polynomial discriminant of that right-hand cubic is always divisible by $16$,
  and dividing it by $16$ produces a primitive integer-coefficient polynomial
  $\Delta$ in $a_1, \dots, a_6$ (it contains terms such as $-a_1^6 a_6$ and
  $-27 a_3^4$, so no further factor of $2$ can be removed without introducing
  fractions). Setting $a_1 = a_2 = a_3 = 0$, $a_4 = a$, and $a_6 = b$ turns the
  right-hand side into $4f(x)$, whose discriminant is
  $4^4 \mathrm{disc}(f) = 256\,\mathrm{disc}(f)$; dividing by $16$ leaves
  $\Delta = 16\,\mathrm{disc}(f) = -16(4a^3 + 27b^2)$. In characteristic $2$,
  this factor of $16 = 2^4$ also forces $\Delta = 0$, reflecting that every
  short Weierstrass curve is singular there: $\partial(y^2 - f(x))/\partial y =
  2y = 0$ identically, and $(\sqrt{a}, \sqrt{b})$ lies on the curve with
  $\partial(y^2 - f(x))/\partial x = x^2 + a = 0$ as well.

For any odd prime $p$, $-16$ is nonzero in $\mathbb{F}_p$, so $\Delta \neq 0$
is equivalent to the shorter condition $4a^3 + 27b^2 \not\equiv 0 \pmod p$ used
by NIST SP 800-186 §3.1 (`isNonsingular_iff` below).
-/

/-- The Weierstrass discriminant of $E$ is
    $\Delta = -16(4a^3 + 27b^2) \in \mathbb{F}_p$. -/
def discriminant (E : WeierstrassCurve p) [NeZero p] : Fp p :=
  -16 * (4 * E.a ^ 3 + 27 * E.b ^ 2)

/-- A short Weierstrass curve is non-singular when its discriminant
    $\Delta = -16(4a^3 + 27b^2)$ is nonzero in $\mathbb{F}_p$. -/
def isNonsingular (E : WeierstrassCurve p) [NeZero p] : Prop :=
  E.discriminant ≠ 0

/-- For any odd prime $p$, `E.isNonsingular` holds if and only if
    $4a^3 + 27b^2 \neq 0$ in $\mathbb{F}_p$ (NIST SP 800-186 §3.1). -/
theorem isNonsingular_iff (E : WeierstrassCurve p) [NeZero p]
    (hp : IsPrime p) (hp2 : 2 < p) :
    E.isNonsingular ↔ 4 * E.a ^ 3 + 27 * E.b ^ 2 ≠ 0 := by
  unfold isNonsingular discriminant
  constructor
  · intro h h0
    apply h
    rw [h0]
    apply fp_ext
    change ((-16 : Fp p).val * (0 % p)) % p = 0 % p
    simp
  · intro h h0
    rcases Fp.eq_of_mul_eq_zero hp h0 with h16 | hinner
    · have h16pos : (16 : Fp p) = 0 := by
        apply fp_ext
        have hv : (p - 16 % p) % p = 0 % p := congrArg Fp.val h16
        have hlt : 16 % p < p := Nat.mod_lt 16 (by omega)
        change 16 % p = 0 % p
        by_cases hz : 16 % p = 0
        · simp [hz]
        · rw [Nat.mod_eq_of_lt (by omega : p - 16 % p < p), Nat.zero_mod] at hv
          omega
      have hfac : (16 : Fp p) = ((2 : Fp p) * 2) * ((2 : Fp p) * 2) := by
        apply fp_ext
        change 16 % p = (((2 % p) * (2 % p)) % p * (((2 % p) * (2 % p)) % p)) % p
        simp
      rw [hfac] at h16pos
      have h4 : (2 : Fp p) * 2 = 0 := by
        rcases Fp.eq_of_mul_eq_zero hp h16pos with h' | h' <;> exact h'
      have h2 : (2 : Fp p) = 0 := by
        rcases Fp.eq_of_mul_eq_zero hp h4 with h' | h' <;> exact h'
      have hv2 : 2 % p = 0 % p := congrArg Fp.val h2
      rw [Nat.mod_eq_of_lt hp2, Nat.zero_mod] at hv2
      omega
    · exact h hinner

/-!
### From the Real Plane to $\mathbb{F}_p$

While the smooth curve $y^2 = x^3 - 3x + 3$ over $\mathbb{R}$ ($4(-3)^3 +
27(3)^2 = 135 \neq 0$) gives crisp visual intuition, over a finite field
$\mathbb{F}_p$ the solutions form a discrete scatter of points rather than a
continuous curve. For instance, over $\mathbb{F}_{23}$ ($135 \equiv 20 \neq 0
\pmod{23}$), the very same equation has **24 finite points** — 12 vertical
pairs $(x, y)$ and $(x, 23 - y)$, and no points with $y = 0$ — for a total of
**25 points** including $\mathcal{O}$ (inside Hasse's interval
$[24 - 2\sqrt{23},\, 24 + 2\sqrt{23}] \approx [14.4, 33.6]$). Because
`Fp.sq_eq_sq_iff` shows $y^2 = c$ has at most two solutions $\pm y$, every
vertical line meets the finite curve in $0$, $1$, or $2$ points, symmetric
about $y \mapsto p - y$.

![Points of y² = x³ − 3x + 3 over 𝔽₂₃](diagrams/weierstrass-fp23.svg)
-/

/-- Membership predicate: $P$ lies on $E(\mathbb{F}_p)$ iff $P = \mathcal{O}$
    or $P = (x, y)$ satisfies $y^2 = x^3 + ax + b$ in $\mathbb{F}_p$. -/
def onCurve (E : WeierstrassCurve p) : AffinePoint p → Prop
  | .infinity => True
  | .affine x y => y ^ 2 = x ^ 3 + E.a * x + E.b

instance (E : WeierstrassCurve p) (P : AffinePoint p) : Decidable (E.onCurve P) :=
  match P with
  | .infinity => isTrue trivial
  | .affine x y => inferInstanceAs (Decidable (y ^ 2 = x ^ 3 + E.a * x + E.b))

/-!
## 2.2 Chord-and-Tangent Group Law (NIST SP 800-186 §3.1, Appendix A)

The group law is defined by the rule that **three collinear points sum to
$\mathcal{O}$**: if a line $y = \lambda x + \nu$ intersects the curve at
$P = (x_1, y_1)$, $Q = (x_2, y_2)$, and a third point $R' = (x_3, y_3')$, then
$P + Q = -R' = (x_3, -y_3')$.

Substituting $y = \lambda x + \nu$ into $y^2 = x^3 + ax + b$ gives the monic
cubic
$$x^3 - \lambda^2 x^2 + (a - 2\lambda\nu) x + (b - \nu^2) = 0,$$
whose three roots are $x_1, x_2, x_3$ (counted with multiplicity). By **Vieta's
formula**, the sum of the roots equals the negated $x^2$ coefficient:
$$x_1 + x_2 + x_3 = \lambda^2 \implies x_3 = \lambda^2 - x_1 - x_2.$$
Since $y_3' = y_1 + \lambda(x_3 - x_1)$, reflecting across the $x$-axis gives
$$y_3 = -y_3' = \lambda(x_1 - x_3) - y_1.$$
The slope $\lambda$ is determined by which case we are in:
- **Chord addition ($x_1 \neq x_2$):** $\lambda = (y_2 - y_1) / (x_2 - x_1)$.
- **Tangent doubling ($P = Q$, $y_1 \neq 0$):** implicit differentiation of
  $y^2 = x^3 + ax + b$ yields $2y \, dy = (3x^2 + a) \, dx$, so
  $\lambda = (3x_1^2 + a) / (2y_1)$ and $x_3 = \lambda^2 - 2x_1$.
- **Vertical lines ($x_1 = x_2$ with $y_1 \neq y_2$, or $P = Q$ with $y_1 = 0$):**
  the third intersection point is $\mathcal{O}$, so $P + Q = \mathcal{O}$.

Even though $\mathbb{F}_p^2$ has no visual "lines", the exact same algebraic
formulas define an abelian group on $E(\mathbb{F}_p)$.

![Short Weierstrass chord-and-tangent group law](diagrams/weierstrass-group-law.svg)

> **Design note.** `neg`, `double`, and `add` are defined on the entire type
> `AffinePoint p` ($\mathbb{F}_p^2 \cup \{\mathcal{O}\}$) rather than on a
> subtype carrying an `onCurve` proof. This keeps point definitions and
> evaluation clean, while Section 2.4 proves closure on $E(\mathbb{F}_p)$.
> (On a curve, $x_1 = x_2$ with $y_1 \neq y_2$ automatically forces $y_2 = -y_1$
> by `Fp.sq_eq_sq_iff`.)
-/

/-- Point negation on $E$: `E.neg P = -P`. -/
def neg (_E : WeierstrassCurve p) (P : AffinePoint p) : AffinePoint p :=
  P.neg

/-- Point doubling $2P = P + P$ using the tangent line at $P$:
    - $2\mathcal{O} = \mathcal{O}$.
    - If $y_1 = 0$, the tangent is vertical, so $2(x_1, 0) = \mathcal{O}$.
    - Otherwise $\lambda = (3x_1^2 + a) / (2y_1)$, $x_3 = \lambda^2 - 2x_1$,
      and $y_3 = \lambda(x_1 - x_3) - y_1$. -/
def double (E : WeierstrassCurve p) [NeZero p] : AffinePoint p → AffinePoint p
  | .infinity => .infinity
  | .affine x₁ y₁ =>
    if y₁ = 0 then
      .infinity
    else
      let lam := (3 * x₁ ^ 2 + E.a) / (2 * y₁)
      let x₃ := lam ^ 2 - 2 * x₁
      let y₃ := lam * (x₁ - x₃) - y₁
      .affine x₃ y₃

/-- Point addition $P + Q$ using the chord-and-tangent rule:
    - $\mathcal{O} + Q = Q$ and $P + \mathcal{O} = P$.
    - If $x_1 = x_2$ and $y_1 \neq y_2$ (on the curve, $Q = -P$), the line is
      vertical, giving $\mathcal{O}$.
    - If $x_1 = x_2$ and $y_1 = y_2$ ($P = Q$), delegate to `double`.
    - If $x_1 \neq x_2$, use the chord slope $\lambda = (y_2 - y_1) / (x_2 - x_1)$,
      $x_3 = \lambda^2 - x_1 - x_2$, and $y_3 = \lambda(x_1 - x_3) - y_1$. -/
def add (E : WeierstrassCurve p) [NeZero p] : AffinePoint p → AffinePoint p → AffinePoint p
  | .infinity, Q => Q
  | P, .infinity => P
  | .affine x₁ y₁, .affine x₂ y₂ =>
    if x₁ = x₂ then
      if y₁ = y₂ then
        E.double (.affine x₁ y₁)
      else
        .infinity
    else
      let lam := (y₂ - y₁) / (x₂ - x₁)
      let x₃ := lam ^ 2 - x₁ - x₂
      let y₃ := lam * (x₁ - x₃) - y₁
      .affine x₃ y₃

/-!
## 2.3 Scalar Multiplication

Scalar multiplication $k \cdot P$ is repeated addition of $P$ to itself $k$
times. The algorithms used by implementations (double-and-add, signed Booth
windowing, and precomputed comb tables) live in `proofs/ec/algo/` and are proved
to agree with `scalarMul` using associativity and commutativity of `add`.
-/

/-- Canonical specification of scalar multiplication $k \cdot P$ for
    $k \in \mathbb{N}$: $0 \cdot P = \mathcal{O}$ and
    $(k + 1) \cdot P = P + (k \cdot P)$. -/
def scalarMul (E : WeierstrassCurve p) [NeZero p] : Nat → AffinePoint p → AffinePoint p
  | 0, _ => .infinity
  | k + 1, P => E.add P (E.scalarMul k P)

/-!
## 2.4 Basic Identities and Closure

We verify the immediate identity and inverse laws for `add`, then prove that
every group operation preserves curve membership `onCurve` for any prime
$p > 3$.
-/

private theorem fp_val_ofInt [NeZero p] (z : Int) :
    ((Fp.ofInt p z).val : Int) = z % (p : Int) := by
  unfold Fp.ofInt
  have hp : (0 : Int) < p := by have := Nat.pos_of_ne_zero (NeZero.ne p); omega
  exact Int.toNat_of_nonneg (Int.emod_nonneg z (Int.ne_of_gt hp))

private theorem fp_ofInt_val [NeZero p] (x : Fp p) : Fp.ofInt p (x.val : Int) = x := by
  apply fp_ext_int
  rw [fp_val_ofInt]
  exact Int.emod_eq_of_lt (Int.natCast_nonneg _) (by have := x.isLt; omega)

private theorem fp_ofInt_eq_of_emod_eq [NeZero p] {a b : Int}
    (h : a % (p : Int) = b % (p : Int)) : Fp.ofInt p a = Fp.ofInt p b := by
  apply fp_ext_int; rw [fp_val_ofInt, fp_val_ofInt, h]

private theorem fp_ofInt_zero [NeZero p] : Fp.ofInt p 0 = 0 := by
  apply fp_ext_int
  change ((Fp.ofInt p 0).val : Int) = ((0 % p : Nat) : Int)
  rw [fp_val_ofInt, Int.zero_emod, Nat.zero_mod]; rfl

private theorem fp_ofInt_ofNat [NeZero p] (n : Nat) : Fp.ofInt p (n : Int) = Fp.ofNat p n := by
  apply fp_ext_int
  rw [fp_val_ofInt]
  exact (Int.natCast_emod n p).symm

private theorem fp_ofInt_add [NeZero p] (a b : Int) :
    Fp.ofInt p (a + b) = Fp.ofInt p a + Fp.ofInt p b := by
  apply fp_ext_int
  change ((Fp.ofInt p (a + b)).val : Int) =
    ((((Fp.ofInt p a).val + (Fp.ofInt p b).val) % p : Nat) : Int)
  rw [fp_val_ofInt, Int.natCast_emod, Int.natCast_add, fp_val_ofInt, fp_val_ofInt, Int.add_emod]

private theorem fp_ofInt_neg [NeZero p] (a : Int) :
    Fp.ofInt p (-a) = -Fp.ofInt p a := by
  apply fp_ext_int
  change ((Fp.ofInt p (-a)).val : Int) = (((p - (Fp.ofInt p a).val) % p : Nat) : Int)
  rw [fp_val_ofInt, Int.natCast_emod]
  have hlt : (Fp.ofInt p a).val ≤ p := Nat.le_of_lt (Fp.ofInt p a).isLt
  rw [Int.natCast_sub hlt, fp_val_ofInt, ← Int.zero_sub a, Int.sub_emod 0 a,
      Int.sub_emod (p : Int), Int.zero_emod, Int.emod_self, Int.emod_emod]

private theorem fp_ofInt_sub [NeZero p] (a b : Int) :
    Fp.ofInt p (a - b) = Fp.ofInt p a - Fp.ofInt p b := by
  rw [Int.sub_eq_add_neg, fp_ofInt_add, fp_ofInt_neg, ← Fp.sub_eq_add_neg]

private theorem fp_ofInt_mul [NeZero p] (a b : Int) :
    Fp.ofInt p (a * b) = Fp.ofInt p a * Fp.ofInt p b := by
  apply fp_ext_int
  change ((Fp.ofInt p (a * b)).val : Int) =
    ((((Fp.ofInt p a).val * (Fp.ofInt p b).val) % p : Nat) : Int)
  rw [fp_val_ofInt, Int.natCast_emod, Int.natCast_mul, fp_val_ofInt, fp_val_ofInt, Int.mul_emod]

private theorem fp_ofNat_add [NeZero p] (a b : Nat) :
    Fp.ofNat p (a + b) = Fp.ofNat p a + Fp.ofNat p b :=
  fp_ext (by
    change (a + b) % p = (a % p + b % p) % p
    exact Nat.add_mod a b p)

private theorem fp_two_ne_zero [NeZero p] (hp : 2 < p) : (2 : Fp p) ≠ 0 := by
  intro h
  have hv := congrArg Fp.val h
  change 2 % p = 0 % p at hv
  rw [Nat.mod_eq_of_lt hp, Nat.zero_mod] at hv
  omega

private theorem fp_one_mul [NeZero p] (x : Fp p) : 1 * x = x := by
  rw [Fp.mul_comm, Fp.mul_one]

private theorem fp_add_mul (x y z : Fp p) : (x + y) * z = x * z + y * z := by
  rw [Fp.mul_comm, Fp.mul_add, Fp.mul_comm z x, Fp.mul_comm z y]

private theorem fp_mul_zero [NeZero p] (x : Fp p) : x * 0 = 0 :=
  fp_ext (by
    change (x.val * (0 % p)) % p = 0 % p
    rw [Nat.zero_mod, Nat.mul_zero, Nat.zero_mod])

private theorem fp_mul_neg (x y : Fp p) : x * (-y) = -(x * y) := by
  haveI : NeZero p := ⟨Nat.ne_of_gt x.pos⟩
  apply fp_add_left_cancel (a := x * y)
  rw [← Fp.mul_add, Fp.add_neg, fp_mul_zero, Fp.add_neg]

private theorem fp_neg_mul_neg (x y : Fp p) : (-x) * (-y) = x * y := by
  rw [Fp.mul_comm, fp_mul_neg, Fp.mul_comm, fp_mul_neg, fp_neg_neg]

private theorem fp_sub_self [NeZero p] (x : Fp p) : x - x = 0 := by
  rw [Fp.sub_eq_add_neg, Fp.add_neg]

private theorem fp_sub_eq_zero_iff [NeZero p] {x y : Fp p} : x - y = 0 ↔ x = y := by
  constructor
  · intro h
    apply fp_add_left_cancel (a := -y)
    rw [Fp.add_comm (-y) x, ← Fp.sub_eq_add_neg, h, Fp.add_comm, Fp.add_neg]
  · rintro rfl; exact fp_sub_self x

private theorem fp_pow_two (x : Fp p) : x ^ 2 = x * x := by
  haveI : NeZero p := ⟨Nat.ne_of_gt x.pos⟩
  change (1 * x) * x = x * x
  rw [fp_one_mul]

private theorem fp_pow_three (x : Fp p) : x ^ 3 = x * x * x := by
  change x ^ 2 * x = x * x * x
  rw [fp_pow_two]

private theorem fp_div_mul_cancel (hp : IsPrime p) (x : Fp p) {y : Fp p} [NeZero p]
    (hy : y ≠ 0) : (x / y) * y = x := by
  change (x * y.inv) * y = x
  rw [Fp.mul_assoc, Fp.mul_comm y.inv y, Fp.mul_inv_cancel hp hy, Fp.mul_one]

private theorem fp_mul_ne_zero (hp : IsPrime p) {x y : Fp p} [NeZero p]
    (hx : x ≠ 0) (hy : y ≠ 0) : x * y ≠ 0 :=
  fun h => (Fp.eq_of_mul_eq_zero hp h).elim hx hy

private theorem fp_mul_left_cancel (hp : IsPrime p) {a x y : Fp p} [NeZero p]
    (ha : a ≠ 0) (h : a * x = a * y) : x = y := by
  have hsub : a * (x - y) = 0 := by
    rw [Fp.sub_eq_add_neg, Fp.mul_add, fp_mul_neg, h, Fp.add_neg]
  exact fp_sub_eq_zero_iff.mp ((Fp.eq_of_mul_eq_zero hp hsub).resolve_left ha)

/-- Left identity: $\mathcal{O} + Q = Q$. -/
@[simp] theorem infinity_add (E : WeierstrassCurve p) [NeZero p] (Q : AffinePoint p) :
    E.add .infinity Q = Q := rfl

/-- Right identity: $P + \mathcal{O} = P$. -/
@[simp] theorem add_infinity (E : WeierstrassCurve p) [NeZero p] (P : AffinePoint p) :
    E.add P .infinity = P := by
  cases P <;> rfl

/-- Adding a point to itself equals doubling: $P + P = 2P$. -/
@[simp] theorem add_self (E : WeierstrassCurve p) [NeZero p] (P : AffinePoint p) :
    E.add P P = E.double P := by
  cases P with
  | infinity => rfl
  | affine x y => simp [add]

/-- Additive inverse: for any prime $p > 3$, $P + (-P) = \mathcal{O}$. -/
theorem add_neg_self (E : WeierstrassCurve p) [NeZero p] (hp : IsPrime p) (hp3 : 3 < p)
    (P : AffinePoint p) : E.add P (-P) = .infinity := by
  cases P with
  | infinity => rfl
  | affine x y =>
    change E.add (.affine x y) (.affine x (-y)) = .infinity
    simp only [add, ↓reduceIte]
    split
    · next hy =>
      have h2y : (2 : Fp p) * y = 0 := by
        have htwo : (2 : Fp p) = 1 + 1 := fp_ofNat_add 1 1
        rw [htwo, fp_add_mul, fp_one_mul]
        calc y + y = y + (-y) := by rw [← hy]
          _ = 0 := Fp.add_neg y
      have hy0 : y = 0 :=
        (Fp.eq_of_mul_eq_zero hp h2y).resolve_left (fp_two_ne_zero (by omega))
      simp [double, hy0]
    · rfl

private theorem ofInt_poly_eq {p : Nat} [NeZero p] {u v : Int} (h : u = v) :
    Fp.ofInt p u = Fp.ofInt p v :=
  congrArg (Fp.ofInt p) h

private theorem onCurve_of_slope [NeZero p] {a b x₁ y₁ x₂ lam : Fp p}
    (h1 : y₁ ^ 2 = x₁ ^ 3 + a * x₁ + b)
    (hslope : 2 * lam * y₁ + lam ^ 2 * (x₂ - x₁) = x₁ ^ 2 + x₁ * x₂ + x₂ ^ 2 + a) :
    let x₃ := lam ^ 2 - x₁ - x₂
    let y₃ := lam * (x₁ - x₃) - y₁
    y₃ ^ 2 = x₃ ^ 3 + a * x₃ + b := by
  intro x₃ y₃
  have hz_val : (0 : Fp p).val = 0 := Nat.zero_mod p
  have h1' : ((y₁.val : Int) * y₁.val - ((x₁.val : Int) * x₁.val * x₁.val +
      a.val * x₁.val + b.val)) % (p : Int) = 0 := by
    have heq : y₁ * y₁ - (x₁ * x₁ * x₁ + a * x₁ + b) = 0 := by
      rw [← fp_pow_two, ← fp_pow_three, fp_sub_eq_zero_iff]; exact h1
    have hval := congrArg (fun z : Fp p => (z.val : Int)) heq
    have hof : Fp.ofInt p ((y₁.val : Int) * y₁.val -
        ((x₁.val : Int) * x₁.val * x₁.val + a.val * x₁.val + b.val)) =
        y₁ * y₁ - (x₁ * x₁ * x₁ + a * x₁ + b) := by
      simp only [fp_ofInt_sub, fp_ofInt_add, fp_ofInt_mul, fp_ofInt_val]
    rw [← hof, fp_val_ofInt, hz_val] at hval
    exact hval
  have hs' : ((2 : Int) * lam.val * y₁.val + lam.val * lam.val * (x₂.val - x₁.val) -
      (x₁.val * x₁.val + x₁.val * x₂.val + x₂.val * x₂.val + a.val)) % (p : Int) = 0 := by
    have h2 : Fp.ofInt p 2 = (2 : Fp p) := fp_ofInt_ofNat 2
    have heq : (2 : Fp p) * lam * y₁ + lam * lam * (x₂ - x₁) -
        (x₁ * x₁ + x₁ * x₂ + x₂ * x₂ + a) = 0 := by
      rw [← fp_pow_two lam, ← fp_pow_two x₁, ← fp_pow_two x₂, fp_sub_eq_zero_iff]
      exact hslope
    have hof : Fp.ofInt p ((2 : Int) * lam.val * y₁.val +
        lam.val * lam.val * (x₂.val - x₁.val) -
        (x₁.val * x₁.val + x₁.val * x₂.val + x₂.val * x₂.val + a.val)) =
        (2 : Fp p) * lam * y₁ + lam * lam * (x₂ - x₁) -
        (x₁ * x₁ + x₁ * x₂ + x₂ * x₂ + a) := by
      simp only [fp_ofInt_sub, fp_ofInt_add, fp_ofInt_mul, fp_ofInt_val, h2]
    have hval := congrArg (fun z : Fp p => (z.val : Int)) heq
    rw [← hof, fp_val_ofInt, hz_val] at hval
    exact hval
  let A : Int := a.val
  let B : Int := b.val
  let X₁ : Int := x₁.val
  let Y₁ : Int := y₁.val
  let X₂ : Int := x₂.val
  let L : Int := lam.val
  let X₃ : Int := L * L - X₁ - X₂
  let Y₃ : Int := L * (X₁ - X₃) - Y₁
  have hid : Y₃ * Y₃ - (X₃ * X₃ * X₃ + A * X₃ + B) =
      (Y₁ * Y₁ - (X₁ * X₁ * X₁ + A * X₁ + B)) -
      (X₁ - X₃) * (2 * L * Y₁ + L * L * (X₂ - X₁) - (X₁ * X₁ + X₁ * X₂ + X₂ * X₂ + A)) := by
    dsimp [X₃, Y₃]
    grind
  have hdvd1 : (p : Int) ∣ (Y₁ * Y₁ - (X₁ * X₁ * X₁ + A * X₁ + B)) :=
    Int.dvd_of_emod_eq_zero h1'
  have hdvd2 : (p : Int) ∣ (2 * L * Y₁ + L * L * (X₂ - X₁) -
      (X₁ * X₁ + X₁ * X₂ + X₂ * X₂ + A)) :=
    Int.dvd_of_emod_eq_zero hs'
  have hdvd : (p : Int) ∣ (Y₃ * Y₃ - (X₃ * X₃ * X₃ + A * X₃ + B)) := by
    rw [hid]
    exact Int.dvd_sub hdvd1 (Int.dvd_mul_of_dvd_right hdvd2)
  have hzero : Fp.ofInt p (Y₃ * Y₃ - (X₃ * X₃ * X₃ + A * X₃ + B)) = 0 := by
    rw [← fp_ofInt_zero]
    exact fp_ofInt_eq_of_emod_eq (by rw [Int.emod_eq_zero_of_dvd hdvd, Int.zero_emod])
  have hx3 : Fp.ofInt p X₃ = x₃ := by
    dsimp [X₃, x₃]
    simp only [fp_ofInt_sub, fp_ofInt_mul, fp_ofInt_val, fp_pow_two, L, X₁, X₂]
  have hy3 : Fp.ofInt p Y₃ = y₃ := by
    dsimp [Y₃, y₃]
    simp only [fp_ofInt_sub, fp_ofInt_mul, fp_ofInt_val, hx3, L, X₁, Y₁]
  have hgoal : y₃ * y₃ - (x₃ * x₃ * x₃ + a * x₃ + b) = 0 := by
    rw [← hzero]
    simp only [fp_ofInt_sub, fp_ofInt_add, fp_ofInt_mul, fp_ofInt_val, hx3, hy3, A, B]
  rw [fp_pow_two, fp_pow_three, ← fp_sub_eq_zero_iff]
  exact hgoal

/-- The point at infinity $\mathcal{O}$ lies on every curve. -/
theorem onCurve_infinity (E : WeierstrassCurve p) : E.onCurve .infinity := trivial

/-- Point negation preserves curve membership. -/
theorem onCurve_neg (E : WeierstrassCurve p) {P : AffinePoint p} (hP : E.onCurve P) :
    E.onCurve (E.neg P) := by
  cases P with
  | infinity => trivial
  | affine x y =>
    simp only [neg, AffinePoint.neg, onCurve, fp_pow_two, fp_neg_mul_neg] at hP ⊢
    exact hP

/-- Point doubling preserves curve membership for any prime $p > 3$. -/
theorem onCurve_double (E : WeierstrassCurve p) [NeZero p] (hp : IsPrime p) (hp3 : 3 < p)
    {P : AffinePoint p} (hP : E.onCurve P) : E.onCurve (E.double P) := by
  cases P with
  | infinity => trivial
  | affine x₁ y₁ =>
    dsimp only [double]
    split
    · trivial
    · next hy₁ =>
      have h2y₁ : (2 : Fp p) * y₁ ≠ 0 :=
        fp_mul_ne_zero hp (fp_two_ne_zero (by omega)) hy₁
      let lam := (3 * x₁ ^ 2 + E.a) / (2 * y₁)
      have hlam : lam * (2 * y₁) = 3 * x₁ ^ 2 + E.a :=
        fp_div_mul_cancel hp _ h2y₁
      have hslope : 2 * lam * y₁ + lam ^ 2 * (x₁ - x₁) = x₁ ^ 2 + x₁ * x₁ + x₁ ^ 2 + E.a := by
        rw [fp_sub_self, fp_mul_zero, Fp.add_zero]
        have hlhs : 2 * lam * y₁ = lam * (2 * y₁) := by
          rw [Fp.mul_comm 2 lam, Fp.mul_assoc]
        have hthree : (3 : Fp p) = 1 + 1 + 1 := by
          change Fp.ofNat p (1 + 1 + 1) = Fp.ofNat p 1 + Fp.ofNat p 1 + Fp.ofNat p 1
          rw [fp_ofNat_add, fp_ofNat_add]
        have hrhs : (3 : Fp p) * x₁ ^ 2 = x₁ ^ 2 + x₁ * x₁ + x₁ ^ 2 := by
          rw [hthree, fp_add_mul, fp_add_mul, fp_one_mul, fp_pow_two]
        rw [hlhs, hlam, hrhs]
      have h2x : lam ^ 2 - 2 * x₁ = lam ^ 2 - x₁ - x₁ := by
        have htwo : Fp.ofInt p 2 = (2 : Fp p) := fp_ofInt_ofNat 2
        have h : Fp.ofInt p ((lam.val : Int) * lam.val - 2 * x₁.val) =
            Fp.ofInt p ((lam.val : Int) * lam.val - x₁.val - x₁.val) :=
          ofInt_poly_eq (by grind)
        simpa only [fp_ofInt_sub, fp_ofInt_mul, fp_ofInt_val, htwo, fp_pow_two] using h
      simp only [onCurve]
      rw [h2x]
      exact onCurve_of_slope hP hslope

/-- Point addition preserves curve membership for any prime $p > 3$. -/
theorem onCurve_add (E : WeierstrassCurve p) [NeZero p] (hp : IsPrime p) (hp3 : 3 < p)
    {P Q : AffinePoint p} (hP : E.onCurve P) (hQ : E.onCurve Q) :
    E.onCurve (E.add P Q) := by
  cases P with
  | infinity => exact hQ
  | affine x₁ y₁ =>
    cases Q with
    | infinity => exact hP
    | affine x₂ y₂ =>
      dsimp only [add]
      split
      · split
        · exact E.onCurve_double hp hp3 hP
        · trivial
      · next hx =>
        have hdx : x₂ - x₁ ≠ 0 := by
          intro h; exact hx (fp_sub_eq_zero_iff.mp h).symm
        let lam := (y₂ - y₁) / (x₂ - x₁)
        have hlam : lam * (x₂ - x₁) = y₂ - y₁ := fp_div_mul_cancel hp _ hdx
        have hdiff_curve : y₂ ^ 2 - y₁ ^ 2 =
            (x₂ - x₁) * (x₁ ^ 2 + x₁ * x₂ + x₂ ^ 2 + E.a) := by
          have hsub : y₂ ^ 2 - y₁ ^ 2 =
              (x₂ ^ 3 + E.a * x₂ + E.b) - (x₁ ^ 3 + E.a * x₁ + E.b) := by
            rw [hP, hQ]
          rw [hsub]
          have h : Fp.ofInt p (((x₂.val : Int) * x₂.val * x₂.val + E.a.val * x₂.val + E.b.val) -
              (x₁.val * x₁.val * x₁.val + E.a.val * x₁.val + E.b.val)) =
              Fp.ofInt p ((x₂.val - x₁.val) *
                (x₁.val * x₁.val + x₁.val * x₂.val + x₂.val * x₂.val + E.a.val)) :=
            ofInt_poly_eq (by grind)
          simpa only [fp_ofInt_sub, fp_ofInt_add, fp_ofInt_mul, fp_ofInt_val,
                      fp_pow_two, fp_pow_three] using h
        have hdiff_y : y₂ ^ 2 - y₁ ^ 2 = (x₂ - x₁) * (lam * (y₂ + y₁)) := by
          have hsq : y₂ ^ 2 - y₁ ^ 2 = (y₂ - y₁) * (y₂ + y₁) := by
            have h : Fp.ofInt p ((y₂.val : Int) * y₂.val - y₁.val * y₁.val) =
                Fp.ofInt p ((y₂.val - y₁.val) * (y₂.val + y₁.val)) :=
              ofInt_poly_eq (by grind)
            simpa only [fp_ofInt_sub, fp_ofInt_add, fp_ofInt_mul, fp_ofInt_val,
                        fp_pow_two] using h
          rw [hsq, ← hlam, Fp.mul_comm lam (x₂ - x₁), Fp.mul_assoc]
        have hcancel : lam * (y₂ + y₁) = x₁ ^ 2 + x₁ * x₂ + x₂ ^ 2 + E.a :=
          fp_mul_left_cancel hp hdx (hdiff_y.symm.trans hdiff_curve)
        have hslope : 2 * lam * y₁ + lam ^ 2 * (x₂ - x₁) =
            x₁ ^ 2 + x₁ * x₂ + x₂ ^ 2 + E.a := by
          have h2 : Fp.ofInt p 2 = (2 : Fp p) := fp_ofInt_ofNat 2
          have hlhs : 2 * lam * y₁ + lam ^ 2 * (x₂ - x₁) = lam * (y₂ + y₁) := by
            rw [fp_pow_two, Fp.mul_assoc lam lam (x₂ - x₁), hlam]
            have h : Fp.ofInt p ((2 : Int) * lam.val * y₁.val + lam.val * (y₂.val - y₁.val)) =
                Fp.ofInt p (lam.val * (y₂.val + y₁.val)) :=
              ofInt_poly_eq (by grind)
            simpa only [fp_ofInt_sub, fp_ofInt_add, fp_ofInt_mul, fp_ofInt_val, h2] using h
          exact hlhs.trans hcancel
        exact onCurve_of_slope hP hslope

/-- Scalar multiplication preserves curve membership for any prime $p > 3$. -/
theorem onCurve_scalarMul (E : WeierstrassCurve p) [NeZero p] (hp : IsPrime p) (hp3 : 3 < p)
    (k : Nat) {P : AffinePoint p} (hP : E.onCurve P) :
    E.onCurve (E.scalarMul k P) := by
  induction k with
  | zero => trivial
  | succ k ih => exact E.onCurve_add hp hp3 hP ih

end WeierstrassCurve

end Specs.EC
