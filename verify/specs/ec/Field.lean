/-!
# Chapter 1: Prime Fields $\mathbb{F}_p$

Elliptic-curve cryptography replaces the continuous real numbers $\mathbb{R}$
with a finite **prime field** $\mathbb{F}_p = \mathbb{Z}/p\mathbb{Z}$ for a
large prime modulus $p$. Because every element is represented by an exact
integer in $\{0, 1, \dots, p - 1\}$, arithmetic never suffers from rounding
error, and every nonzero element has a unique multiplicative inverse modulo $p$.

In this specification, $\mathbb{F}_p$ is defined strictly as a mathematical
object: operations reduce exact integer results modulo $p$, with no machine
words, limbs, or Montgomery scaling.

**References.**
- **NIST SP 800-186** (February 2023), *Recommendations for Discrete
  Logarithm-based Cryptography: Elliptic Curve Domain Parameters*:
  - **§2** — Notation and definitions for prime fields $\mathbb{F}_p$
    (also written $\mathrm{GF}(p)$).
  - **§3.1** — Non-binary elliptic curves defined over prime fields
    $\mathbb{F}_p$.
-/

namespace Specs.EC

/-!
## 1.1 Primality and Bézout's Identity

A prime number is traditionally defined as an integer $p > 1$ whose only
positive divisors are $1$ and $p$. Here we define `IsPrime p` by the equivalent
coprimality property: every integer $a$ with $0 < a < p$ satisfies
$\gcd(a, p) = 1$. That phrasing feeds directly into **Bézout's identity** to
construct multiplicative inverses modulo $p$, and `isPrime_iff_dvd` proves both
characterizations equivalent.
-/

/-- `IsPrime p` asserts that $p$ is prime: $p > 1$ and every positive integer
    $a < p$ is coprime to $p$, i.e. $\gcd(a, p) = 1$. -/
def IsPrime (p : Nat) : Prop :=
  1 < p ∧ ∀ a, 0 < a → a < p → Nat.gcd a p = 1

/-- Equivalent divisor characterization of primality: $p > 1$ and its only
    natural-number divisors are $1$ and $p$. -/
theorem isPrime_iff_dvd (p : Nat) :
    IsPrime p ↔ 1 < p ∧ ∀ d, d ∣ p → d = 1 ∨ d = p := by
  constructor
  · rintro ⟨hp, hcop⟩
    refine ⟨hp, fun d hd => ?_⟩
    have hd_pos : 0 < d := Nat.pos_of_dvd_of_pos hd (by omega)
    have hd_le : d ≤ p := Nat.le_of_dvd (by omega) hd
    rcases Nat.eq_or_lt_of_le hd_le with rfl | hd_lt
    · exact Or.inr rfl
    · left
      have hgcd : Nat.gcd d p = 1 := hcop d hd_pos hd_lt
      have hd_dvd_one : d ∣ 1 := hgcd ▸ Nat.dvd_gcd (Nat.dvd_refl d) hd
      exact Nat.eq_one_of_dvd_one hd_dvd_one
  · rintro ⟨hp, hdvd⟩
    refine ⟨hp, fun a ha_pos ha_lt => ?_⟩
    have hg_dvd_p : Nat.gcd a p ∣ p := Nat.gcd_dvd_right a p
    have hg_le_a : Nat.gcd a p ≤ a := Nat.le_of_dvd ha_pos (Nat.gcd_dvd_left a p)
    rcases hdvd (Nat.gcd a p) hg_dvd_p with h1 | h_eq
    · exact h1
    · omega

/-!
To compute multiplicative inverses constructively (without axioms or choice),
we use the **extended Euclidean algorithm**. Given $a, b \in \mathbb{N}$,
`extGcd a b` returns integers $(s, t) \in \mathbb{Z}^2$ such that
$$s a + t b = \gcd(a, b).$$
When $p$ is prime and $0 < a < p$, we have $\gcd(a, p) = 1$, so reducing
$s a + t p = 1$ modulo $p$ gives $s a \equiv 1 \pmod p$: the first coefficient
$s \bmod p$ is the unique inverse $a^{-1}$.

> **Design note.** `extGcd` is purely a convenient executable witness for the
> specification (not a constant-time cryptographic algorithm). Any implementation
> — such as Fermat inversion $a^{p-2} \bmod p$ or Bernstein–Yang divsteps — that
> produces a $y \in \mathbb{F}_p$ with $a y = 1$ yields the exact same element,
> since multiplicative inverses in a field are unique.
-/

/-- Extended Euclidean algorithm returning Bézout coefficients $(s, t) \in \mathbb{Z}^2$
    such that $s a + t b = \gcd(a, b)$. -/
def extGcd (a b : Nat) : Int × Int :=
  if _ : b = 0 then
    (1, 0)
  else
    let (s, t) := extGcd b (a % b)
    (t, s - (a / b : Nat) * t)
termination_by b
decreasing_by exact Nat.mod_lt a (Nat.pos_of_ne_zero ‹_›)

/-- Bézout's identity for `extGcd`: the returned pair $(s, t)$ satisfies
    $s a + t b = \gcd(a, b)$ in $\mathbb{Z}$. -/
theorem extGcd_spec (a b : Nat) :
    let (s, t) := extGcd a b
    s * (a : Int) + t * (b : Int) = (Nat.gcd a b : Int) := by
  dsimp only
  by_cases hb : b = 0
  · subst hb
    simp [extGcd, Nat.gcd_zero_right]
  · have ih := extGcd_spec b (a % b)
    have hgcd : Nat.gcd a b = Nat.gcd b (a % b) := by
      rw [Nat.gcd_comm a b, Nat.gcd_rec b a, Nat.gcd_comm]
    have hdiv : ((b * (a / b) + a % b : Nat) : Int) = (a : Int) :=
      congrArg Nat.cast (Nat.div_add_mod a b)
    unfold extGcd
    rw [dite_eq_right hb, hgcd, ← ih]
    dsimp only
    rw [← hdiv]
    push_cast
    grind
termination_by b
decreasing_by exact Nat.mod_lt a (Nat.pos_of_ne_zero hb)

/-!
## 1.2 Field Elements and Arithmetic (NIST SP 800-186 §2, §3.1)

An element of `Fp p` is a canonical least non-negative residue
$x \in \{0, 1, \dots, p - 1\}$ bundled with the proof $x < p$. Because two
elements with the same residue are equal, Lean's built-in equality `=` is exact
equality in $\mathbb{Z}/p\mathbb{Z}$.

**Concrete example ($\mathbb{F}_7$).** With $p = 7$, the elements are
$\{0, 1, 2, 3, 4, 5, 6\}$:
- Addition wraps around: $5 + 4 = 9 \equiv 2 \pmod 7$.
- Negation complements to $p$: $-3 = 7 - 3 = 4$, since $3 + 4 = 7 \equiv 0 \pmod 7$.
- Inversion uses `extGcd`: `extGcd 3 7` returns $(-2, 1)$ because
  $(-2) \cdot 3 + 1 \cdot 7 = 1$; reducing $-2$ into $[0, 7)$ gives
  $3^{-1} = 5$, and indeed $3 \cdot 5 = 15 \equiv 1 \pmod 7$.
- Squares come in negated pairs: $2^2 = 4$ and $5^2 = 25 \equiv 4 \pmod 7$
  (where $5 = -2$).
-/

/-- An element of $\mathbb{F}_p = \{0, 1, \dots, p - 1\}$, represented by its
    canonical least non-negative residue modulo $p$. -/
structure Fp (p : Nat) where
  /-- Canonical representative in $\{0, 1, \dots, p - 1\}$. -/
  val : Nat
  /-- Proof that the representative is strictly less than the modulus $p$. -/
  isLt : val < p
  deriving DecidableEq, Repr

namespace Fp

variable {p : Nat}

/-- Any element $x \in \mathbb{F}_p$ witnesses that the modulus $p$ is positive. -/
theorem pos (x : Fp p) : 0 < p :=
  Nat.lt_of_le_of_lt (Nat.zero_le x.val) x.isLt

/-- Reduce a natural number $n \in \mathbb{N}$ modulo $p$ into `Fp p`. -/
def ofNat (p : Nat) [NeZero p] (n : Nat) : Fp p :=
  ⟨n % p, Nat.mod_lt n (Nat.pos_of_ne_zero (NeZero.ne p))⟩

private theorem ofInt_toNat_lt (p : Nat) [NeZero p] (z : Int) :
    (z % (p : Int)).toNat < p := by
  have hp : (0 : Int) < p := by have := Nat.pos_of_ne_zero (NeZero.ne p); omega
  have h0 : 0 ≤ z % (p : Int) := Int.emod_nonneg z (Int.ne_of_gt hp)
  have h1 : z % (p : Int) < p := Int.emod_lt_of_pos z hp
  omega

/-- Reduce an integer $z \in \mathbb{Z}$ modulo $p$ into `Fp p` using the
    Euclidean remainder in $\{0, 1, \dots, p - 1\}$. -/
def ofInt (p : Nat) [NeZero p] (z : Int) : Fp p :=
  ⟨(z % (p : Int)).toNat, ofInt_toNat_lt p z⟩

instance [NeZero p] : OfNat (Fp p) n where
  ofNat := Fp.ofNat p n

instance [NeZero p] : Zero (Fp p) where
  zero := Fp.ofNat p 0

instance [NeZero p] : One (Fp p) where
  one := Fp.ofNat p 1

/-- Modular addition: $(x + y) \bmod p$. -/
def add (x y : Fp p) : Fp p :=
  ⟨(x.val + y.val) % p, Nat.mod_lt _ x.pos⟩

/-- Additive inverse (negation): $(-x) \bmod p$. -/
def neg (x : Fp p) : Fp p :=
  ⟨(p - x.val) % p, Nat.mod_lt _ x.pos⟩

/-- Modular subtraction: $(x - y) \bmod p$. -/
def sub (x y : Fp p) : Fp p :=
  ⟨(x.val + (p - y.val)) % p, Nat.mod_lt _ x.pos⟩

/-- Modular multiplication: $(x \cdot y) \bmod p$. -/
def mul (x y : Fp p) : Fp p :=
  ⟨(x.val * y.val) % p, Nat.mod_lt _ x.pos⟩

/-!
> **Design note (division by zero).** Every function in Lean must be total.
> Following standard formalization practice, we set `inv 0 = 0` and therefore
> $x / 0 = x \cdot 0 = 0$. This keeps downstream formulas (such as elliptic-curve
> slopes and ECDSA equations) free of dependent $y \neq 0$ proof arguments,
> while the field axiom `mul_inv_cancel` ($x \cdot x^{-1} = 1$) requires the
> explicit hypothesis $x \neq 0$ — so no proof can ever treat $0^{-1}$ as a
> genuine inverse.
-/

/-- Multiplicative inverse in $\mathbb{F}_p$ via the extended Euclidean algorithm.
    When $p$ is prime and $x \neq 0$, this satisfies $x \cdot x^{-1} = 1$.
    By convention for totality, `inv 0 = 0`. -/
def inv (x : Fp p) : Fp p :=
  if x.val = 0 then
    x
  else
    letI : NeZero p := ⟨Nat.ne_of_gt x.pos⟩
    Fp.ofInt p (extGcd x.val p).1

/-- Field division: $x / y = x \cdot y^{-1}$ (with $x / 0 = 0$ by convention). -/
def div (x y : Fp p) : Fp p :=
  mul x (inv y)

/-- Natural-number exponentiation in $\mathbb{F}_p$: $x^0 = 1$ and
    $x^{k+1} = x^k \cdot x$. -/
def pow (x : Fp p) : Nat → Fp p
  | 0 => ⟨1 % p, Nat.mod_lt 1 x.pos⟩
  | k + 1 => mul (pow x k) x

instance : Add (Fp p) := ⟨Fp.add⟩
instance : Neg (Fp p) := ⟨Fp.neg⟩
instance : Sub (Fp p) := ⟨Fp.sub⟩
instance : Mul (Fp p) := ⟨Fp.mul⟩
instance : Div (Fp p) := ⟨Fp.div⟩
instance : HPow (Fp p) Nat (Fp p) := ⟨Fp.pow⟩

private theorem ext_priv {x y : Fp p} (h : x.val = y.val) : x = y := by
  cases x; cases y; simp at h; subst h; rfl

private theorem ext_int {x y : Fp p} (h : (x.val : Int) = (y.val : Int)) : x = y :=
  ext_priv (by omega)

private theorem val_ofInt_priv [NeZero p] (z : Int) :
    ((Fp.ofInt p z).val : Int) = z % (p : Int) := by
  unfold Fp.ofInt
  have hp : (0 : Int) < p := by have := Nat.pos_of_ne_zero (NeZero.ne p); omega
  exact Int.toNat_of_nonneg (Int.emod_nonneg z (Int.ne_of_gt hp))

private theorem val_eq_zero_iff_priv [NeZero p] {x : Fp p} : x.val = 0 ↔ x = 0 :=
  ⟨fun h => ext_priv (by change x.val = 0 % p; rw [h, Nat.zero_mod]),
   fun h => by subst h; exact Nat.zero_mod p⟩

/-!
## 1.3 Commutative Ring Axioms

The identities below hold for **any** positive modulus $p > 0$ — primality is
not needed because $\mathbb{Z}/p\mathbb{Z}$ is always a commutative ring with
identity. (Where $0$ or $1$ appears in a statement, `[NeZero p]` ensures the
modulus is nonzero.)
-/

/-- Commutativity of addition: $x + y = y + x$. -/
theorem add_comm (x y : Fp p) : x + y = y + x :=
  ext_priv (by change (x.val + y.val) % p = (y.val + x.val) % p; rw [Nat.add_comm])

/-- Associativity of addition: $(x + y) + z = x + (y + z)$. -/
theorem add_assoc (x y z : Fp p) : (x + y) + z = x + (y + z) :=
  ext_priv (by
    change ((x.val + y.val) % p + z.val) % p = (x.val + (y.val + z.val) % p) % p
    rw [Nat.mod_add_mod, Nat.add_mod_mod, Nat.add_assoc])

/-- Additive identity: $x + 0 = x$. -/
@[simp] theorem add_zero [NeZero p] (x : Fp p) : x + 0 = x :=
  ext_priv (by
    change (x.val + 0 % p) % p = x.val
    rw [Nat.zero_mod, Nat.add_zero, Nat.mod_eq_of_lt x.isLt])

/-- Additive inverse: $x + (-x) = 0$. -/
@[simp] theorem add_neg [NeZero p] (x : Fp p) : x + (-x) = 0 :=
  ext_priv (by
    change (x.val + (p - x.val) % p) % p = 0 % p
    rw [Nat.add_mod_mod, Nat.add_sub_of_le (Nat.le_of_lt x.isLt), Nat.mod_self, Nat.zero_mod])

/-- Subtraction is addition of the additive inverse: $x - y = x + (-y)$. -/
theorem sub_eq_add_neg (x y : Fp p) : x - y = x + (-y) :=
  ext_priv (by
    change (x.val + (p - y.val)) % p = (x.val + (p - y.val) % p) % p
    rw [Nat.add_mod_mod])

/-- Commutativity of multiplication: $x \cdot y = y \cdot x$. -/
theorem mul_comm (x y : Fp p) : x * y = y * x :=
  ext_priv (by change (x.val * y.val) % p = (y.val * x.val) % p; rw [Nat.mul_comm])

/-- Associativity of multiplication: $(x \cdot y) \cdot z = x \cdot (y \cdot z)$. -/
theorem mul_assoc (x y z : Fp p) : (x * y) * z = x * (y * z) :=
  ext_priv (by
    change ((x.val * y.val) % p * z.val) % p = (x.val * ((y.val * z.val) % p)) % p
    rw [Nat.mod_mul_mod, Nat.mul_mod_mod, Nat.mul_assoc])

/-- Multiplicative identity: $x \cdot 1 = x$. -/
@[simp] theorem mul_one [NeZero p] (x : Fp p) : x * 1 = x :=
  ext_priv (by
    change (x.val * (1 % p)) % p = x.val
    rw [Nat.mul_mod_mod, Nat.mul_one, Nat.mod_eq_of_lt x.isLt])

/-- Distributivity of multiplication over addition:
    $x \cdot (y + z) = x \cdot y + x \cdot z$. -/
theorem mul_add (x y z : Fp p) : x * (y + z) = x * y + x * z :=
  ext_priv (by
    change (x.val * ((y.val + z.val) % p)) % p =
      ((x.val * y.val) % p + (x.val * z.val) % p) % p
    rw [Nat.mul_mod_mod, Nat.mod_add_mod, Nat.add_mod_mod, Nat.left_distrib])

private theorem zero_add_priv [NeZero p] (x : Fp p) : 0 + x = x := by
  rw [add_comm, add_zero]

private theorem neg_add_priv [NeZero p] (x : Fp p) : (-x) + x = 0 := by
  rw [add_comm, add_neg]

private theorem add_left_cancel_priv {a x y : Fp p} (h : a + x = a + y) : x = y := by
  haveI : NeZero p := ⟨Nat.ne_of_gt a.pos⟩
  calc x = 0 + x := (zero_add_priv x).symm
    _ = ((-a) + a) + x := by rw [neg_add_priv]
    _ = (-a) + (a + x) := add_assoc _ _ _
    _ = (-a) + (a + y) := by rw [h]
    _ = ((-a) + a) + y := (add_assoc _ _ _).symm
    _ = 0 + y := by rw [neg_add_priv]
    _ = y := zero_add_priv y

private theorem add_right_cancel_priv {a x y : Fp p} (h : x + a = y + a) : x = y := by
  rw [add_comm x a, add_comm y a] at h
  exact add_left_cancel_priv h

private theorem mul_zero_priv [NeZero p] (x : Fp p) : x * 0 = 0 :=
  ext_priv (by
    change (x.val * (0 % p)) % p = 0 % p
    rw [Nat.zero_mod, Nat.mul_zero, Nat.zero_mod])

private theorem mul_neg_priv (x y : Fp p) : x * (-y) = -(x * y) := by
  haveI : NeZero p := ⟨Nat.ne_of_gt x.pos⟩
  apply add_left_cancel_priv (a := x * y)
  rw [← mul_add, add_neg, mul_zero_priv, add_neg]

private theorem neg_neg_priv (x : Fp p) : -(-x) = x := by
  haveI : NeZero p := ⟨Nat.ne_of_gt x.pos⟩
  apply add_left_cancel_priv (a := -x)
  rw [add_neg, neg_add_priv]

private theorem sub_mul_priv (x y z : Fp p) : (x - y) * z = x * z - y * z := by
  rw [mul_comm, sub_eq_add_neg, mul_add, mul_neg_priv, ← sub_eq_add_neg,
      mul_comm z x, mul_comm z y]

/-!
## 1.4 Prime-Field Laws

The remaining three properties genuinely require $p$ to be **prime** (for
instance, in $\mathbb{Z}/6\mathbb{Z}$, $2 \cdot 3 \equiv 0$ so neither $2$ nor
$3$ is invertible). Notice that `sq_eq_sq_iff` already foreshadows the geometry
of Chapter 2: because a Weierstrass curve has equation $y^2 = x^3 + ax + b$,
every $x$-coordinate can correspond to **at most two** points on the curve,
namely $(x, y)$ and $(x, -y)$.
-/

/-- Multiplicative inverse: for prime $p$, every nonzero $x \in \mathbb{F}_p$
    satisfies $x \cdot x^{-1} = 1$. -/
theorem mul_inv_cancel (hp : IsPrime p) {x : Fp p} [NeZero p] (hx : x ≠ 0) :
    x * x.inv = 1 := by
  have hval_ne : x.val ≠ 0 := mt val_eq_zero_iff_priv.mp hx
  have hval_pos : 0 < x.val := Nat.pos_of_ne_zero hval_ne
  have hgcd : Nat.gcd x.val p = 1 := hp.2 x.val hval_pos x.isLt
  have hbez := extGcd_spec x.val p
  rw [hgcd] at hbez
  apply ext_int
  have hinv_val : (x.inv.val : Int) = (extGcd x.val p).1 % (p : Int) := by
    unfold Fp.inv
    simp only [hval_ne, ↓reduceIte]
    exact val_ofInt_priv _
  have h1val : ((1 : Fp p).val : Int) = (1 : Int) % (p : Int) := Int.natCast_emod 1 p
  change (((x.val * x.inv.val) % p : Nat) : Int) = ((1 : Fp p).val : Int)
  rw [Int.natCast_emod, Int.natCast_mul, hinv_val, h1val,
      Int.mul_emod, Int.emod_emod, ← Int.mul_emod, Int.mul_comm]
  have h1 : ((extGcd x.val p).1 * (x.val : Int) + (extGcd x.val p).2 * (p : Int)) % (p : Int) =
      ((extGcd x.val p).1 * (x.val : Int)) % (p : Int) :=
    Int.add_mul_emod_self_right _ _ _
  rw [← h1, hbez]
  rfl

/-- No zero divisors: for prime $p$, if $x \cdot y = 0$ then $x = 0$ or $y = 0$. -/
theorem eq_of_mul_eq_zero (hp : IsPrime p) {x y : Fp p} [NeZero p] (h : x * y = 0) :
    x = 0 ∨ y = 0 := by
  by_cases hx : x = 0
  · exact Or.inl hx
  · right
    have hinv : x.inv * x = 1 := by rw [mul_comm, mul_inv_cancel hp hx]
    calc y = y * 1 := (mul_one y).symm
      _ = 1 * y := mul_comm _ _
      _ = (x.inv * x) * y := by rw [hinv]
      _ = x.inv * (x * y) := mul_assoc _ _ _
      _ = x.inv * 0 := by rw [h]
      _ = 0 := mul_zero_priv _

/-- Square-root uniqueness up to sign: for prime $p$, $x^2 = y^2$ if and only if
    $x = y$ or $x = -y$. -/
theorem sq_eq_sq_iff (hp : IsPrime p) {x y : Fp p} [NeZero p] :
    x * x = y * y ↔ x = y ∨ x = -y := by
  constructor
  · intro h
    have hprod : (x - y) * (x + y) = 0 := by
      rw [mul_add, sub_mul_priv, sub_mul_priv, mul_comm y x,
          sub_eq_add_neg (x * x), sub_eq_add_neg (x * y),
          add_assoc, ← add_assoc (-(x * y)) (x * y),
          neg_add_priv, zero_add_priv, h, add_neg]
    rcases eq_of_mul_eq_zero hp hprod with h1 | h2
    · left
      apply add_right_cancel_priv (a := -y)
      rw [← sub_eq_add_neg, h1, add_neg]
    · right
      apply add_right_cancel_priv (a := y)
      rw [h2, neg_add_priv]
  · rintro (rfl | rfl)
    · rfl
    · rw [mul_comm, mul_neg_priv, mul_comm, mul_neg_priv, neg_neg_priv]

end Fp

end Specs.EC
