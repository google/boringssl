import contracts.Common
import specs.ec.ECDSA

/-!
# Shared Contract Shape: Fixed-Width ECDSA

Architecture-neutral (LP64 little-endian) contract definitions for
`EC_group_p{256,384,521}` (`crypto/fipsmodule/ec/ec.cc.inc`) and the two core
fixed-width (IEEE P1363, big-endian `r || s`) ECDSA functions in
`crypto/fipsmodule/ecdsa/ecdsa.cc.inc`:

```c
const EC_GROUP *EC_group_p{256,384,521}(void);

int ecdsa_verify_fixed_no_self_test(const uint8_t *digest, size_t digest_len,
                                    const uint8_t *sig, size_t sig_len,
                                    const EC_KEY *key);

static int ecdsa_sign_impl(const EC_GROUP *group, int *out_retry, uint8_t *sig,
                           size_t *out_sig_len, size_t max_sig_len,
                           const EC_SCALAR *priv_key, const EC_SCALAR *k,
                           const uint8_t *digest, size_t digest_len);
```

Verifying `EC_group_p*()` directly avoids specifying `EC_GROUP`, `EC_METHOD`, or
`BN_MONT_CTX` layouts here; only the four `EC_KEY`/`EC_POINT` offsets (plus
sizes `56`/`224` and `EC_JACOBIAN`'s 72-byte stride) remain. Concrete per-target
instantiations and closed headline `Prop`s live under
`verify/contracts/<arch>/ec/ECDSA.lean`.
-/

namespace Contracts.EC

open Kraken (Layout WellFormedLayout)
open Specs.EC

/-! ## Public-Key Layout (LP64 Little-Endian) -/

/-- Is the canonical `limbs`-word Montgomery form of `x` (in `[0, p)`) at
    `addr`? -/
def IsMontFelem (mem : DataMem) (addr : BitVec 64) (limbs : Nat)
    {p : Nat} [NeZero p] (x : Fp p) : Prop :=
  readNatLE mem addr (8 * limbs) = (x.val * 2 ^ (64 * limbs)) % p

/-- `EC_JACOBIAN` (three 72-byte `EC_FELEM` slots) encoding a finite affine
    point `Q`; the point at infinity is excluded. -/
def IsMontJacobian (mem : DataMem) (addr : BitVec 64) (limbs : Nat)
    {p : Nat} [NeZero p] (Q : AffinePoint p) : Prop :=
  match Q with
  | .infinity => False
  | .affine qx qy =>
      -- `(X : Y : Z)` represents `(X / Z², Y / Z³)` with `Z ≠ 0`.
      ∃ X Y Z : Fp p, Z ≠ 0 ∧ X = qx * Z ^ 2 ∧ Y = qy * Z ^ 3 ∧
        IsMontFelem mem addr limbs X ∧
        IsMontFelem mem (addr + 72#64) limbs Y ∧
        IsMontFelem mem (addr + 144#64) limbs Z

/-- `bssl::ECKey` (56 B) referencing `group` (`+0x08`) and a non-null `EC_POINT`
    `pub_key` (`+0x10`, 224 B, `raw` at `+0x08`) holding a finite on-curve `Q`
    (`crypto/fipsmodule/ec/internal.h`). `ecdsa_meth` (`+0x28`) is required to
    be `NULL` by the underlying proof invariant even though
    `ecdsa_verify_fixed_no_self_test` ignores it; `n • Q = O` is omitted as a
    precondition because these curves have cofactor `1`. -/
def IsEcVerifyKey (mem : DataMem) {p : Nat} [NeZero p]
    (curve : WeierstrassCurve p) (limbs : Nat) (group key : BitVec 64)
    (Q : AffinePoint p) : Prop :=
  let pub := readU64 mem (key + 0x10#64)       -- key->pub_key
  readU64 mem (key + 0x08#64) = group ∧        -- key->group == group
  readU64 mem (key + 0x28#64) = 0#64 ∧         -- key->ecdsa_meth == NULL
  pub ≠ 0#64 ∧                                 -- key->pub_key != NULL
  curve.onCurve Q ∧
  IsMontJacobian mem (pub + 0x08#64) limbs Q   -- key->pub_key->raw

/-! ## Sequential ECDSA Contract -/

/-- Per-curve, per-target parameters instantiating the ECDSA contracts. -/
structure EcdsaCurve (abi : ABI) (p n : Nat) [NeZero p] [NeZero n] where
  curve : WeierstrassCurve p
  generator : AffinePoint p
  limbs : Nat                  -- 64-bit words per field element / scalar
  sigLen : Nat                 -- fixed-width `r || s` length in bytes
  initLabel : Kraken.Label     -- `EC_group_p*`
  verifyLabel : Kraken.Label   -- `ecdsa_verify_fixed_no_self_test`
  signLabel : Kraken.Label     -- `ecdsa_sign_impl`
  -- Upper bound on callee-side stack bytes used, as a function of `ext.stack`.
  initStack : Nat → Nat
  verifyStack : Nat → Nat
  signStack : Nat → Nat
  objects : List (ObjectFile abi.Program)
  -- Assumed contracts for external libc/runtime callees.
  externals : ∀ (prog : abi.Program) [Layout prog], ExtState → Prop
  -- Reference functions from `verify/specs/ec/`.
  signWithNonceBytes : Fp n → Fp n → List UInt8 → Option (List UInt8)
  verifyBytes : AffinePoint p → List UInt8 → List UInt8 → Bool

/-- Per-call spec for `ecdsa_verify_fixed_no_self_test`, given the `EC_GROUP *`
    `g` and post-init memory `mInit` produced by `EC_group_p*()`, and `pinned`
    (the `.bss` and `.rodata` regions). -/
def ecdsaVerifyCall {abi : ABI} {p n : Nat} [NeZero p] [NeZero n]
    (cfg : EcdsaCurve abi p n) (pinned : List Region) (mInit : DataMem)
    (g : BitVec 64) (Q : AffinePoint p) (s : CallEntry) : CallSpec :=
  let digestPtr := s.arg 0; let digestLen := (s.arg 1).toNat
  let sigPtr := s.arg 2;    let sigLen := (s.arg 3).toNat
  -- `key->pub_key` is mapped because `[key, key + 56)` is in `reads`.
  let key := s.arg 4;       let pub := readU64 s.mem (key + 0x10#64)
  -- `sig` and `digest` need only be mapped when `sig` is non-NULL and has the
  -- expected fixed length; otherwise verification returns 0 without reading.
  let ok := sigPtr ≠ 0#64 ∧ sigLen = cfg.sigLen
  let inputs :=
    if ok then [⟨sigPtr, cfg.sigLen⟩, ⟨digestPtr, digestLen⟩] else []
  -- All inputs are read-only and may overlap; `writes` defaults to `[]`.
  { reads := inputs ++ [⟨key, 56⟩, ⟨pub, 224⟩] ++ pinned
    pre :=
      -- `.bss` and `.rodata` still match their state after `EC_group_p*()`.
      AgreeOn s.mem mInit pinned ∧
      -- `key` is a valid `EC_KEY` for group `g` holding public key `Q`.
      IsEcVerifyKey s.mem cfg.curve cfg.limbs g key Q
    post := fun ret _ =>
      -- Returns 1 iff `sig` has valid shape and the spec accepts, else 0.
      let accepted : Bool :=
        if ok then
          cfg.verifyBytes Q (readBytes s.mem digestPtr digestLen)
            (readBytes s.mem sigPtr cfg.sigLen)
        else false
      ret = if accepted then 1#64 else 0#64 }

/-- Per-call spec for `ecdsa_sign_impl` with private key `d` and explicit nonce
    `k`, given `g`, `mInit`, and `pinned` from `EC_group_p*()`. Only the active
    low `8 * limbs` bytes of `priv_key` and `k` are read (and `priv_key`, `k`,
    `digest` remain required mapped even when `max_sig_len < sigLen`). On `none`
    (`r = 0` or `s = 0`), `sig` and `out_sig_len` stay in `writes` even though
    the C++ code only writes them on success; on `some`, `*out_retry` is left
    unconstrained because callers only inspect it when the return value is
    `0`. -/
def ecdsaSignImplCall {abi : ABI} {p n : Nat} [NeZero p] [NeZero n]
    (cfg : EcdsaCurve abi p n) (pinned : List Region) (mInit : DataMem)
    (g : BitVec 64) (d k : Fp n) (s : CallEntry) : CallSpec :=
  let outRetry := s.arg 1;  let sigPtr := s.arg 2
  let outSigLen := s.arg 3; let maxSigLen := (s.arg 4).toNat
  let privPtr := s.arg 5;   let kPtr := s.arg 6
  let digestPtr := s.arg 7; let digestLen := (s.arg 8).toNat
  let sb := 8 * cfg.limbs   -- active byte width of an `EC_SCALAR`
  { reads := [⟨privPtr, sb⟩, ⟨kPtr, sb⟩, ⟨digestPtr, digestLen⟩] ++ pinned
    -- `sig` and `out_sig_len` are only writable (and required mapped) when the
    -- caller's buffer is large enough to hold the signature.
    writes :=
      if cfg.sigLen ≤ maxSigLen then
        [⟨outRetry, 4⟩, ⟨sigPtr, cfg.sigLen⟩, ⟨outSigLen, 8⟩]
      else [⟨outRetry, 4⟩]
    pre :=
      -- `group` is the `EC_GROUP *` returned by `EC_group_p*()`.
      s.arg 0 = g ∧
      -- `.bss` and `.rodata` still match their state after `EC_group_p*()`.
      AgreeOn s.mem mInit pinned ∧
      -- `d` and `k` are both in `[1, n - 1]`.
      isValidPrivateKey d ∧ k ≠ 0 ∧
      -- `priv_key` and `k` hold `d` and `k` in little-endian order.
      readNatLE s.mem privPtr sb = d.val ∧
      readNatLE s.mem kPtr sb = k.val
    post := fun ret mem' =>
      if maxSigLen < cfg.sigLen then
        -- Buffer too small: return 0 and set `*out_retry = 0`.
        ret = 0#64 ∧ readU32 mem' outRetry = 0#32
      else
        match cfg.signWithNonceBytes d k
            (readBytes s.mem digestPtr digestLen) with
        -- `r = 0` or `s = 0`: return 0 and set `*out_retry` nonzero.
        | none => ret = 0#64 ∧ readU32 mem' outRetry ≠ 0#32
        -- Success: return 1, write `*out_sig_len = sigLen`, and write `sig`.
        | some sig =>
            ret = 1#64 ∧
            readU64 mem' outSigLen = BitVec.ofNat 64 cfg.sigLen ∧
            readBytes mem' sigPtr cfg.sigLen = sig }

/-- Per-call spec for `EC_group_p{256,384,521}()`. Its postcondition asserts
    that the returned `EC_GROUP *` `g` is non-NULL and makes subsequent calls to
    `ecdsa_verify_fixed_no_self_test` and `ecdsa_sign_impl` satisfy their specs
    in any memory preserving the post-init `.bss` and `.rodata`. -/
def ecdsaInitCall {abi : ABI} {p n : Nat} [NeZero p] [NeZero n]
    (cfg : EcdsaCurve abi p n) (prog : abi.Program) [Layout prog]
    (ext : ExtState) (ro : List LoadedRodata) (bss : List Region)
    (s : CallEntry) : CallSpec :=
  let roRegions := ro.map LoadedRodata.region
  -- Regions that later sign/verify calls must keep equal to `mInit`.
  let pinned := bss ++ roRegions
  { reads := roRegions
    writes := bss
    pre :=
      -- Address 0 is unmapped, so `.bss` pointers (including `g`) are non-NULL.
      (0#64 : BitVec 64) ∉ s.mem ∧
      -- Every object's `.rodata` bytes are loaded.
      (∀ r ∈ ro, r.loaded s.mem) ∧
      -- `.bss` is zeroed on entry (first call in the address space).
      (∀ r ∈ bss, r.Zeroed s.mem)
    -- `g` is the returned `EC_GROUP *`; `mInit` is the post-init memory.
    post := fun g mInit =>
      g ≠ 0#64 ∧
      -- `ecdsa_verify_fixed_no_self_test` (5 args) meets `ecdsaVerifyCall`.
      (∀ Q : AffinePoint p,
        abi.CFuncSpec prog cfg.verifyLabel ext 5
          (cfg.verifyStack ext.stack)
          (ecdsaVerifyCall cfg pinned mInit g Q)) ∧
      -- `ecdsa_sign_impl` (9 args) meets `ecdsaSignImplCall`.
      (∀ d k : Fp n,
        abi.CFuncSpec prog cfg.signLabel ext 9
          (cfg.signStack ext.stack)
          (ecdsaSignImplCall cfg pinned mInit g d k)) }

/-- Calling `EC_group_p*()` from zeroed `.bss` (with `NULL` unmapped) returns a
    non-null `g` such that, in any memory agreeing with the post-init `.bss` and
    `.rodata`, `ecdsa_verify_fixed_no_self_test` and `ecdsa_sign_impl` match
    their specs (returning 64-bit zero-extended `0`/`1`). -/
def EcdsaContract {abi : ABI} {p n : Nat} [NeZero p] [NeZero n]
    (cfg : EcdsaCurve abi p n) : Prop :=
  -- For any enclosing program, layout, and external runtime state:
  ∀ (prog : abi.Program) [WellFormedLayout prog] (ext : ExtState)
    (ro : List LoadedRodata) (bss : List Region),
    -- the compiled objects are linked into `prog` at `ro` and `bss`,
    Linked prog cfg.objects ro bss →
    -- the assumed external callees satisfy their contracts, and therefore
    cfg.externals prog ext →
    -- `EC_group_p*()` (0 args) satisfies `ecdsaInitCall` (hence sign/verify).
    abi.CFuncSpec prog cfg.initLabel ext 0 (cfg.initStack ext.stack)
      (ecdsaInitCall cfg prog ext ro bss)

/-- Single-point non-vacuity check: linking, `EC_group_p*()` entry, and (for any
    post-init memory keeping `.bss` and `.rodata` mapped, as guaranteed by
    `SameDomain` on exit from `EC_group_p*()`) succeeding sign and verify calls
    on the same `digest` and `sig` are satisfiable at `ExtState.none` with
    `NULL` unmapped. Does not test `ext.stack > 0` or nonempty `ext.priv`. -/
def EcdsaSatisfiable {abi : ABI} {p n : Nat} [NeZero p] [NeZero n]
    (cfg : EcdsaCurve abi p n) : Prop :=
  -- A concrete program, layout, `.rodata`/`.bss` placement, and init state:
  ∃ (prog : abi.Program) (_ : WellFormedLayout prog)
    (ro : List LoadedRodata) (bss : List Region)
    (sInit : abi.State) (ra : Int64),
    let pinned := bss ++ ro.map LoadedRodata.region
    -- Objects are linked and externals hold via stateless, zero-stack stubs.
    Linked prog cfg.objects ro bss ∧
    cfg.externals prog .none ∧
    -- `sInit` satisfies `EC_group_p*()`'s entry precondition.
    abi.CFuncPre .none 0 (cfg.initStack 0)
      (ecdsaInitCall cfg prog .none ro bss) sInit ra ∧
    -- For any post-init memory keeping `.bss`/`.rodata` mapped and any `g`:
    ∀ (mInit : DataMem) (g : BitVec 64),
      AllMapped mInit pinned →
      ∃ (d k : Fp n) (sig : List UInt8) (sS sV : abi.State),
        let Q := cfg.curve.scalarMul d.val cfg.generator
        -- `digest` read from `sS`'s `digest` (arg 7) and `digest_len` (arg 8).
        let digest :=
          readBytes (abi.dmem sS) (abi.arg sS 7) (abi.arg sS 8).toNat
        -- `sS` satisfies `ecdsa_sign_impl`'s precondition with `NULL` unmapped,
        -- a large enough `max_sig_len` (arg 4), and a succeeding spec result.
        (0#64 : BitVec 64) ∉ abi.dmem sS ∧
        abi.CFuncPre .none 9 (cfg.signStack 0)
          (ecdsaSignImplCall cfg pinned mInit g d k) sS ra ∧
        cfg.sigLen ≤ (abi.arg sS 4).toNat ∧
        cfg.signWithNonceBytes d k digest = some sig ∧
        -- `sV` satisfies `ecdsa_verify_fixed_no_self_test`'s precondition with
        -- `NULL` unmapped, non-NULL `sig` (arg 2) of length `sigLen` (arg 3),
        -- the same `digest` (args 0–1) and `sig`, and an accepting spec result.
        (0#64 : BitVec 64) ∉ abi.dmem sV ∧
        abi.CFuncPre .none 5 (cfg.verifyStack 0)
          (ecdsaVerifyCall cfg pinned mInit g Q) sV ra ∧
        abi.arg sV 2 ≠ 0#64 ∧ (abi.arg sV 3).toNat = cfg.sigLen ∧
        readBytes (abi.dmem sV) (abi.arg sV 0) (abi.arg sV 1).toNat = digest ∧
        readBytes (abi.dmem sV) (abi.arg sV 2) cfg.sigLen = sig ∧
        cfg.verifyBytes Q digest sig = true

/-!
## Shared Caveats and Scope

- **Outer wrappers and DER.** `ecdsa_verify_fixed`, `ecdsa_sign_fixed` (key
  unpacking, SHA-512 hedging, nonce sampling, retry loop, FIPS service
  indicator), `ecdsa_sign_fixed_with_nonce_for_known_answer_test`, and the
  ASN.1/DER wrappers (`ECDSA_{sign,verify,do_sign,do_verify}`) are excluded.
- **Nonce and `k = 0`.** `ecdsa_sign_impl` takes an explicit `k ∈ [1, n - 1]`;
  nonce generation, RNG quality, and `k = 0` are excluded.
- **`static` linkage.** `ecdsa_sign_impl` has internal linkage; each target
  instantiation relies on the compiler emitting it out-of-line with the standard
  C ABI, which another compiler or flag set could inline or change.
- **Singleton, fresh init.** Only the first call to one `EC_group_p*()` from
  zeroed `.bss` is covered (not repeat calls, concurrency, initializing multiple
  curves in the same `.bss`, or `EC_GROUP_new_curve_GFp`). Full packed `.rodata`
  and `.bss` spans (including alignment-padding gaps) must be mapped. `EC_KEY`
  constructors and `NULL` `group`/`pub_key` early returns are excluded.
- **Postconditions and side channels.** Specific `ERR_put_error` codes, zeroing
  of secret stack scratch, `.rodata` write-then-restore (no R/W bits), and
  constant-time behavior (checked by Valgrind) are not covered. See each
  `contracts/<arch>/ec/ECDSA.lean` for target-specific caveats and build flags.
-/

end Contracts.EC
