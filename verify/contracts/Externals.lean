import contracts.Common

/-!
# Assumed Contracts for External Callees

Architecture-neutral specifications for shared libc and runtime callees. These
appear as **hypotheses** of headline contracts and are therefore part of the
trusted statement. Architecture-specific externals (such as
`OPENSSL_get_ia32cap`) live under `verify/contracts/<arch>/`.

- **Pure helpers (`ExtState.none`)** assume no unmodeled runtime globals or
  lazy-PLT GOT writes (e.g., `BIND_NOW`). `MemcpySpec` and `MemsetSpec` are
  assumed on **libc** `memcpy`/`memset` and allow `NULL` or unmapped pointers
  when `n = 0`, which is slightly stronger than ISO C17/C++17.
- **Stateful helpers** inherit `SameDomain` from `ABI.CFuncSpec`, so any memory
  they touch must already be mapped inside `ext.priv` (no `mmap`/`brk`). They
  also abstract instructions outside Kraken's `step1` (such as CPU-feature
  queries, TLS, atomic instructions, and `futex` syscalls).
-/

namespace Contracts

open Kraken (Layout)

def MemcpySpec (abi : ABI) (prog : abi.Program) [Layout prog]
    (stackBytes : Nat) (lbl : Kraken.Label) : Prop :=
  abi.CFuncSpec prog lbl .none 3 stackBytes fun s =>
    let dst := s.arg 0; let src := s.arg 1; let n := (s.arg 2).toNat
    { reads := [⟨src, n⟩]
      writes := [⟨dst, n⟩]
      post := fun ret mem' =>
        ret = dst ∧
        ∀ k < n,
          mem'[dst + BitVec.ofNat 64 k]? = s.mem[src + BitVec.ofNat 64 k]? }

def MemsetSpec (abi : ABI) (prog : abi.Program) [Layout prog]
    (stackBytes : Nat) (lbl : Kraken.Label) : Prop :=
  abi.CFuncSpec prog lbl .none 3 stackBytes fun s =>
    let dst := s.arg 0; let n := (s.arg 2).toNat
    let c := UInt8.ofBitVec ((s.arg 1).truncate 8)
    { writes := [⟨dst, n⟩]
      post := fun ret mem' =>
        ret = dst ∧
        ∀ k < n, mem'[dst + BitVec.ofNat 64 k]? = some c }

def OpensslCleanseSpec (abi : ABI) (prog : abi.Program) [Layout prog]
    (stackBytes : Nat) (lbl : Kraken.Label) : Prop :=
  abi.CFuncSpec prog lbl .none 2 stackBytes fun s =>
    let ptr := s.arg 0; let len := (s.arg 1).toNat
    { writes := [⟨ptr, len⟩]
      post := fun _ mem' => (Region.mk ptr len).Zeroed mem' }

/-- `a` and `b` may overlap arbitrarily because both are in `reads`. -/
def CryptoMemcmpSpec (abi : ABI) (prog : abi.Program) [Layout prog]
    (stackBytes : Nat) (lbl : Kraken.Label) : Prop :=
  abi.CFuncSpec prog lbl .none 3 stackBytes fun s =>
    let a := s.arg 0; let b := s.arg 1; let len := (s.arg 2).toNat
    { reads := [⟨a, len⟩, ⟨b, len⟩]
      post := fun ret _ =>
        ret.truncate 32 = 0#32 ↔
          readBytes s.mem a len = readBytes s.mem b len }

/-- Only `OPENSSL_free(NULL)` is assumed, so proofs must show `OPENSSL_free` is
    never called with a non-null pointer. -/
def OpensslFreeNullSpec (abi : ABI) (prog : abi.Program) [Layout prog]
    (stackBytes : Nat) (lbl : Kraken.Label) : Prop :=
  abi.CFuncSpec prog lbl .none 1 stackBytes fun s => { pre := s.arg 0 = 0#64 }

/-- Does not require the `file` pointer (`arg 3`) to be mapped, as
    `ERR_put_error` stores it without dereferencing it; later callers of
    `ERR_get_error_line` expect that string to remain mapped in `.rodata`. -/
def ErrPutErrorSpec (abi : ABI) (prog : abi.Program) [Layout prog]
    (ext : ExtState) (lbl : Kraken.Label) : Prop :=
  abi.CFuncSpec prog lbl ext 5 ext.stack fun _ => {}

/-- Fresh-only (`*once = 0`), single-threaded contract for `bssl::CRYPTO_once`,
    assuming Linux's 4-byte, 4-byte-aligned `pthread_once_t` with
    `CRYPTO_ONCE_INIT = 0`. `ext.stack` covers `CRYPTO_once`'s own frame
    (including any saved or pushed return address for `init`). `once` is
    disjoint from `reads`, `writes`, `callFrame`, and `ext.priv` (ruling out
    re-entrancy on the same control word), and `AgreeOn` locality lets
    `CRYPTO_once` touch `*once`, its own stack frame, and `ext.priv` around
    `init`. Does not model `pthread_cancel` unwinding or require `init` to sit
    at a nonzero address. -/
def CryptoOnceSpec (abi : ABI) (prog : abi.Program) [Layout prog]
    (ext : ExtState) (lbl : Kraken.Label) : Prop :=
  -- `initLbl` is the callback argument.
  ∀ (initLbl : Kraken.Label) (initStack : Nat)
    (reads writes : List Region) (P Q : DataMem → Prop),
    initStack < 2 ^ 62 →
    (∀ m₁ m₂, AgreeOn m₁ m₂ (reads ++ writes) → P m₁ → P m₂) →
    (∀ m₁ m₂, AgreeOn m₁ m₂ (reads ++ writes) → Q m₁ → Q m₂) →
    -- `initLbl` is a zero-argument function that assumes `P` and ensures `Q`.
    abi.CFuncSpec prog initLbl ext 0 initStack
      (fun s => { reads, writes, pre := P s.mem,
                  post := fun _ mem' => Q mem' }) →
    abi.CFuncSpec prog lbl ext 2 (ext.stack + initStack) fun s =>
      let once : Region := ⟨s.arg 0, 4⟩
      { reads
        writes := once :: writes
        pre :=
          -- `once` is non-NULL.
          s.arg 0 ≠ 0#64 ∧
          -- alignof(*once) = 4.
          (s.arg 0).toNat % 4 = 0 ∧
          -- `*once` is zeroed on entry. The verification assumes that it's
          -- running for the first time in the address space.
          once.Zeroed s.mem ∧
          -- The callback argument equals the address of `initLbl`.
          (∃ entry : Int64,
            labelAt prog initLbl = some entry ∧ s.arg 1 = entry.toBitVec) ∧
          P s.mem
        post := fun _ mem' => Q mem' }

end Contracts
