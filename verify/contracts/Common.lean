module

public import Kraken.OmniSemantics
public import Kraken.Mem

/-!
# Shared Contract Vocabulary (64-bit Little-Endian)

Architecture-neutral vocabulary for `verify/contracts/`. It imports only
Kraken's shared memory, layout, and omnisemantics — never `Kraken.X64`,
`Kraken.AArch64`, `verify/compiled/`, `verify/lib/`, or `verify/proofs/`.
Target-specific calling conventions instantiate `ABI` under
`verify/contracts/<arch>/` (e.g., `contracts/x86_64/SysV.lean`).

`DataMem` is a partial map from 64-bit byte addresses to bytes; accessing an
unmapped address (`a ∉ mem`) faults and fails `ABI.ProcSpec`.
-/

@[expose] public section

namespace Contracts

/-! ## Memory Reads -/

/-- Defaults to `0` if unmapped; contracts pair every live read with
    `Region.Mapped` so the default is never relied upon. -/
def readByte (mem : DataMem) (addr : BitVec 64) : UInt8 :=
  mem[addr]?.getD 0

def readBytes (mem : DataMem) (addr : BitVec 64) (len : Nat) : List UInt8 :=
  List.ofFn fun i : Fin len => readByte mem (addr + BitVec.ofNat 64 i.val)

def readNatLE (mem : DataMem) (addr : BitVec 64) : Nat → Nat
  | 0 => 0
  | n + 1 => (readByte mem addr).toNat + 256 * readNatLE mem (addr + 1#64) n

def readU32 (mem : DataMem) (addr : BitVec 64) : BitVec 32 :=
  BitVec.ofNat 32 (readNatLE mem addr 4)

def readU64 (mem : DataMem) (addr : BitVec 64) : BitVec 64 :=
  BitVec.ofNat 64 (readNatLE mem addr 8)

/-! ## Memory Regions, Aliasing, and Framing -/

/-- Contiguous byte span `[base, base + len)` wrapping modulo $2^{64}$.
    When `len = 0` it is empty, hence mapped and disjoint from every region
    even at `base = 0`. -/
structure Region where
  base : BitVec 64
  len : Nat

def Region.contains (r : Region) (a : BitVec 64) : Prop :=
  ∃ k < r.len, a = r.base + BitVec.ofNat 64 k

def Region.Mapped (r : Region) (mem : DataMem) : Prop :=
  ∀ a, r.contains a → a ∈ mem

def Region.Zeroed (r : Region) (mem : DataMem) : Prop :=
  ∀ a, r.contains a → mem[a]? = some 0

def Region.Disjoint (r₁ r₂ : Region) : Prop :=
  ∀ a, ¬ (r₁.contains a ∧ r₂.contains a)

def AllMapped (mem : DataMem) (rs : List Region) : Prop :=
  ∀ r ∈ rs, r.Mapped mem

def DisjointLists (as bs : List Region) : Prop :=
  ∀ a ∈ as, ∀ b ∈ bs, a.Disjoint b

def PairwiseDisjoint (rs : List Region) : Prop :=
  rs.Pairwise Region.Disjoint

def AgreeOn (m₁ m₂ : DataMem) (rs : List Region) : Prop :=
  ∀ r ∈ rs, ∀ a, r.contains a → m₁[a]? = m₂[a]?

def SameDomain (m₁ m₂ : DataMem) : Prop :=
  ∀ a : BitVec 64, a ∈ m₁ ↔ a ∈ m₂

/-- `after` has the same mapped domain as `before` and matches it outside
    `extra` and `written`. Because `DataMem` has no read/write permission bits
    (and code memory is separate), this compares entry and exit only; it does
    not rule out a temporary write followed by restoring the original byte. -/
def UnchangedOutside (before after : DataMem) (extra : BitVec 64 → Prop)
    (written : List Region) : Prop :=
  SameDomain after before ∧
  ∀ a, ¬ extra a → (∀ r ∈ written, ¬ r.contains a) → after[a]? = before[a]?

/-! ## Linked Object Files -/

def Contains {Instr Const : Type}
    (prog frag : Kraken.Program Instr Const) : Prop :=
  ∃ pre post, pre ++ frag ++ post = prog

def labelAt {Instr Const : Type} (prog : Kraken.Program Instr Const)
    [Kraken.Layout prog] (lbl : Kraken.Label) : Option Int64 :=
  @Kraken.Labels.label? prog.toExecutable.labels lbl

def Placed {Instr Const : Type} (prog : Kraken.Program Instr Const)
    [Kraken.Layout prog] (lbl : Kraken.Label) (align : Nat)
    (base : Int64) : Prop :=
  labelAt prog lbl = some base ∧ base.toBitVec.toNat % align = 0

structure LoadedRodata where
  region : Region
  loaded : DataMem → Prop

/-- A lifted object file's code, `.rodata`, optional `.bss`
    `(label, size, align)`, and external labels whose addresses it takes. -/
structure ObjectFile (Prog : Type) where
  prog : Prog
  rodataLabel : Kraken.Label
  rodataSize : Nat
  rodataAlign : Nat
  rodataLoaded : BitVec 64 → DataMem → Prop
  bss : Option (Kraken.Label × Nat × Nat) := none
  addrLabels : List Kraken.Label := []

/-- Every object in `objs` appears as a contiguous slice of `prog`, its
    `.rodata` and optional `.bss` are placed at `ro` and `bss` with the required
    alignment (including any internal alignment-padding gaps inside each packed
    span), and every address-taken external label resolves directly (no PLT
    trampoline) to a nonzero address. `Kraken.WellFormedLayout` ensures unique
    labels and total program size below $2^{64}$. -/
def Linked {Instr Const : Type} (prog : Kraken.Program Instr Const)
    [Kraken.Layout prog] :
    List (ObjectFile (Kraken.Program Instr Const)) →
    List LoadedRodata → List Region → Prop
  | [], ro, bss => ro = [] ∧ bss = []
  | o :: os, ro, bss =>
      Contains prog o.prog ∧
      (∀ l ∈ o.addrLabels, ∃ a : Int64, labelAt prog l = some a ∧ a ≠ 0) ∧
      ∃ (rb : Int64) (ro' : List LoadedRodata) (bss' : List Region),
        Placed prog o.rodataLabel o.rodataAlign rb ∧
        ro = ⟨⟨rb.toBitVec, o.rodataSize⟩, o.rodataLoaded rb.toBitVec⟩ :: ro' ∧
        (match o.bss with
         | none => bss = bss'
         | some (lbl, sz, al) =>
             ∃ bb : Int64, Placed prog lbl al bb ∧
               bss = ⟨bb.toBitVec, sz⟩ :: bss') ∧
        Linked prog os ro' bss'

/-! ## External Runtime State -/

/-- Abstract per-call stack budget (capped below `2 ^ 60` so nested calls cannot
    wrap) and private memory (e.g., a thread-local error queue or CPU-feature
    cache) owned by external callees. -/
structure ExtState where
  stack : Nat
  stackLt : stack < 2 ^ 60
  priv : BitVec 64 → Prop
  inv : DataMem → Prop
  invLocal : ∀ m₁ m₂, (∀ a, priv a → m₁[a]? = m₂[a]?) → inv m₁ → inv m₂

def ExtState.Disjoint (ext : ExtState) (r : Region) : Prop :=
  ∀ a, r.contains a → ¬ ext.priv a

def ExtState.DisjointAll (ext : ExtState) (rs : List Region) : Prop :=
  ∀ r ∈ rs, ext.Disjoint r

def ExtState.none : ExtState where
  stack := 0
  stackLt := by decide
  priv := fun _ => False
  inv := fun _ => True
  invLocal := fun _ _ _ h => h

/-! ## Target ABI and Procedure Contracts -/

/-- Machine semantics and C calling convention for a 64-bit little-endian Kraken
    target (e.g., x86-64 System V or AArch64 AAPCS64). Passed explicitly rather
    than as a typeclass so multiple ABIs can share one ISA (e.g., Linux vs.
    Android `x18` handling) and readers see which ABI a contract uses. -/
structure ABI where
  Instr : Type
  Const : Type
  State : Type
  step1 : Kraken.Executable Instr Const →
    Kraken.MachineState State → @Post (Kraken.MachineState State) → Prop
  dmem : State → DataMem
  /-- The `i`-th 8-byte-slotted integer/pointer argument at callee entry. -/
  arg : State → Nat → BitVec 64
  /-- The 64-bit integer/pointer return register on exit (e.g., `rax`, `x0`). -/
  ret : State → BitVec 64
  /-- Writable scratch stack below entry SP (including any red zone). -/
  stackScratch : State → (stackBytes : Nat) → Region
  /-- Mapped entry stack span: `stackScratch`, any stack-stored return address,
      and any stack-passed arguments for an `nArgs`-argument call. -/
  callFrame : State → (stackBytes nArgs : Nat) → Region
  /-- Callee-entry ABI invariant (SP alignment, return address `ra`, and any
      fixed flags such as x86-64 `df = false`). -/
  entryOk : State → (ra : Int64) → Prop
  /-- Return ABI invariant (SP restoration and callee-saved registers/flags). -/
  returnOk : (entry exit : State) → Prop

abbrev ABI.Program (abi : ABI) : Type :=
  Kraken.Program abi.Instr abi.Const

/-- Total correctness via Kraken's omnisemantics: every execution from `lbl`
    (for all nondeterministic choices of architecturally undefined values, such
    as status flags) terminates at `ra` without faulting or hitting an
    unimplemented instruction. -/
def ABI.ProcSpec (abi : ABI) (prog : abi.Program) [Kraken.Layout prog]
    (lbl : Kraken.Label) (pre : abi.State → Int64 → Prop)
    (post : abi.State → abi.State → Prop) : Prop :=
  ∃ entry : Int64,
    labelAt prog lbl = some entry ∧
    ∀ (s : abi.State) (ra : Int64), pre s ra →
      Eventually (abi.step1 prog.toExecutable)
        (fun sf => sf.pc = ra ∧ post s sf.data) ⟨s, entry⟩

/-- C-level view of callee entry: integer/pointer arguments and memory. -/
structure CallEntry where
  arg : Nat → BitVec 64
  mem : DataMem

/-- Per-call footprint and specification for `ABI.CFuncSpec`. `callFrame`,
    `reads`, and `writes` must all be mapped; `reads` may overlap one another;
    `writes` must be pairwise disjoint and disjoint from `reads`; both must be
    disjoint from `callFrame` and `ext.priv`. `post` observes only the 64-bit
    return value and exit memory. -/
structure CallSpec where
  reads : List Region := []
  writes : List Region := []
  pre : Prop := True
  post : BitVec 64 → DataMem → Prop := fun _ _ => True

def ABI.CFuncPre (abi : ABI) (ext : ExtState) (nArgs stackBytes : Nat)
    (spec : CallEntry → CallSpec) (s : abi.State) (ra : Int64) : Prop :=
  let mem := abi.dmem s
  let c := spec ⟨abi.arg s, mem⟩
  let frame := abi.callFrame s stackBytes nArgs
  abi.entryOk s ra ∧
  AllMapped mem (frame :: c.reads ++ c.writes) ∧
  PairwiseDisjoint c.writes ∧
  DisjointLists c.writes c.reads ∧
  DisjointLists (c.reads ++ c.writes) [frame] ∧
  ext.inv mem ∧
  ext.DisjointAll (frame :: c.reads ++ c.writes) ∧
  c.pre

/-- Callee-entry contract under `abi` for a C function of `nArgs`
    integer/pointer arguments using at most `stackBytes` of scratch stack. Pass
    `ExtState.none` for pure callees that touch no external state. -/
def ABI.CFuncSpec (abi : ABI) (prog : abi.Program) [Kraken.Layout prog]
    (lbl : Kraken.Label) (ext : ExtState) (nArgs stackBytes : Nat)
    (spec : CallEntry → CallSpec) : Prop :=
  abi.ProcSpec prog lbl (abi.CFuncPre ext nArgs stackBytes spec) fun s sf =>
    let c := spec ⟨abi.arg s, abi.dmem s⟩
    abi.returnOk s sf ∧
    UnchangedOutside (abi.dmem s) (abi.dmem sf) ext.priv
      (abi.stackScratch s stackBytes :: c.writes) ∧
    ext.inv (abi.dmem sf) ∧
    c.post (abi.ret sf) (abi.dmem sf)

end Contracts

end
