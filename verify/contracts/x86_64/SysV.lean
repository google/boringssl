module

public import Kraken.X64.OmniSemantics
public import contracts.Common

/-!
# x86-64 System V AMD64 ABI

Instantiates `Contracts.ABI` for Kraken's x86-64 model under the System V AMD64
calling convention, plus x86-64-only external-callee assumptions.
-/

@[expose] public section

namespace Contracts.X86_64

def reg64 (s : MachineData) (r : Reg64) : BitVec 64 :=
  s.regs.get64 r

/-- The `i`-th System V AMD64 integer/pointer argument at callee entry. -/
def arg (s : MachineData) : Nat → BitVec 64
  | 0 => reg64 s .rdi
  | 1 => reg64 s .rsi
  | 2 => reg64 s .rdx
  | 3 => reg64 s .rcx
  | 4 => reg64 s .r8
  | 5 => reg64 s .r9
  | k + 6 => readU64 s.dmem (reg64 s .rsp + BitVec.ofNat 64 (8 + 8 * k))

/-- Scratch stack `[rsp - stackBytes, rsp)` below callee-entry `rsp`, including
    any red-zone usage. -/
def stackScratch (s : MachineData) (stackBytes : Nat) : Region :=
  ⟨reg64 s .rsp - BitVec.ofNat 64 stackBytes, stackBytes⟩

/-- Scratch stack, return-address slot `[rsp, rsp + 8)`, and any stack-passed
    arguments beyond the first six register arguments (`nArgs - 6` saturates at
    `0` in `Nat`). -/
def callFrame (s : MachineData) (stackBytes nArgs : Nat) : Region :=
  ⟨reg64 s .rsp - BitVec.ofNat 64 stackBytes,
    stackBytes + 8 + 8 * (nArgs - 6)⟩

/-- Preserved GPRs and `df`. Kraken does not model `MXCSR` or the x87 control
    word, and this does not check `vzeroupper`. -/
def CalleeSaved (s sf : MachineData) : Prop :=
  sf.regs.rbx = s.regs.rbx ∧ sf.regs.rbp = s.regs.rbp ∧
  sf.regs.r12 = s.regs.r12 ∧ sf.regs.r13 = s.regs.r13 ∧
  sf.regs.r14 = s.regs.r14 ∧ sf.regs.r15 = s.regs.r15 ∧
  sf.df = s.df

def EntryOk (s : MachineData) (ra : Int64) : Prop :=
  (reg64 s .rsp).toNat % 16 = 8 ∧
  s.df = false ∧
  readU64 s.dmem (reg64 s .rsp) = ra.toBitVec

def ReturnOk (s sf : MachineData) : Prop :=
  reg64 sf .rsp = reg64 s .rsp + 8#64 ∧ CalleeSaved s sf

/-- System V AMD64 ABI over Kraken's x86-64 semantics. -/
abbrev sysV : ABI where
  Instr := _root_.Instr
  Const := _root_.ConstExpr
  State := _root_.MachineData
  step1 := _root_.step1
  dmem s := s.dmem
  arg := arg
  ret s := reg64 s .rax
  stackScratch := stackScratch
  callFrame := callFrame
  entryOk := EntryOk
  returnOk := ReturnOk

/-! ## x86-64 External Callees -/

/-- Accepts unsigned 32-bit `idx < 4` (rejecting negative `int`) and returns an
    **arbitrary** `rax` (possibly differing across calls), so proofs cover every
    CPUID result. Kraken executes ADX, BMI2, and AVX2 unconditionally, so this
    does not check that gated instructions are skipped when a capability bit is
    clear. -/
def OpensslGetIa32capSpec (prog : Program) [Kraken.Layout prog]
    (ext : ExtState) (lbl : Kraken.Label) : Prop :=
  sysV.CFuncSpec prog lbl ext 1 ext.stack fun s =>
    { pre := ((s.arg 0).truncate 32).toNat < 4 }

end Contracts.X86_64

end
