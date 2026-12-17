/-
  Mechanical trust-boundary and completeness checker for `verify/contracts/`.

  Run from `verify/`:
    lake env lean --run test/CheckContracts.lean [--arch x86_64]

  Enforces three properties against the compiled `.olean` files (loaded at
  `OLeanLevel.private` with `importAll := true` and `setExporting false` so
  private and unexposed declarations inside `module` files are inspected too):

  1. **Import boundary**: Every `contracts.*` module discovered under
     `contracts/` (and every `specs.*`, `compiled.*`, `Init.*`, or `Std.*`
     module it transitively imports) imports strictly from
     `{Init, Std, Kraken, compiled, specs, contracts}` — zero `lib.*`,
     `proofs.*`, `test.*`, `Verify`, or `Lean.*` (including private and `meta`
     imports). Upstream `Kraken.*` is permitted to import `Lean.*` (for
     `Lean.ToExpr` deriving and attributes), and those `Lean.*` modules may
     import only `{Init, Std, Lean}`; every `Kraken.* -> Lean.*` edge is
     printed in the summary. No orphaned `contracts.*` `.olean` without a
     matching `.lean` source file may be imported. Additionally, shared
     `contracts.*` modules (outside `contracts.<arch>.*`) may not transitively
     import `compiled.*`, any architecture-specific `Kraken.{X64,AArch64}.*`, or
     any `contracts.<arch>.*`; and the selected `contracts.<arch>.*` may not
     transitively import another architecture's `Kraken.*` or `contracts.*`.
  2. **Constant boundary and purity**: Every constant declared in `contracts.*`
     (public or private, skipping nothing) has no `axiomInfo`, `opaqueInfo`
     (which also catches user `partial def`), `quotInfo`, `sorryAx`, `extern`,
     or user `unsafe`/`partial`/`implemented_by` (allowing only
     compiler-generated `*.ctorIdx._impl` and `*.ctorIdx` on an inductive type,
     and `*._unsafe_rec` paired with a safe `defnInfo`, all printed when
     present). Transitively walking every constant's `type`, `value? true`,
     inductive constructors/mutuals, and recursor rules stays strictly inside
     `{Init, Std, Kraken, compiled, specs, contracts}` (with no `Lean.*`
     exception), never reaches `sorryAx`, and reaches only axioms in
     `{propext, Classical.choice, Quot.sound}`.
  3. **Headline completeness and `Verify` axioms**: Discovers every public
     `defnInfo` in `contracts.*` whose `type` is literally `Expr.sort .zero`
     (excluding compiler-generated `<Struct>.<field>._default` structure-field
     default values, which are printed when present; requiring at least one,
     with no universe parameters), verifies that
     `Verify` declares a public, non-universe-polymorphic `thmInfo` whose
     `type` is literally `Expr.const c []` (zero arguments, so no extra
     hypothesis can hide), and checks that every public `thmInfo` in `Verify`
     has its `type` transitively inside
     `{Init, Std, Kraken, compiled, specs, contracts}` and `Lean.collectAxioms`
     contained in `{propext, Classical.choice, Quot.sound}`. Also rejects any
     `axiomInfo` or `opaqueInfo` declared directly in `Verify`.

  Exits `0` on success, `1` on any audit failure, and `2` on invalid CLI usage.
-/

import Lean

namespace Verify.Test.CheckContracts

open Lean

private def allowedRoots : List Name :=
  [`Init, `Std, `Kraken, `compiled, `specs, `contracts]

private def krakenAllowedImportRoots : List Name :=
  [`Init, `Std, `Kraken, `Lean]

private def leanAllowedImportRoots : List Name :=
  [`Init, `Std, `Lean]

private def allowedAxioms : List Name :=
  [``propext, ``Classical.choice, ``Quot.sound]

/-- Known architecture subdirectories under `contracts/` paired with their
    corresponding `Kraken.<Name>` subtree. -/
private def knownArches : List (String × Name) :=
  [("x86_64", `X64), ("aarch64", `AArch64)]

/-- Explicit allowlist of architecture-neutral `Kraken.*` modules permitted in
    shared `contracts.*` (and alongside `Kraken.<arch>.*` in per-arch
    contracts). Using an allowlist ensures any future ISA subtree or non-core
    Kraken module fails closed until reviewed. -/
private def sharedKrakenMods : List Name :=
  [`Kraken.Attribute, `Kraken.ForLean, `Kraken.Layout, `Kraken.ToBytes,
   `Kraken.Mem, `Kraken.Effects, `Kraken.OmniSemantics]

private def contractArchOf? (m : Name) : Option String :=
  match m.components with
  | `contracts :: .str .anonymous seg :: _ =>
    if knownArches.any (fun (a, _) => a == seg) then some seg else none
  | _ => none

private def krakenArchOf? (m : Name) : Option String :=
  match m.components with
  | `Kraken :: seg :: _ =>
    (knownArches.find? (fun (_, k) => k == seg)).map Prod.fst
  | _ => none

private structure Config where
  contractsDir : System.FilePath := "contracts"
  verifyModule : Name := `Verify
  arch : String := "x86_64"
  showHelp : Bool := false

private def usage : String :=
  "Usage: lake env lean --run test/CheckContracts.lean " ++
  "[--contracts-dir <dir>] [--verify-module <Module.Name>] " ++
  "[--arch <x86_64|aarch64>]"

private def parseModuleName (s : String) : Except String Name := do
  if s.isEmpty then
    throw "module name must not be empty"
  let parts := s.splitOn "."
  let mut acc : Name := .anonymous
  for p in parts do
    if p.isEmpty then
      throw s!"invalid module name '{s}'"
    acc := .str acc p
  return acc

private def parseArgs (args : List String) : Except String Config := do
  let mut cfg : Config := {}
  let mut expect : Option String := none
  for arg in args do
    match expect with
    | some "--contracts-dir" =>
      cfg := { cfg with contractsDir := arg }
      expect := none
    | some "--verify-module" =>
      let m ← parseModuleName arg
      cfg := { cfg with verifyModule := m }
      expect := none
    | some "--arch" =>
      if !knownArches.any (fun (a, _) => a == arg) then
        let valid := String.intercalate ", " (knownArches.map Prod.fst)
        throw s!"unknown architecture '{arg}' (expected one of: {valid})"
      cfg := { cfg with arch := arg }
      expect := none
    | some flag =>
      throw s!"internal error handling flag '{flag}'"
    | none =>
      if arg == "--contracts-dir" || arg == "--verify-module" || arg == "--arch" then
        expect := some arg
      else if arg == "--help" || arg == "-h" then
        cfg := { cfg with showHelp := true }
      else
        throw s!"unknown argument '{arg}'"
  if let some flag := expect then
    throw s!"missing value for '{flag}'"
  return cfg

private def sortNames (ns : Array Name) : Array Name :=
  ns.qsort fun a b => a.toString < b.toString

private def sortStrings (ss : Array String) : Array String :=
  ss.qsort fun a b => a < b

private def fmtNames (ns : Array Name) : String :=
  "[" ++ String.intercalate ", " ((sortNames ns).toList.map Name.toString) ++ "]"

private def discoverContractModules (dir : System.FilePath) (arch : String) :
    IO (Array Name × Array Name) := do
  if !(← dir.isDir) then
    throw (IO.userError s!"contracts directory does not exist: {dir}")
  let entries ← System.FilePath.walkDir dir
  let mut mods : NameSet := {}
  let mut skipped : NameSet := {}
  for path in entries do
    if path.extension == some "lean" && !(← path.isDir) then
      let rel ← moduleNameOfFileName path (some dir)
      let m := `contracts ++ rel
      match contractArchOf? m with
      | some a =>
        if a == arch then mods := mods.insert m
        else skipped := skipped.insert m
      | none => mods := mods.insert m
  return (sortNames mods.toArray, sortNames skipped.toArray)

private def totalEnvConsts (env : Environment) : Nat :=
  env.header.moduleData.foldl (fun acc md => acc + md.constNames.size) 0

private def moduleNameOfIdx (env : Environment) (idx : ModuleIdx) : Option Name :=
  env.header.moduleNames[idx.toNat]?

private def definingModule? (env : Environment) (n : Name) : Option Name := do
  let idx ← env.getModuleIdxFor? n
  moduleNameOfIdx env idx

private def isInductive (env : Environment) (n : Name) : Bool :=
  match env.find? n with
  | some (.inductInfo _) => true
  | _ => false

private def isAllowedCtorIdxImpl (env : Environment) (n : Name) : Bool :=
  match n with
  | .str (.str parent "ctorIdx") "_impl" =>
    isInductive env parent &&
      Compiler.getImplementedBy? env (.str parent "ctorIdx") == some n
  | _ => false

private def isAllowedCtorIdxImplBy (env : Environment) (n target : Name) : Bool :=
  match n with
  | .str parent "ctorIdx" =>
    isInductive env parent && target == .str n "_impl"
  | _ => false

private def isAllowedUnsafeRec (env : Environment) (n : Name) : Bool :=
  match n with
  | .str parent "_unsafe_rec" =>
    match env.find? parent with
    | some (.defnInfo di) => di.safety == .safe
    | _ => false
  | _ => false

/-- Matches Lean's compiler-generated `<Struct>.<field>._default` helper for a
    structure field with a default value (works with `loadExts := false`). -/
private def isStructFieldDefault (env : Environment) (n : Name) : Bool :=
  match n with
  | .str proj@(.str parent _) "_default" =>
    match env.find? parent, env.find? proj with
    | some (.inductInfo ii), some (.defnInfo _) =>
      ii.ctors.length == 1 &&
        env.getModuleIdxFor? parent == env.getModuleIdxFor? n &&
        env.getModuleIdxFor? proj == env.getModuleIdxFor? n
    | _, _ => false
  | _ => false

private def directRefs (ci : ConstantInfo) : Array Name := Id.run do
  let mut refs := ci.type.getUsedConstants
  if let some v := ci.value? (allowOpaque := true) then
    refs := refs ++ v.getUsedConstants
  match ci with
  | .inductInfo ii =>
    refs := refs ++ ii.ctors.toArray ++ ii.all.toArray
  | .ctorInfo cti =>
    refs := refs.push cti.induct
  | .recInfo ri =>
    refs := refs ++ ri.all.toArray
    for r in ri.rules do
      refs := refs.push r.ctor
      refs := refs ++ r.rhs.getUsedConstants
  | _ => pure ()
  return refs

private def formatChain (parent : NameMap Name) (target : Name) : String := Id.run do
  let mut chain : List Name := [target]
  let mut cur := target
  let mut truncated := false
  for _ in [:32] do
    match parent.find? cur with
    | none => break
    | some p =>
      if p == cur then break
      chain := p :: chain
      cur := p
  if (parent.find? cur).isSome then
    truncated := true
  let rendered := String.intercalate " -> " (chain.map Name.toString)
  return if truncated then "... -> " ++ rendered else rendered

private structure WalkResult where
  visited : NameSet := {}
  roots : NameSet := {}
  axioms : NameSet := {}
  errors : Array String := #[]

/-- Walk all constants transitively reachable from `seeds`, skipping anything in
    `knownClean`. Every constant is inserted into `seen` before being pushed, so
    `fuel = totalConsts + seeds.size + 1` strictly bounds the loop. -/
private def checkTransitiveConsts (env : Environment) (totalConsts : Nat)
    (label : String) (seeds : Array Name) (knownClean : NameSet := {}) : WalkResult := Id.run do
  let mut seen : NameSet := {}
  let mut parent : NameMap Name := {}
  let mut stack : Array Name := #[]
  for s in seeds do
    if !knownClean.contains s && !seen.contains s then
      seen := seen.insert s
      stack := stack.push s
  let mut roots : NameSet := {}
  let mut axioms : NameSet := {}
  let mut errors : Array String := #[]
  let fuel := totalConsts + seeds.size + 1
  for _ in [:fuel] do
    let some n := stack.back? | break
    stack := stack.pop
    if n == ``sorryAx then
      errors := errors.push s!"[{label}] references sorryAx via {formatChain parent n}"
      continue
    let some mn := definingModule? env n
      | do
        errors := errors.push
          s!"[{label}] constant {n} has no defining module (via {formatChain parent n})"
        continue
    let root := mn.getRoot
    if !allowedRoots.contains root then
      errors := errors.push
        s!"[{label}] references disallowed constant {n} from {mn} (via {formatChain parent n})"
      continue
    roots := roots.insert root
    let some ci := env.find? n
      | do
        errors := errors.push
          s!"[{label}] constant {n} from {mn} missing from environment (via {formatChain parent n})"
        continue
    if let .axiomInfo _ := ci then
      if allowedAxioms.contains n then
        axioms := axioms.insert n
      else
        errors := errors.push
          s!"[{label}] references disallowed axiom {n} from {mn} (via {formatChain parent n})"
    for c in directRefs ci do
      if !knownClean.contains c && !seen.contains c then
        seen := seen.insert c
        parent := parent.insert c n
        stack := stack.push c
  if !stack.isEmpty then
    errors := errors.push
      s!"[{label}] transitive constant walk exhausted fuel ({fuel}) with {stack.size} remaining"
  return { visited := seen, roots, axioms, errors }

private def checkOrphanContractModules (env : Environment) (label : String)
    (contractSet : NameSet) (arch : String) : Array String := Id.run do
  let mut errs : Array String := #[]
  for m in env.header.moduleNames do
    if m.getRoot == `contracts && !contractSet.contains m then
      match contractArchOf? m with
      | some a =>
        if a != arch then
          errs := errs.push s!"[{label}] imported foreign-arch contracts module {m} ({a})"
        else
          errs := errs.push
            s!"[{label}] imported orphaned contracts module {m} with no matching .lean source"
      | none =>
        errs := errs.push
          s!"[{label}] imported orphaned contracts module {m} with no matching .lean source"
  return errs

private structure ImportAudit where
  nonLeanMods : Nat := 0
  leanMods : Nat := 0
  nonLeanRoots : NameSet := {}
  krakenLeanEdges : Array String := #[]
  errors : Array String := #[]

private def auditSharedArchNeutrality (cenv : Environment) (sharedMods : Array Name) :
    Array String := Id.run do
  let mut seen : NameSet := {}
  let mut parent : NameMap Name := {}
  let mut stack : Array Name := #[]
  let mut errs : Array String := #[]
  for m in sharedMods do
    if !seen.contains m then
      seen := seen.insert m
      stack := stack.push m
  let fuel := cenv.header.moduleNames.size + sharedMods.size + 1
  for _ in [:fuel] do
    let some m := stack.back? | break
    stack := stack.pop
    if m.getRoot == `compiled then
      let chain := formatChain parent m
      errs := errs.push s!"[arch] shared contracts import compiled module {m} (via {chain})"
      continue
    if let some a := contractArchOf? m then
      let chain := formatChain parent m
      errs := errs.push s!"[arch] shared contracts import {a} contract module {m} (via {chain})"
      continue
    if m.getRoot == `Kraken && !sharedKrakenMods.contains m then
      let chain := formatChain parent m
      errs := errs.push s!"[arch] shared contracts import non-shared Kraken {m} (via {chain})"
      continue
    let some idx := cenv.getModuleIdx? m
      | do
        errs := errs.push s!"[arch] missing module index for {m} (via {formatChain parent m})"
        continue
    let some md := cenv.header.moduleData[idx.toNat]?
      | do
        errs := errs.push s!"[arch] missing module data for {m} (via {formatChain parent m})"
        continue
    for imp in md.imports do
      if !seen.contains imp.module then
        seen := seen.insert imp.module
        parent := parent.insert imp.module m
        stack := stack.push imp.module
  if !stack.isEmpty then
    errs := errs.push
      s!"[arch] shared-import walk exhausted fuel ({fuel}) with {stack.size} remaining"
  return errs

private def auditContractImports (cenv : Environment) (contractMods : Array Name)
    (contractSet : NameSet) (arch : String) : IO ImportAudit := do
  let mut res : ImportAudit := {}
  res := { res with errors := checkOrphanContractModules cenv "imports" contractSet arch }
  let sharedMods := contractMods.filter fun m => (contractArchOf? m).isNone
  res := { res with errors := res.errors ++ auditSharedArchNeutrality cenv sharedMods }
  for m in contractMods do
    match cenv.getModuleIdx? m with
    | none =>
      res := { res with errors := res.errors.push s!"[imports] failed to locate module {m}" }
    | some idx =>
      if let some md := cenv.header.moduleData[idx.toNat]? then
        if md.isModule then
          let olean ← findOLean m
          let privPath : System.FilePath := olean.toString ++ ".private"
          if !(← privPath.pathExists) then
            let msg := s!"[imports] module {m} is missing {privPath}; " ++
              "cannot inspect private declarations"
            res := { res with errors := res.errors.push msg }
  let mut edgeSet : Std.HashSet String := {}
  for i in [:cenv.header.moduleNames.size] do
    let some m := cenv.header.moduleNames[i]? | continue
    let some md := cenv.header.moduleData[i]? | continue
    let r := m.getRoot
    if r == `Kraken && !sharedKrakenMods.contains m && krakenArchOf? m != some arch then
      let msg := s!"[arch] --arch {arch} transitively imports disallowed Kraken module {m}"
      res := { res with errors := res.errors.push msg }
    if let some a := contractArchOf? m then
      if a != arch then
        let msg := s!"[arch] --arch {arch} transitively imports foreign contract module {m} ({a})"
        res := { res with errors := res.errors.push msg }
    if allowedRoots.contains r then
      res := { res with
        nonLeanMods := res.nonLeanMods + 1
        nonLeanRoots := res.nonLeanRoots.insert r }
      for imp in md.imports do
        let ir := imp.module.getRoot
        if r == `Kraken then
          if ir == `Lean then
            let edge := s!"{m} -> {imp.module} (exported={imp.isExported}, meta={imp.isMeta})"
            edgeSet := edgeSet.insert edge
          else if !krakenAllowedImportRoots.contains ir then
            let msg := s!"[imports] {m} imports disallowed module {imp.module} " ++
              s!"(exported={imp.isExported}, meta={imp.isMeta})"
            res := { res with errors := res.errors.push msg }
        else if !allowedRoots.contains ir then
          let msg := s!"[imports] {m} imports disallowed module {imp.module} " ++
            s!"(exported={imp.isExported}, meta={imp.isMeta})"
          res := { res with errors := res.errors.push msg }
    else if r == `Lean then
      res := { res with leanMods := res.leanMods + 1 }
      for imp in md.imports do
        if !leanAllowedImportRoots.contains imp.module.getRoot then
          let msg := s!"[imports] {m} imports disallowed module {imp.module}"
          res := { res with errors := res.errors.push msg }
    else
      let msg := s!"[imports] disallowed transitive import {m} (root {r})"
      res := { res with errors := res.errors.push msg }
  return { res with krakenLeanEdges := sortStrings edgeSet.toArray }

private structure DeclAudit where
  totalDecls : Nat := 0
  pubDecls : Nat := 0
  privDecls : Nat := 0
  defDecls : Nat := 0
  thmDecls : Nat := 0
  moduleCount : Nat := 0
  allowedUnsafe : Array Name := #[]
  allowedPartial : Array Name := #[]
  allowedImplBy : Array (Name × Name) := #[]
  skippedDefaults : Array Name := #[]
  headlineProps : Array (Name × Name) := #[]
  seeds : Array Name := #[]
  errors : Array String := #[]

private def auditContractDecls (cenv : Environment) (contractMods : Array Name) : DeclAudit :=
  Id.run do
    let mut res : DeclAudit := {}
    let mut errs : Array String := #[]
    for m in contractMods do
      let some idx := cenv.getModuleIdx? m | continue
      let some md := cenv.header.moduleData[idx.toNat]? | continue
      if md.isModule then
        res := { res with moduleCount := res.moduleCount + 1 }
      for n in sortNames md.constNames do
        res := { res with totalDecls := res.totalDecls + 1, seeds := res.seeds.push n }
        let isPriv := isPrivateName n
        if isPriv then
          res := { res with privDecls := res.privDecls + 1 }
        else
          res := { res with pubDecls := res.pubDecls + 1 }
        if n == ``sorryAx then
          errs := errs.push s!"[decls] {m} declares sorryAx"
        if cenv.getModuleIdxFor? n != some idx then
          errs := errs.push s!"[decls] {m}: constant {n} resolves to a different defining module"
        match cenv.find? n with
        | none =>
          errs := errs.push s!"[decls] {m}: constant {n} missing from environment"
        | some ci =>
          match ci with
          | .axiomInfo _ =>
            errs := errs.push s!"[decls] {m}: disallowed axiom declaration {n}"
          | .opaqueInfo _ =>
            errs := errs.push s!"[decls] {m}: disallowed opaque/partial declaration {n}"
          | .quotInfo _ =>
            errs := errs.push s!"[decls] {m}: disallowed quotient declaration {n}"
          | .thmInfo _ =>
            res := { res with thmDecls := res.thmDecls + 1 }
          | .defnInfo di =>
            res := { res with defDecls := res.defDecls + 1 }
            match di.safety with
            | DefinitionSafety.safe => pure ()
            | DefinitionSafety.unsafe =>
              if isAllowedCtorIdxImpl cenv n then
                res := { res with allowedUnsafe := res.allowedUnsafe.push n }
              else
                errs := errs.push s!"[decls] {m}: disallowed unsafe definition {n}"
            | DefinitionSafety.partial =>
              if isAllowedUnsafeRec cenv n then
                res := { res with allowedPartial := res.allowedPartial.push n }
              else
                errs := errs.push s!"[decls] {m}: disallowed partial definition {n}"
            if !isPriv then
              if di.type == .sort .zero then
                if isStructFieldDefault cenv n then
                  res := { res with skippedDefaults := res.skippedDefaults.push n }
                else if di.levelParams.isEmpty then
                  res := { res with headlineProps := res.headlineProps.push (n, m) }
                else
                  errs := errs.push
                    (s!"[decls] {m}: closed Prop {n} has unexpected universe parameters " ++
                     s!"{di.levelParams}")
              else if di.type.consumeMData == .sort .zero then
                errs := errs.push s!"[decls] {m}: public Prop {n} wraps Expr.sort .zero in metadata"
          | .inductInfo ii =>
            if ii.isUnsafe then
              errs := errs.push s!"[decls] {m}: disallowed unsafe inductive {n}"
          | .ctorInfo cti =>
            if cti.isUnsafe then
              errs := errs.push s!"[decls] {m}: disallowed unsafe constructor {n}"
          | .recInfo ri =>
            if ri.isUnsafe then
              errs := errs.push s!"[decls] {m}: disallowed unsafe recursor {n}"
        if isExtern cenv n then
          errs := errs.push s!"[decls] {m}: disallowed @[extern] declaration {n}"
        if let some target := Compiler.getImplementedBy? cenv n then
          if isAllowedCtorIdxImplBy cenv n target then
            res := { res with allowedImplBy := res.allowedImplBy.push (n, target) }
          else
            errs := errs.push s!"[decls] {m}: disallowed @[implemented_by {target}] on {n}"
      for n in md.extraConstNames do
        if isExtern cenv n then
          errs := errs.push s!"[decls] {m}: disallowed @[extern] auxiliary constant {n}"
        if let some target := Compiler.getImplementedBy? cenv n then
          errs := errs.push
            s!"[decls] {m}: disallowed @[implemented_by {target}] on auxiliary constant {n}"
    let sortedProps := res.headlineProps.qsort fun a b => a.1.toString < b.1.toString
    if sortedProps.isEmpty then
      errs := errs.push
        ("[headlines] found 0 closed public Prop definitions " ++
         "(type == Expr.sort .zero) in contracts.*")
    return { res with headlineProps := sortedProps, errors := errs }

private structure VerifyAudit where
  pubThmCount : Nat := 0
  matched : Array (Name × Array (Name × Array Name)) := #[]
  extraThms : Array (Name × Array Name) := #[]
  errors : Array String := #[]

private def auditVerify (venv : Environment) (verifyMod : Name) (contractSet : NameSet)
    (arch : String) (headlineProps : Array (Name × Name)) : IO VerifyAudit := do
  let mut errs := checkOrphanContractModules venv s!"{verifyMod}" contractSet arch
  let some vidx := venv.getModuleIdx? verifyMod
    | return { errors := errs.push s!"[{verifyMod}] failed to locate module {verifyMod}" }
  let some vmd := venv.header.moduleData[vidx.toNat]?
    | return { errors := errs.push s!"[{verifyMod}] missing module data for {verifyMod}" }
  if vmd.isModule then
    let olean ← findOLean verifyMod
    let privPath : System.FilePath := olean.toString ++ ".private"
    if !(← privPath.pathExists) then
      errs := errs.push
        (s!"[{verifyMod}] module {verifyMod} is missing {privPath}; " ++
         "cannot inspect private declarations")
  let totalConsts := totalEnvConsts venv
  let mut cleanCache : NameSet := {}
  let mut pubThms : Array (Name × TheoremVal) := #[]
  for n in sortNames vmd.constNames do
    match venv.find? n with
    | none =>
      errs := errs.push s!"[{verifyMod}] constant {n} missing from environment"
    | some (.axiomInfo _) =>
      errs := errs.push s!"[{verifyMod}] disallowed axiom declaration {n}"
    | some (.opaqueInfo _) =>
      errs := errs.push s!"[{verifyMod}] disallowed opaque/partial declaration {n}"
    | some (.thmInfo ti) =>
      if !isPrivateName n then
        pubThms := pubThms.push (n, ti)
    | some _ => pure ()
  let coreCtx : Core.Context := { fileName := "<CheckContracts>", fileMap := default }
  let (axiomResults, _) ← Core.CoreM.toIO (do
    let mut out : Array (Name × Array Name) := #[]
    for (n, _) in pubThms do
      let ax ← collectAxioms n
      out := out.push (n, sortNames ax)
    return out) coreCtx { env := venv }
  let mut axMap : NameMap (Array Name) := {}
  for (n, ax) in axiomResults do
    axMap := axMap.insert n ax
  let headlineSet : NameSet := headlineProps.foldl (fun s (c, _) => s.insert c) {}
  let mut proofsByProp : NameMap (Array (Name × Array Name)) := {}
  let mut extraThms : Array (Name × Array Name) := #[]
  for (n, ti) in pubThms do
    let wr := checkTransitiveConsts venv totalConsts s!"{verifyMod}:{n}"
      ti.type.getUsedConstants cleanCache
    if wr.errors.isEmpty then
      cleanCache := cleanCache ++ wr.visited
    else
      errs := errs ++ wr.errors
    let ax := (axMap.find? n).getD #[]
    let badAx := ax.filter fun a => !allowedAxioms.contains a
    if !badAx.isEmpty then
      errs := errs.push
        s!"[{verifyMod}] theorem {n} depends on disallowed axiom(s): {fmtNames badAx}"
    match ti.type with
    | .const c [] =>
      if ti.levelParams.isEmpty && headlineSet.contains c then
        let prev := (proofsByProp.find? c).getD #[]
        proofsByProp := proofsByProp.insert c (prev.push (n, ax))
      else
        if !ti.levelParams.isEmpty && headlineSet.contains c then
          errs := errs.push
            (s!"[{verifyMod}] theorem {n} for {c} has unexpected universe parameters " ++
             s!"{ti.levelParams}")
        extraThms := extraThms.push (n, ax)
    | _ =>
      extraThms := extraThms.push (n, ax)
  let mut matched : Array (Name × Array (Name × Array Name)) := #[]
  for (c, cmod) in headlineProps do
    match proofsByProp.find? c with
    | none =>
      errs := errs.push
        (s!"[headlines] missing zero-argument public theorem in {verifyMod} with type " ++
         s!"`{c}` (declared in {cmod})")
    | some ts =>
      if definingModule? venv c != some cmod then
        errs := errs.push
          s!"[headlines] {c} in {verifyMod} resolves to {definingModule? venv c}, expected {cmod}"
      matched := matched.push (c, ts)
  return { pubThmCount := pubThms.size, matched, extraThms, errors := errs }

private def runAudit (cfg : Config) : IO UInt32 := do
  initSearchPath (← findSysroot)
  let (contractMods, skippedArchMods) ← discoverContractModules cfg.contractsDir cfg.arch
  if contractMods.isEmpty then
    IO.eprintln s!"FAIL [imports] no .lean files found under {cfg.contractsDir}"
    IO.eprintln "CheckContracts: FAIL (1 error(s))"
    return 1
  let sharedCount := (contractMods.filter fun m => (contractArchOf? m).isNone).size
  let archCount := contractMods.size - sharedCount
  if archCount == 0 then
    IO.eprintln s!"FAIL [arch] no .lean files found under {cfg.contractsDir}/{cfg.arch}"
    IO.eprintln "CheckContracts: FAIL (1 error(s))"
    return 1
  let contractSet : NameSet := contractMods.foldl (fun s m => s.insert m) {}
  let cImps := contractMods.map fun m => { module := m, importAll := true : Import }
  let cenv := (← importModules cImps {} (loadExts := false) (level := .private)).setExporting false
  let impAudit ← auditContractImports cenv contractMods contractSet cfg.arch
  let declAudit := auditContractDecls cenv contractMods
  let constWalk := checkTransitiveConsts cenv (totalEnvConsts cenv) "contracts" declAudit.seeds

  let vImp := #[{ module := cfg.verifyModule, importAll := true : Import }]
  let venv := (← importModules vImp {} (loadExts := false) (level := .private)).setExporting false
  let verAudit ← auditVerify venv cfg.verifyModule contractSet cfg.arch declAudit.headlineProps

  IO.println <| s!"contracts modules [arch={cfg.arch}] ({contractMods.size}: " ++
    s!"{sharedCount} shared, {archCount} {cfg.arch}; {declAudit.moduleCount} `module`): " ++
    fmtNames contractMods
  if !skippedArchMods.isEmpty then
    IO.println s!"  skipped other-arch modules ({skippedArchMods.size}): {fmtNames skippedArchMods}"
  IO.println <|
    s!"transitive imports: {impAudit.nonLeanMods} in {fmtNames impAudit.nonLeanRoots.toArray}" ++
    (if impAudit.leanMods == 0 then ""
     else s!" (+ {impAudit.leanMods} Lean.* module(s); " ++
          s!"{impAudit.krakenLeanEdges.size} Kraken->Lean edge(s))")
  for edge in impAudit.krakenLeanEdges do
    IO.println s!"  upstream Kraken->Lean import: {edge}"
  IO.println <| s!"contracts declarations: {declAudit.totalDecls} total " ++
    s!"({declAudit.pubDecls} public, {declAudit.privDecls} private; " ++
    s!"{declAudit.defDecls} defs, {declAudit.thmDecls} thms)"
  IO.println <| s!"transitive constants: {constWalk.visited.size} in " ++
    s!"{fmtNames constWalk.roots.toArray}, axioms {fmtNames constWalk.axioms.toArray}"
  if !declAudit.allowedUnsafe.isEmpty then
    IO.println s!"  compiler-generated unsafe (ctorIdx._impl): {fmtNames declAudit.allowedUnsafe}"
  if !declAudit.allowedPartial.isEmpty then
    IO.println s!"  compiler-generated partial (_unsafe_rec): {fmtNames declAudit.allowedPartial}"
  if !declAudit.allowedImplBy.isEmpty then
    let items := declAudit.allowedImplBy.toList.map fun (n, t) => s!"{n} -> {t}"
    IO.println s!"  compiler-generated implemented_by (ctorIdx): [{String.intercalate ", " items}]"
  if !declAudit.skippedDefaults.isEmpty then
    IO.println <| s!"  compiler-generated structure field defaults (not headlines): " ++
      fmtNames declAudit.skippedDefaults
  IO.println <| s!"headline Props: {verAudit.matched.size}/{declAudit.headlineProps.size} " ++
    s!"matched in {cfg.verifyModule} " ++
    s!"({verAudit.pubThmCount} public theorem(s) in {cfg.verifyModule})"
  for (c, ts) in verAudit.matched do
    for (t, ax) in ts do
      IO.println s!"  {c} -> {t} {fmtNames ax}"
  if !verAudit.extraThms.isEmpty then
    IO.println s!"additional public theorems in {cfg.verifyModule} ({verAudit.extraThms.size}):"
    for (t, ax) in verAudit.extraThms do
      IO.println s!"  {t} {fmtNames ax}"

  let allErrors := impAudit.errors ++ declAudit.errors ++ constWalk.errors ++ verAudit.errors
  if !allErrors.isEmpty then
    (← IO.getStdout).flush
    for e in allErrors do
      IO.eprintln s!"FAIL {e}"
    IO.eprintln s!"CheckContracts: FAIL ({allErrors.size} error(s))"
    return 1
  IO.println <| s!"CheckContracts: PASS ({contractMods.size} modules, " ++
    s!"{declAudit.totalDecls} decls, {constWalk.visited.size} transitive consts, " ++
    s!"{verAudit.matched.size} headline Props)"
  return 0

private def runMain (args : List String) : IO UInt32 := do
  match parseArgs args with
  | .error msg =>
    IO.eprintln s!"error: {msg}"
    IO.eprintln usage
    return 2
  | .ok cfg =>
    if cfg.showHelp then
      IO.println usage
      return 0
    try
      runAudit cfg
    catch e =>
      IO.eprintln s!"FAIL [io] {e}"
      IO.eprintln "CheckContracts: FAIL (1 error(s))"
      return 1

end Verify.Test.CheckContracts

/-- `main` runs the standalone `verify/contracts/` trust-boundary and
    headline-completeness checker. -/
def main (args : List String) : IO UInt32 :=
  Verify.Test.CheckContracts.runMain args
