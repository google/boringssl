# Verification Contracts

The `specs` directory contains the pure definition of cryptographic primitives.
This directory links them to BoringSSL code.

This is trusted code because it contains the statements that are actually
proven, i.e. exactly what BoringSSL function must produce an output that
matches the spec.

Files outside `contracts/<arch>/` are generic across 64-bit little-endian
platforms: they import only Kraken's shared `Mem`, `Layout`, and
`OmniSemantics` modules, never `Kraken.X64`, `Kraken.AArch64`, or `compiled.*`.
Each target architecture lives under its own subdirectory (`contracts/x86_64/`,
and later `contracts/aarch64/`).

## Trust Boundary

Nothing here imports `verify/lib/` or `verify/proofs/`. Every top-level
contract is stated as a `def ... : Prop` (rather than a `theorem`) so that
`verify/contracts/` stays below `proofs/` to meet Lean's acyclic import
requirements.

`verify/test/CheckContracts.lean` enforces this boundary mechanically (one
architecture per invocation, defaulting to `--arch x86_64`):

```sh
cd verify
lake env lean --run test/CheckContracts.lean --arch x86_64
```

It checks that:

- `contracts.*` never imports `lib`, `proofs`, `test`, or `Lean` (only upstream
  `Kraken` may import `Lean.*`, e.g. for `deriving Lean.ToExpr`);
- shared `contracts.*` modules only import an explicit allowlist of shared
  `Kraken.*` modules (never `Kraken.X64.*`, `Kraken.AArch64.*`, `compiled.*`, or
  any `contracts.<arch>.*`), and `contracts.<arch>.*` never imports another
  architecture's Kraken or contract modules;
- every constant transitively reachable from `contracts.*` (or from any public
  `Verify` theorem's type) lives strictly in `Init`, `Std`, `Kraken`,
  `compiled`, `specs`, and `contracts` (zero `lib`, `proofs`, or `Lean`
  constants); and
- every closed headline `Prop` for that architecture is proved by a
  zero-argument `theorem` in the target umbrella module depending only on
  `[propext, Classical.choice, Quot.sound]`.

Note: upstream `Kraken.X64` and `Kraken.AArch64` currently declare `Program`,
`MachineData`, and `step1` in the root namespace, so they cannot be imported
into the same Lean module. `lake build contracts` builds each module in its own
process; until Kraken namespaces them, each architecture uses its own umbrella
module (passed via `--verify-module`) and `CheckContracts.lean --arch` run.
