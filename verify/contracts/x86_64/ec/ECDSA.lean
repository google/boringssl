import contracts.x86_64.SysV
import contracts.Externals
import contracts.ec.ECDSA
import specs.ec.P256
import specs.ec.P384
import specs.ec.P521
import compiled.ec.gen.EcGroupInit
import compiled.ec.gen.EcdsaP384
import compiled.ec.gen.P256Asm
import compiled.ec.gen.P256Nistz
import compiled.ec.gen.P384Asm
import compiled.ec.gen.P384Nistz
import compiled.ec.gen.P521Mont

/-!
# Headline Contracts: Fixed-Width ECDSA (x86-64, System V AMD64)

Instantiates `Contracts.EC.EcdsaContract` and `Contracts.EC.EcdsaSatisfiable`
for P-256, P-384, and P-521 on x86-64 (all three curves share `EcdsaP384`, the
lifted `ecdsa.cc.inc` artifact, and `EcGroupInit`). Each closed `Prop` below is
proved by a zero-argument theorem in `verify/Verify.lean`.
-/

namespace Contracts.X86_64.EC

open Kraken (Layout)
open Contracts.EC
open Specs.EC
open Verify.Compiled.EC

def ecGroupInitObj : ObjectFile Program :=
  { prog := EcGroupInit.prog, rodataLabel := EcGroupInit.rodataLabel
    rodataSize := EcGroupInit.rodataSize
    rodataAlign := EcGroupInit.rodataMaxAlign
    rodataLoaded := EcGroupInit.RodataLoaded
    bss := some (EcGroupInit.bssLabel, EcGroupInit.bssSize,
      EcGroupInit.bssMaxAlign)
    addrLabels := EcGroupInit.addrTakenLabels }

def ecdsaObj : ObjectFile Program :=
  ⟨EcdsaP384.prog, EcdsaP384.rodataLabel, EcdsaP384.rodataSize, 32,
    EcdsaP384.RodataLoaded, none, []⟩
def p256AsmObj : ObjectFile Program :=
  ⟨P256Asm.prog, P256Asm.rodataLabel, P256Asm.rodataSize, 32,
    P256Asm.RodataLoaded, none, []⟩
def p256NistzObj : ObjectFile Program :=
  ⟨P256Nistz.prog, P256Nistz.rodataLabel, P256Nistz.rodataSize, 32,
    P256Nistz.RodataLoaded, none, []⟩
def p384AsmObj : ObjectFile Program :=
  ⟨P384Asm.prog, P384Asm.rodataLabel, P384Asm.rodataSize, 32,
    P384Asm.RodataLoaded, none, []⟩
def p384NistzObj : ObjectFile Program :=
  ⟨P384Nistz.prog, P384Nistz.rodataLabel, P384Nistz.rodataSize, 32,
    P384Nistz.RodataLoaded, none, []⟩
def p521MontObj : ObjectFile Program :=
  ⟨P521Mont.prog, P521Mont.rodataLabel, P521Mont.rodataSize, 1,
    P521Mont.RodataLoaded, none, []⟩

def commonExternals (prog : Program) [Layout prog] (ext : ExtState) : Prop :=
  CryptoOnceSpec sysV prog ext EcGroupInit.lbl_ext_CRYPTO_once ∧
  OpensslFreeNullSpec sysV prog ext.stack EcGroupInit.lbl_ext_OPENSSL_free ∧
  ErrPutErrorSpec sysV prog ext EcdsaP384.lbl_ext_ERR_put_error ∧
  OpensslCleanseSpec sysV prog ext.stack EcdsaP384.lbl_ext_OPENSSL_cleanse ∧
  MemcpySpec sysV prog ext.stack EcdsaP384.lbl_ext_memcpy ∧
  MemsetSpec sysV prog ext.stack EcdsaP384.lbl_ext_memset

def nistzExternals (prog : Program) [Layout prog] (ext : ExtState) : Prop :=
  commonExternals prog ext ∧
  OpensslGetIa32capSpec prog ext EcdsaP384.lbl_ext_OPENSSL_get_ia32cap

def p521Externals (prog : Program) [Layout prog] (ext : ExtState) : Prop :=
  commonExternals prog ext ∧
  CryptoMemcmpSpec sysV prog ext.stack P521Mont.lbl_ext_CRYPTO_memcmp

-- Stack bounds include slack to avoid churn on minor codegen changes; the
-- `4 * e` factor in `initStack` accommodates nested `CRYPTO_once` calls.
def p256Ecdsa : EcdsaCurve sysV p256_p p256_n where
  curve := p256Curve; generator := p256G; limbs := 4; sigLen := 64
  initLabel := EcGroupInit.lbl_EC_group_p256
  verifyLabel := EcdsaP384.lbl_ecdsa_verify_fixed_no_self_test
  signLabel := EcdsaP384.lbl_ecdsa_sign_impl
  initStack e := 1024 + 4 * e
  verifyStack e := 8192 + e
  signStack e := 4096 + e
  objects := [ecGroupInitObj, p256AsmObj, p256NistzObj, ecdsaObj]
  externals := nistzExternals
  signWithNonceBytes := p256EcdsaSignWithNonceBytes
  verifyBytes := p256EcdsaVerifyBytes

def p384Ecdsa : EcdsaCurve sysV p384_p p384_n where
  curve := p384Curve; generator := p384G; limbs := 6; sigLen := 96
  initLabel := EcGroupInit.lbl_EC_group_p384
  verifyLabel := EcdsaP384.lbl_ecdsa_verify_fixed_no_self_test
  signLabel := EcdsaP384.lbl_ecdsa_sign_impl
  initStack e := 1024 + 4 * e
  verifyStack e := 8192 + e
  signStack e := 4096 + e
  objects := [ecGroupInitObj, p384AsmObj, p384NistzObj, ecdsaObj]
  externals := nistzExternals
  signWithNonceBytes := p384EcdsaSignWithNonceBytes
  verifyBytes := p384EcdsaVerifyBytes

def p521Ecdsa : EcdsaCurve sysV p521_p p521_n where
  curve := p521Curve; generator := p521G; limbs := 9; sigLen := 132
  initLabel := EcGroupInit.lbl_EC_group_p521
  verifyLabel := EcdsaP384.lbl_ecdsa_verify_fixed_no_self_test
  signLabel := EcdsaP384.lbl_ecdsa_sign_impl
  initStack e := 1024 + 4 * e
  verifyStack e := 24576 + e
  signStack e := 16384 + e
  objects := [ecGroupInitObj, p521MontObj, ecdsaObj]
  externals := p521Externals
  signWithNonceBytes := p521EcdsaSignWithNonceBytes
  verifyBytes := p521EcdsaVerifyBytes

def P256Ecdsa : Prop := EcdsaContract p256Ecdsa
def P256EcdsaSatisfiable : Prop := EcdsaSatisfiable p256Ecdsa
def P384Ecdsa : Prop := EcdsaContract p384Ecdsa
def P384EcdsaSatisfiable : Prop := EcdsaSatisfiable p384Ecdsa
def P521Ecdsa : Prop := EcdsaContract p521Ecdsa
def P521EcdsaSatisfiable : Prop := EcdsaSatisfiable p521Ecdsa

/-!
## x86-64 Caveats

- **Bundled `EcGroupInit`.** Because `EcGroupInit` bundles all three curves from
  `bcm.cc`, `Linked` resolves all 30 of its address-taken method-slot labels
  even when proving one curve (unused slots carry no `CFuncSpec` and are proved
  never called).
- **Unreachable externals.** `abort`, `bn_{mul4x,mulx4x,sqr8x}_mont`,
  `BCM_sha512_update`, `sha512_final_impl`, and
  `BCM_rand_bytes_with_additional_data` (plus `OPENSSL_get_ia32cap`,
  `OPENSSL_calloc`, and `bcmp` on P-521) are omitted because they are proved
  unreachable.
- **ISA gating.** Kraken executes ADX, BMI2, and AVX2 unconditionally (no `#UD`
  when a CPUID bit is clear).
- **Single build config.** Clang 21.1.8, `-O2 -march=haswell -DNDEBUG`, without
  `BORINGSSL_FIPS`, `OPENSSL_SMALL`, or `OPENSSL_NO_ASM` (see
  `verify/compiled/ec/*.manifest.json`).
-/

end Contracts.X86_64.EC
