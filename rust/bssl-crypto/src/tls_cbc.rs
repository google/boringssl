// Copyright 2026 The BoringSSL Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Legacy TLS 1.0–1.2 and DTLS 1.2 AES-CBC-SHA1 record-layer protection.
//!
//! # Warning
//!
//! These primitives wrap BoringSSL's TLS-specific `EVP_aead_aes_*_cbc_sha1_tls*`
//! constructions (which implement constant-time Lucky13 padding and MAC
//! verification). They are **not** general-purpose AEADs and must only be used
//! when implementing the TLS 1.0–1.2 or DTLS 1.2 record layer:
//!
//! - Contexts are directional (separate sealer and opener types) and stateful,
//!   requiring `&mut self` so they cannot be invoked concurrently.
//! - The 11-byte `ad` parameter is the TLS record header without the 2-byte
//!   length (`sequence_number || content_type || protocol_version`).
//! - For explicit-IV variants (TLS 1.1, TLS 1.2, DTLS 1.2), each per-record
//!   `iv` must be unpredictable (for example, generated with
//!   [`crate::rand_array`]), not merely unique.
//! - Implicit-IV variants (TLS 1.0) chain the CBC IV across consecutive records
//!   and are vulnerable to the BEAST attack unless the caller applies
//!   record-splitting mitigations externally.

use alloc::boxed::Box;
use core::mem::MaybeUninit;

use crate::{
    FfiMutSlice, FfiSlice, FromFfiSlice, aead::InvalidCiphertext, initialized_boxed_struct_fallible,
};

/// Length in bytes of the TLS additional authenticated data (`8`-byte sequence
/// number, `1`-byte record type, and `2`-byte version, omitting record length).
pub const AD_LEN: usize = 11;

/// Length in bytes of an explicit AES-CBC initialization vector.
pub const IV_LEN: usize = 16;

/// Maximum number of bytes added when sealing a plaintext (`16` bytes of maximum
/// CBC padding plus `20` bytes of HMAC-SHA1 tag).
pub const MAX_OVERHEAD: usize = 36;

struct DirectionalTlsCbc<const KEY_LEN: usize, const NONCE_LEN: usize>(Box<bssl_sys::EVP_AEAD_CTX>);

// Safety: `EVP_AEAD_CTX` has no thread affinity and holds no thread-local pointers.
unsafe impl<const KEY_LEN: usize, const NONCE_LEN: usize> Send
    for DirectionalTlsCbc<KEY_LEN, NONCE_LEN>
{
}

// Safety: all operations on `DirectionalTlsCbc` require `&mut self`, so shared
// references `&DirectionalTlsCbc` never access or mutate the underlying `EVP_AEAD_CTX`.
unsafe impl<const KEY_LEN: usize, const NONCE_LEN: usize> Sync
    for DirectionalTlsCbc<KEY_LEN, NONCE_LEN>
{
}

#[allow(clippy::unwrap_used)]
impl<const KEY_LEN: usize, const NONCE_LEN: usize> DirectionalTlsCbc<KEY_LEN, NONCE_LEN> {
    // Safety: `evp_aead` must point to a valid static `EVP_AEAD` whose key
    // length is `KEY_LEN` and nonce length is `NONCE_LEN`.
    unsafe fn new(
        key: &[u8; KEY_LEN],
        evp_aead: *const bssl_sys::EVP_AEAD,
        direction: bssl_sys::evp_aead_direction_t,
    ) -> Self {
        // Safety: `EVP_AEAD_CTX_zero` and `EVP_AEAD_CTX_init_with_direction`
        // fully initialize `ctx` whenever the closure returns `true`.
        let ctx = unsafe {
            initialized_boxed_struct_fallible(|ctx| {
                // Safety: there is no safety requirement here beyond `ctx`
                // being a valid pointer from `initialized_boxed_struct_fallible`.
                bssl_sys::EVP_AEAD_CTX_zero(ctx);
                // Safety: `ctx` is valid and zeroed, `evp_aead` is valid by
                // caller precondition, and `key` is valid for size `KEY_LEN`.
                bssl_sys::EVP_AEAD_CTX_init_with_direction(
                    ctx,
                    evp_aead,
                    key.as_ffi_ptr(),
                    KEY_LEN,
                    bssl_sys::EVP_AEAD_DEFAULT_TAG_LENGTH as usize,
                    direction,
                ) == 1
            })
        }
        // `key` has the exact required `KEY_LEN` and `DEFAULT_TAG_LENGTH` is
        // valid, so initialization only fails on allocation failure.
        .unwrap();
        Self(ctx)
    }

    fn ctx_const_ptr_with_mut_provenance(&mut self) -> *const bssl_sys::EVP_AEAD_CTX {
        // Derive the pointer from `&mut EVP_AEAD_CTX` because BoringSSL's TLS
        // CBC `EVP_AEAD` implementations mutate `ctx->state` internally despite
        // the `const EVP_AEAD_CTX *` C signature.
        self.0.as_mut() as *mut bssl_sys::EVP_AEAD_CTX as *const bssl_sys::EVP_AEAD_CTX
    }

    fn seal<'a>(
        &mut self,
        nonce: &[u8; NONCE_LEN],
        plaintext: &[u8],
        ad: &[u8; AD_LEN],
        out: &'a mut [MaybeUninit<u8>],
    ) -> Option<&'a [u8]> {
        let mut out_len = 0usize;
        let out_max_len = out.len();
        let out_ptr = out.as_mut_ffi_ptr();
        let ctx_ptr = self.ctx_const_ptr_with_mut_provenance();
        // Safety: `ctx_ptr` has exclusive mutable provenance from `&mut self`,
        // `nonce` is valid for size `NONCE_LEN`, `ad` is valid for size
        // `AD_LEN`, `plaintext` is valid for `plaintext.len()` bytes, and
        // `out_ptr` is disjoint with `out_max_len` capacity.
        let result = unsafe {
            bssl_sys::EVP_AEAD_CTX_seal(
                ctx_ptr,
                out_ptr,
                &mut out_len,
                out_max_len,
                nonce.as_ffi_ptr(),
                NONCE_LEN,
                plaintext.as_ffi_ptr(),
                plaintext.len(),
                ad.as_ffi_ptr(),
                AD_LEN,
            )
        };
        if result == 1 {
            // Safety: BoringSSL initialized `out_len` bytes starting at
            // `out_ptr`, and the returned slice borrows `out` for `'a`.
            Some(unsafe { u8::from_ffi_ptr(out_ptr, out_len) })
        } else {
            // Safety: clears the thread-local BoringSSL error queue on failure.
            unsafe {
                bssl_sys::ERR_clear_error();
            }
            None
        }
    }

    fn open_in_place(
        &mut self,
        nonce: &[u8; NONCE_LEN],
        in_out: &mut [u8],
        ad: &[u8; AD_LEN],
    ) -> Result<usize, InvalidCiphertext> {
        let mut plaintext_len = 0usize;
        let len = in_out.len();
        let ptr = in_out.as_mut_ffi_ptr();
        let ctx_ptr = self.ctx_const_ptr_with_mut_provenance();
        // Safety: `ctx_ptr` has exclusive mutable provenance from `&mut self`,
        // `nonce` is valid for size `NONCE_LEN`, `ad` is valid for size
        // `AD_LEN`, `ptr` is valid for `len` bytes, and `EVP_AEAD_CTX_open`
        // supports in-place decryption (`out == in`).
        let result = unsafe {
            bssl_sys::EVP_AEAD_CTX_open(
                ctx_ptr,
                ptr,
                &mut plaintext_len,
                len,
                nonce.as_ffi_ptr(),
                NONCE_LEN,
                ptr,
                len,
                ad.as_ffi_ptr(),
                AD_LEN,
            )
        };
        if result == 1 {
            Ok(plaintext_len)
        } else {
            // Safety: clears the thread-local BoringSSL error queue on failure.
            unsafe {
                bssl_sys::ERR_clear_error();
            }
            Err(InvalidCiphertext)
        }
    }
}

impl<const KEY_LEN: usize, const NONCE_LEN: usize> Drop for DirectionalTlsCbc<KEY_LEN, NONCE_LEN> {
    fn drop(&mut self) {
        // Safety: `self.0` was initialized by `EVP_AEAD_CTX_init_with_direction`.
        unsafe {
            bssl_sys::EVP_AEAD_CTX_cleanup(self.0.as_mut());
        }
    }
}

macro_rules! tls_cbc_explicit_iv {
    ($sealer:ident, $opener:ident, $evp_aead:ident, $key_len:expr, $doc_alg:literal) => {
        #[doc = concat!("Explicit-IV TLS 1.1/1.2 and DTLS 1.2 ", $doc_alg, " record sealer.")]
        pub struct $sealer(DirectionalTlsCbc<$key_len, IV_LEN>);

        impl $sealer {
            /// Key material length in bytes (20-byte MAC key followed by AES key).
            pub const KEY_LEN: usize = $key_len;

            /// Creates a sealing context from `key` (`mac_key || enc_key`).
            pub fn new(key: &[u8; $key_len]) -> Self {
                // Safety: `$evp_aead` returns a valid `EVP_AEAD` with key length `$key_len`
                // and nonce length `IV_LEN`.
                unsafe {
                    Self(DirectionalTlsCbc::new(
                        key,
                        bssl_sys::$evp_aead(),
                        bssl_sys::evp_aead_direction_t_evp_aead_seal,
                    ))
                }
            }

            /// MACs, pads, and CBC-encrypts `plaintext` using the unpredictable
            /// per-record `iv` and 11-byte `ad`, writing the output into `out`
            /// and returning the initialized subslice written to `out`, or
            /// `None` if `out` is smaller than `plaintext.len() + MAX_OVERHEAD`
            /// (rounded to block size).
            pub fn seal<'a>(
                &mut self,
                iv: &[u8; IV_LEN],
                plaintext: &[u8],
                ad: &[u8; AD_LEN],
                out: &'a mut [MaybeUninit<u8>],
            ) -> Option<&'a [u8]> {
                self.0.seal(iv, plaintext, ad, out)
            }
        }

        #[doc = concat!("Explicit-IV TLS 1.1/1.2 and DTLS 1.2 ", $doc_alg, " record opener.")]
        pub struct $opener(DirectionalTlsCbc<$key_len, IV_LEN>);

        impl $opener {
            /// Key material length in bytes (20-byte MAC key followed by AES key).
            pub const KEY_LEN: usize = $key_len;

            /// Creates an opening context from `key` (`mac_key || enc_key`).
            pub fn new(key: &[u8; $key_len]) -> Self {
                // Safety: `$evp_aead` returns a valid `EVP_AEAD` with key length `$key_len`
                // and nonce length `IV_LEN`.
                unsafe {
                    Self(DirectionalTlsCbc::new(
                        key,
                        bssl_sys::$evp_aead(),
                        bssl_sys::evp_aead_direction_t_evp_aead_open,
                    ))
                }
            }

            /// Decrypts `ciphertext` in place and verifies padding and HMAC-SHA1
            /// in constant time using `iv` and 11-byte `ad`, returning the
            /// decrypted plaintext length at the prefix of `ciphertext`.
            pub fn open_in_place(
                &mut self,
                iv: &[u8; IV_LEN],
                ciphertext: &mut [u8],
                ad: &[u8; AD_LEN],
            ) -> Result<usize, InvalidCiphertext> {
                self.0.open_in_place(iv, ciphertext, ad)
            }
        }
    };
}

macro_rules! tls_cbc_implicit_iv {
    ($sealer:ident, $opener:ident, $evp_aead:ident, $key_len:expr, $doc_alg:literal) => {
        #[doc = concat!("Implicit-IV TLS 1.0 ", $doc_alg, " stateful record sealer.")]
        pub struct $sealer(DirectionalTlsCbc<$key_len, 0>);

        impl $sealer {
            /// Key material length in bytes (20-byte MAC key, AES key, and 16-byte initial IV).
            pub const KEY_LEN: usize = $key_len;

            /// Creates a stateful TLS 1.0 sealing context from `key`
            /// (`mac_key || enc_key || initial_iv`).
            pub fn new(key: &[u8; $key_len]) -> Self {
                // Safety: `$evp_aead` returns a valid `EVP_AEAD` with key length `$key_len`
                // and nonce length `0`.
                unsafe {
                    Self(DirectionalTlsCbc::new(
                        key,
                        bssl_sys::$evp_aead(),
                        bssl_sys::evp_aead_direction_t_evp_aead_seal,
                    ))
                }
            }

            /// MACs, pads, and CBC-encrypts `plaintext` with 11-byte `ad`,
            /// advancing the internal CBC IV state and writing the output into
            /// `out`. Returns the initialized subslice written to `out`, or
            /// `None` if `out` is too small.
            pub fn seal<'a>(
                &mut self,
                plaintext: &[u8],
                ad: &[u8; AD_LEN],
                out: &'a mut [MaybeUninit<u8>],
            ) -> Option<&'a [u8]> {
                self.0.seal(&[], plaintext, ad, out)
            }
        }

        #[doc = concat!("Implicit-IV TLS 1.0 ", $doc_alg, " stateful record opener.")]
        pub struct $opener(DirectionalTlsCbc<$key_len, 0>);

        impl $opener {
            /// Key material length in bytes (20-byte MAC key, AES key, and 16-byte initial IV).
            pub const KEY_LEN: usize = $key_len;

            /// Creates a stateful TLS 1.0 opening context from `key`
            /// (`mac_key || enc_key || initial_iv`).
            pub fn new(key: &[u8; $key_len]) -> Self {
                // Safety: `$evp_aead` returns a valid `EVP_AEAD` with key length `$key_len`
                // and nonce length `0`.
                unsafe {
                    Self(DirectionalTlsCbc::new(
                        key,
                        bssl_sys::$evp_aead(),
                        bssl_sys::evp_aead_direction_t_evp_aead_open,
                    ))
                }
            }

            /// Decrypts `ciphertext` in place and verifies padding and HMAC-SHA1
            /// in constant time with 11-byte `ad`, advancing the internal CBC IV
            /// state and returning the decrypted plaintext length at the prefix
            /// of `ciphertext`.
            pub fn open_in_place(
                &mut self,
                ciphertext: &mut [u8],
                ad: &[u8; AD_LEN],
            ) -> Result<usize, InvalidCiphertext> {
                self.0.open_in_place(&[], ciphertext, ad)
            }
        }
    };
}

tls_cbc_explicit_iv!(
    Aes128CbcSha1Sealer,
    Aes128CbcSha1Opener,
    EVP_aead_aes_128_cbc_sha1_tls,
    36,
    "AES-128-CBC-SHA1"
);
tls_cbc_explicit_iv!(
    Aes256CbcSha1Sealer,
    Aes256CbcSha1Opener,
    EVP_aead_aes_256_cbc_sha1_tls,
    52,
    "AES-256-CBC-SHA1"
);
tls_cbc_implicit_iv!(
    Aes128CbcSha1ImplicitIvSealer,
    Aes128CbcSha1ImplicitIvOpener,
    EVP_aead_aes_128_cbc_sha1_tls_implicit_iv,
    52,
    "AES-128-CBC-SHA1"
);
tls_cbc_implicit_iv!(
    Aes256CbcSha1ImplicitIvSealer,
    Aes256CbcSha1ImplicitIvOpener,
    EVP_aead_aes_256_cbc_sha1_tls_implicit_iv,
    68,
    "AES-256-CBC-SHA1"
);

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod test {
    use super::*;

    const fn assert_send_sync<T: Send + Sync>() {}

    const _: () = {
        assert_send_sync::<Aes128CbcSha1Sealer>();
        assert_send_sync::<Aes128CbcSha1Opener>();
        assert_send_sync::<Aes256CbcSha1Sealer>();
        assert_send_sync::<Aes256CbcSha1Opener>();
        assert_send_sync::<Aes128CbcSha1ImplicitIvSealer>();
        assert_send_sync::<Aes128CbcSha1ImplicitIvOpener>();
        assert_send_sync::<Aes256CbcSha1ImplicitIvSealer>();
        assert_send_sync::<Aes256CbcSha1ImplicitIvOpener>();
    };

    #[test]
    fn explicit_iv_aes_128_and_256_roundtrip_and_tamper() {
        let plaintext = b"tls 1.2 cbc record payload";
        let iv = [0x55u8; IV_LEN];
        let ad = [0, 0, 0, 0, 0, 0, 0, 1, 0x17, 0x03, 0x03];

        // AES-128-CBC-SHA1
        let key128 = [0x33u8; Aes128CbcSha1Sealer::KEY_LEN];
        let mut sealer128 = Aes128CbcSha1Sealer::new(&key128);
        let mut opener128 = Aes128CbcSha1Opener::new(&key128);

        let mut short_buf = [MaybeUninit::uninit(); 8];
        assert!(
            sealer128
                .seal(&iv, plaintext, &ad, &mut short_buf)
                .is_none()
        );

        let mut uninit_buf = alloc::vec![MaybeUninit::uninit(); plaintext.len() + MAX_OVERHEAD];
        let mut buf = sealer128
            .seal(&iv, plaintext, &ad, &mut uninit_buf)
            .unwrap()
            .to_vec();

        let mut tampered = buf.clone();
        tampered[0] ^= 0x01;
        assert!(opener128.open_in_place(&iv, &mut tampered, &ad).is_err());

        let opened_len = opener128.open_in_place(&iv, &mut buf, &ad).unwrap();
        assert_eq!(&buf[..opened_len], plaintext.as_slice());

        // AES-256-CBC-SHA1
        let key256 = [0x44u8; Aes256CbcSha1Sealer::KEY_LEN];
        let mut sealer256 = Aes256CbcSha1Sealer::new(&key256);
        let mut opener256 = Aes256CbcSha1Opener::new(&key256);

        let mut uninit_buf256 = alloc::vec![MaybeUninit::uninit(); plaintext.len() + MAX_OVERHEAD];
        let mut buf256 = sealer256
            .seal(&iv, plaintext, &ad, &mut uninit_buf256)
            .unwrap()
            .to_vec();
        let opened_len256 = opener256.open_in_place(&iv, &mut buf256, &ad).unwrap();
        assert_eq!(&buf256[..opened_len256], plaintext.as_slice());
    }

    #[test]
    fn implicit_iv_stateful_multi_record_roundtrip() {
        let key128 = [0x77u8; Aes128CbcSha1ImplicitIvSealer::KEY_LEN];
        let mut sealer128 = Aes128CbcSha1ImplicitIvSealer::new(&key128);
        let mut opener128 = Aes128CbcSha1ImplicitIvOpener::new(&key128);

        let key256 = [0x88u8; Aes256CbcSha1ImplicitIvSealer::KEY_LEN];
        let mut sealer256 = Aes256CbcSha1ImplicitIvSealer::new(&key256);
        let mut opener256 = Aes256CbcSha1ImplicitIvOpener::new(&key256);

        for seq in 0..3u8 {
            let plaintext = b"tls 1.0 implicit iv record";
            let ad = [0, 0, 0, 0, 0, 0, 0, seq, 0x17, 0x03, 0x01];

            let mut uninit_buf128 =
                alloc::vec![MaybeUninit::uninit(); plaintext.len() + MAX_OVERHEAD];
            let mut buf128 = sealer128
                .seal(plaintext, &ad, &mut uninit_buf128)
                .unwrap()
                .to_vec();
            let pt_len128 = opener128.open_in_place(&mut buf128, &ad).unwrap();
            assert_eq!(&buf128[..pt_len128], plaintext.as_slice());

            let mut uninit_buf256 =
                alloc::vec![MaybeUninit::uninit(); plaintext.len() + MAX_OVERHEAD];
            let mut buf256 = sealer256
                .seal(plaintext, &ad, &mut uninit_buf256)
                .unwrap()
                .to_vec();
            let pt_len256 = opener256.open_in_place(&mut buf256, &ad).unwrap();
            assert_eq!(&buf256[..pt_len256], plaintext.as_slice());
        }
    }
}
