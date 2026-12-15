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

//! Cipher-based Message Authentication Code, abbreviated as CMAC, over AES.
//!
//! This module implements AES-CMAC per [RFC 4493] and NIST [SP 800-38B].
//! Callers can authenticate messages in one shot or incrementally with AES-128 or
//! AES-256 keys.
//!
//! - One-shot authentication:
//!
//! ```
//! use bssl_crypto::cmac::{AesCmac128, Tag};
//!
//! let key = bssl_crypto::rand_array();
//! let tag: Tag = AesCmac128::mac(key, b"hello");
//! ```
//!
//! - Incremental authentication and constant-time verification:
//!
//! ```
//! use bssl_crypto::cmac::AesCmac128;
//!
//! let key = bssl_crypto::rand_array();
//! let mut ctx = AesCmac128::new(key);
//! ctx.update(b"hel");
//! ctx.update(b"lo");
//! let tag = ctx.finalize();
//!
//! let mut verifier = AesCmac128::new(key);
//! verifier.update(b"hello");
//! assert!(verifier.verify(tag).is_ok());
//! ```
//!
//! - Reuse a keyed context across messages with [`AesCmac::finalize_reset`] or
//! [`Clone`]:
//!
//! ```
//! use bssl_crypto::cmac::AesCmac256;
//!
//! let key = bssl_crypto::rand_array();
//! let mut ctx = AesCmac256::new(key);
//! ctx.update(b"first");
//! let first_tag = ctx.finalize_reset();
//!
//! ctx.update(b"second");
//! let second_tag = ctx.finalize();
//! assert_ne!(first_tag, second_tag);
//! ```
//!
//! **WARNING** Direct byte comparison of tags leaks timing information. Use
//! [`AesCmac::verify`] or [`AesCmac::verify_truncated_left`] for constant-time
//! checks.
//!
//! [RFC 4493]: <https://datatracker.ietf.org/doc/html/rfc4493>
//! [SP 800-38B]: <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-38b.pdf>

use core::{
    marker::PhantomData,
    mem::MaybeUninit,
    ptr::{
        self,
        NonNull, //
    }, //
};

use crate::{FfiSlice, InvalidSignatureError, constant_time_compare};

/// Output tag length in bytes for AES-CMAC.
pub const TAG_LEN: usize = bssl_sys::AES_BLOCK_SIZE as usize;

/// Fixed-length AES-CMAC authentication tag.
pub type Tag = [u8; TAG_LEN];

/// Internal CMAC cipher descriptor.
///
/// # Safety
///
/// `cipher` must return a valid static `EVP_CIPHER` descriptor pointer.
unsafe trait Algorithm {
    const KEY_LEN: usize;
    fn cipher() -> *const bssl_sys::EVP_CIPHER;
}

/// Algorithm marker for AES-128-CMAC.
pub enum AesCmac128 {}

// Safety: `EVP_aes_128_cbc` returns a valid static `EVP_CIPHER` descriptor.
unsafe impl Algorithm for AesCmac128 {
    const KEY_LEN: usize = 16;

    fn cipher() -> *const bssl_sys::EVP_CIPHER {
        unsafe {
            // Safety: `EVP_aes_128_cbc` has no preconditions.
            bssl_sys::EVP_aes_128_cbc()
        }
    }
}

impl AesCmac128 {
    /// Computes the AES-128-CMAC tag of `data` in one shot.
    pub fn mac(key: [u8; 16], data: &[u8]) -> Tag {
        AesCmac::<Self>::mac_with_key(key, data)
    }

    /// Creates an incremental AES-128-CMAC context.
    pub fn new(key: [u8; 16]) -> AesCmac<Self> {
        AesCmac::new_with_key(key)
    }
}

/// Algorithm marker for AES-256-CMAC.
pub enum AesCmac256 {}

// Safety: `EVP_aes_256_cbc` returns a valid static `EVP_CIPHER` descriptor.
unsafe impl Algorithm for AesCmac256 {
    const KEY_LEN: usize = 32;

    fn cipher() -> *const bssl_sys::EVP_CIPHER {
        unsafe {
            // Safety: `EVP_aes_256_cbc` has no preconditions.
            bssl_sys::EVP_aes_256_cbc()
        }
    }
}

impl AesCmac256 {
    /// Computes the AES-256-CMAC tag of `data` in one shot.
    pub fn mac(key: [u8; 32], data: &[u8]) -> Tag {
        AesCmac::<Self>::mac_with_key(key, data)
    }

    /// Creates an incremental AES-256-CMAC context.
    pub fn new(key: [u8; 32]) -> AesCmac<Self> {
        AesCmac::new_with_key(key)
    }
}

/// Incremental AES-CMAC context backed by BoringSSL.
pub struct AesCmac<T>(NonNull<bssl_sys::CMAC_CTX>, PhantomData<fn() -> T>);

// Safety: `CMAC_CTX` owns its `EVP_CIPHER_CTX` and byte buffers without
// thread-local state, so ownership can transfer across threads.
unsafe impl<T> Send for AesCmac<T> {}

// Safety: Every shared `&self` method reads `CMAC_CTX` without mutating it.
unsafe impl<T> Sync for AesCmac<T> {}

#[allow(private_bounds)]
impl<T: Algorithm> AesCmac<T> {
    /// Feeds `data` into the incremental CMAC computation.
    pub fn update(&mut self, data: &[u8]) {
        let result = unsafe {
            // Safety: `self.0` is an initialized `CMAC_CTX`, and `data` uses `as_ffi_ptr` so empty
            // slices pass null with length zero.
            bssl_sys::CMAC_Update(self.0.as_ptr(), data.as_ffi_ptr(), data.len())
        };
        assert_eq!(result, 1, "CMAC_Update failed");
    }

    /// Resets this context to authenticate a fresh message under the same key.
    pub fn reset(&mut self) {
        let result = unsafe {
            // Safety: `self.0` is an initialized `CMAC_CTX`.
            bssl_sys::CMAC_Reset(self.0.as_ptr())
        };
        assert_eq!(result, 1, "CMAC_Reset failed");
    }

    /// Computes the final CMAC tag and consumes this context.
    pub fn finalize(mut self) -> Tag {
        self.final_tag()
    }

    /// Computes the final CMAC tag and resets this context for reuse under the same key.
    pub fn finalize_reset(&mut self) -> Tag {
        let tag = self.final_tag();
        self.reset();
        tag
    }

    /// Verifies in constant time that a 16-byte `tag` matches the computed CMAC tag.
    pub fn verify(self, tag: impl AsRef<[u8]>) -> Result<(), InvalidSignatureError> {
        if let Ok(tag) = Tag::try_from(tag.as_ref())
            && constant_time_compare(&self.finalize(), &tag)
        {
            Ok(())
        } else {
            Err(InvalidSignatureError)
        }
    }

    /// Verifies in constant time that non-empty `tag` matches the leading bytes of the computed
    /// CMAC tag.
    ///
    /// **WARNING** Truncation weakens forgery resistance, so callers must enforce an appropriate
    /// minimum tag length.
    pub fn verify_truncated_tag(self, tag: &[u8]) -> Result<(), InvalidSignatureError> {
        if tag.is_empty() {
            return Err(InvalidSignatureError);
        }
        let calculated = self.finalize();
        let Some(prefix) = calculated.get(..tag.len()) else {
            return Err(InvalidSignatureError);
        };
        if constant_time_compare(prefix, tag) {
            Ok(())
        } else {
            Err(InvalidSignatureError)
        }
    }

    fn new_with_key<const KEY_LEN: usize>(key: [u8; KEY_LEN]) -> Self
    where
        T: Algorithm,
    {
        debug_assert!(T::KEY_LEN == KEY_LEN);
        let ptr = unsafe {
            // Safety: `CMAC_CTX_new` has no preconditions and returns a fresh heap-allocated
            // `CMAC_CTX` or null on allocation failure.
            bssl_sys::CMAC_CTX_new()
        };
        let ptr = NonNull::new(ptr).expect("CMAC_CTX_new allocation failed");
        let this = Self(ptr, PhantomData);
        let result = unsafe {
            // Safety: `ptr` is a freshly allocated `CMAC_CTX`, `T::cipher()` returns a valid
            // static `EVP_CIPHER` per `Algorithm`, `key` has `KEY_LEN` valid bytes, and BoringSSL
            // ignores a null `ENGINE` pointer.
            bssl_sys::CMAC_Init(
                ptr.as_ptr(),
                key.as_ffi_void_ptr(),
                KEY_LEN,
                T::cipher(),
                ptr::null_mut(),
            )
        };
        assert_eq!(result, 1, "CMAC_Init failed");
        this
    }

    fn mac_with_key<const KEY_LEN: usize>(key: [u8; KEY_LEN], data: &[u8]) -> Tag {
        debug_assert!(T::KEY_LEN == KEY_LEN);
        let mut out = MaybeUninit::<Tag>::uninit();
        let result = unsafe {
            // Safety: `out` holds `TAG_LEN` bytes, `key` has `KEY_LEN` valid bytes, `data` uses
            // `as_ffi_ptr` for empty slices, and `AES_CMAC` rejects unsupported `KEY_LEN` by
            // returning zero.
            bssl_sys::AES_CMAC(
                out.as_mut_ptr() as *mut u8,
                key.as_ffi_ptr(),
                KEY_LEN,
                data.as_ffi_ptr(),
                data.len(),
            )
        };
        assert_eq!(result, 1, "AES_CMAC failed");
        unsafe {
            // Safety: `AES_CMAC` wrote all `TAG_LEN` bytes when it returned 1.
            out.assume_init()
        }
    }

    fn final_tag(&mut self) -> Tag {
        let mut out = MaybeUninit::<Tag>::uninit();
        let mut out_len = 0usize;
        let result = unsafe {
            // Safety: `self.0` is an initialized AES `CMAC_CTX`, and `out` has room for `TAG_LEN`
            // bytes.
            bssl_sys::CMAC_Final(self.0.as_ptr(), out.as_mut_ptr() as *mut u8, &mut out_len)
        };
        assert_eq!(result, 1, "CMAC_Final failed");
        assert_eq!(
            out_len, TAG_LEN,
            "CMAC_Final returned unexpected tag length"
        );
        unsafe {
            // Safety: `CMAC_Final` wrote all `TAG_LEN` bytes when it returned 1.
            out.assume_init()
        }
    }
}

impl<T> Clone for AesCmac<T> {
    fn clone(&self) -> Self {
        let ptr = unsafe {
            // Safety: `CMAC_CTX_new` has no preconditions and returns a fresh heap-allocated
            // `CMAC_CTX` or null on allocation failure.
            bssl_sys::CMAC_CTX_new()
        };
        let ptr = NonNull::new(ptr).expect("CMAC_CTX_new allocation failed");
        let this = Self(ptr, PhantomData);
        let result = unsafe {
            // Safety: `ptr` is a freshly allocated `CMAC_CTX` and `self.0` is a distinct
            // initialized `CMAC_CTX`.
            bssl_sys::CMAC_CTX_copy(ptr.as_ptr(), self.0.as_ptr())
        };
        assert_eq!(result, 1, "CMAC_CTX_copy failed");
        this
    }
}

impl<T> Drop for AesCmac<T> {
    fn drop(&mut self) {
        unsafe {
            // Safety: `self.0` was allocated by `CMAC_CTX_new` and is owned
            // exclusively by this value.
            bssl_sys::CMAC_CTX_free(self.0.as_ptr())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::decode_hex;

    #[test]
    fn aes_128_cmac() {
        // RFC 4493 Section 4 test vectors #1 (empty) and #3 (40 bytes).
        let key: [u8; 16] = decode_hex("2b7e151628aed2a6abf7158809cf4f3c");
        let empty_tag: Tag = decode_hex("bb1d6929e95937287fa37d129b756746");
        let msg: [u8; 40] = decode_hex(
            "6bc1bee22e409f96e93d7e117393172a\
             ae2d8a571e03ac9c9eb76fac45af8e51\
             30c81c46a35ce411",
        );
        let msg_tag: Tag = decode_hex("dfa66747de9ae63030ca32611497c827");

        assert_eq!(AesCmac128::mac(key, b""), empty_tag);
        assert_eq!(AesCmac128::mac(key, &msg), msg_tag);

        let mut ctx = AesCmac128::new(key);
        ctx.update(b"");
        assert_eq!(ctx.finalize(), empty_tag);

        let (head, tail) = msg.split_at(13);
        let mut ctx = AesCmac128::new(key);
        ctx.update(head);
        ctx.update(tail);
        assert_eq!(ctx.finalize(), msg_tag);
    }

    #[test]
    fn aes_256_cmac() {
        // Wycheproof aes_cmac_test.txt tcId 224 (31 bytes).
        let key: [u8; 32] =
            decode_hex("4f097858a1aec62cf18f0966b2b120783aa4ae9149d3213109740506ae47adfe");
        let msg: [u8; 31] =
            decode_hex("ee53d8e5039e82d9fcca114e375a014febfea117a7e709d9008d43858e3660");
        let expected: Tag = decode_hex("a5a66fa3aa3dabe032d77f438457c056");

        assert_eq!(AesCmac256::mac(key, &msg), expected);

        let (head, tail) = msg.split_at(16);
        let mut ctx = AesCmac256::new(key);
        ctx.update(head);
        ctx.update(tail);
        assert_eq!(ctx.finalize(), expected);
    }

    #[test]
    fn reset_and_clone() {
        let key = [0x42u8; 16];
        let mut ctx = AesCmac128::new(key);

        ctx.update(b"discarded");
        ctx.reset();
        ctx.update(b"first");
        assert_eq!(ctx.finalize_reset(), AesCmac128::mac(key, b"first"));

        ctx.update(b"prefix-");
        let mut forked = ctx.clone();
        let mut copied = AesCmac128::new([0u8; 16]);
        copied.clone_from(&ctx);

        ctx.update(b"a");
        forked.update(b"b");
        copied.update(b"c");
        assert_eq!(ctx.finalize(), AesCmac128::mac(key, b"prefix-a"));
        assert_eq!(forked.finalize(), AesCmac128::mac(key, b"prefix-b"));
        assert_eq!(copied.finalize(), AesCmac128::mac(key, b"prefix-c"));
    }

    #[test]
    fn verify() {
        let key = [0x11u8; 16];
        let msg = b"message";
        let expected = AesCmac128::mac(key, msg);
        let mut bad_tag = expected;
        if let Some(first) = bad_tag.first_mut() {
            *first ^= 1;
        }
        let mut oversized = [0u8; TAG_LEN + 1];
        if let Some(prefix) = oversized.get_mut(..TAG_LEN) {
            prefix.copy_from_slice(&expected);
        }

        let mut ctx = AesCmac128::new(key);
        ctx.update(msg);
        assert!(matches!(ctx.clone().verify(expected), Ok(())));
        assert!(matches!(
            ctx.clone().verify(bad_tag),
            Err(InvalidSignatureError)
        ));

        let (prefix, suffix) = expected.split_at(4);
        assert!(matches!(ctx.clone().verify_truncated_tag(prefix), Ok(())));
        assert!(matches!(
            ctx.clone().verify_truncated_tag(&expected),
            Ok(())
        ));
        let invalid: [&[u8]; 4] = [&[], suffix, &bad_tag, &oversized];
        for slice in invalid {
            assert!(matches!(
                ctx.clone().verify_truncated_tag(slice),
                Err(InvalidSignatureError)
            ));
        }
    }
}
