// Copyright 1999-2016 The OpenSSL Project Authors. All Rights Reserved.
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

#include <limits.h>
#include <stdint.h>
#include <string.h>

#include <openssl/base64.h>
#include <openssl/err.h>
#include <openssl/mem.h>
#include <openssl/x509.h>

#include "../mem_internal.h"


using namespace bssl;

int NETSCAPE_SPKI_set_pubkey(NETSCAPE_SPKI *spki, const EVP_PKEY *pkey) {
  if (spki == nullptr || spki->spkac == nullptr) {
    return 0;
  }
  return X509_PUBKEY_set(&spki->spkac->pubkey, pkey);
}

EVP_PKEY *NETSCAPE_SPKI_get_pubkey(const NETSCAPE_SPKI *spki) {
  if (spki == nullptr || spki->spkac == nullptr) {
    return nullptr;
  }
  return X509_PUBKEY_get(spki->spkac->pubkey);
}

NETSCAPE_SPKI *NETSCAPE_SPKI_b64_decode(const char *str, ossl_ssize_t len) {
  size_t str_len = len <= 0 ? strlen(str) : static_cast<size_t>(len);
  size_t spki_len;
  if (!EVP_DecodedLength(&spki_len, str_len)) {
    OPENSSL_PUT_ERROR(X509, X509_R_BASE64_DECODE_ERROR);
    return nullptr;
  }
  Array<uint8_t> spki_der;
  if (!spki_der.InitForOverwrite(spki_len)) {
    return nullptr;
  }
  if (!EVP_DecodeBase64(spki_der.data(), &spki_len, spki_der.size(),
                        reinterpret_cast<const uint8_t *>(str), str_len)) {
    OPENSSL_PUT_ERROR(X509, X509_R_BASE64_DECODE_ERROR);
    return nullptr;
  }
  if (spki_len > static_cast<size_t>(LONG_MAX)) {
    OPENSSL_PUT_ERROR(X509, ERR_R_OVERFLOW);
    return nullptr;
  }
  const uint8_t *p = spki_der.data();
  return d2i_NETSCAPE_SPKI(nullptr, &p, static_cast<long>(spki_len));
}

char *NETSCAPE_SPKI_b64_encode(const NETSCAPE_SPKI *spki) {
  uint8_t *der_spki = nullptr;
  int der_len = i2d_NETSCAPE_SPKI(spki, &der_spki);
  if (der_len < 0) {
    return nullptr;
  }
  UniquePtr<uint8_t> free_der_spki(der_spki);

  size_t b64_len;
  if (!EVP_EncodedLength(&b64_len, static_cast<size_t>(der_len))) {
    OPENSSL_PUT_ERROR(X509, ERR_R_OVERFLOW);
    return nullptr;
  }
  Array<char> b64_str;
  if (!b64_str.InitForOverwrite(b64_len)) {
    return nullptr;
  }
  EVP_EncodeBlock(reinterpret_cast<uint8_t *>(b64_str.data()), der_spki,
                  static_cast<size_t>(der_len));
  char *ret;
  size_t unused;
  b64_str.Release(&ret, &unused);
  return ret;
}
