// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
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

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/mem.h>
#include <openssl/obj.h>
#include <openssl/x509.h>

#include "internal.h"


using namespace bssl;

// X509_CERT_AUX and string set routines

namespace {

bool print_oid_list(BIO *out, const STACK_OF(ASN1_OBJECT) *oids,
                    const char *label, int indent) {
  if (!oids) {
    return BIO_printf(out, "%*sNo %s.\n", indent, "", label) > 0;
  }
  if (BIO_printf(out, "%*s%s:\n%*s", indent, "", label, indent + 2, "") <= 0) {
    return false;
  }
  for (size_t i = 0; i < sk_ASN1_OBJECT_num(oids); i++) {
    if (i > 0 && BIO_puts(out, ", ") <= 0) {
      return false;
    }
    char oidstr[80];
    if (OBJ_obj2txt(oidstr, sizeof(oidstr), sk_ASN1_OBJECT_value(oids, i), 0) <
            0 ||
        BIO_puts(out, oidstr) < 0) {
      return false;
    }
  }
  if (BIO_puts(out, "\n") <= 0) {
    return false;
  }
  return true;
}

}  // namespace

int bssl::X509_CERT_AUX_print(BIO *out, X509_CERT_AUX *aux, int indent) {
  if (!aux) {
    return 1;
  }
  if (!print_oid_list(out, aux->trust, "Trusted Uses", indent) ||
      !print_oid_list(out, aux->reject, "Rejected Uses", indent)) {
    return 0;
  }
  if (aux->alias && BIO_printf(out, "%*sAlias: %.*s\n", indent, "",
                               aux->alias->length, aux->alias->data) <= 0) {
    return 0;
  }
  if (aux->keyid) {
    if (BIO_printf(out, "%*sKey Id: ", indent, "") <= 0) {
      return 0;
    }
    for (int j = 0; j < aux->keyid->length; j++) {
      if (BIO_printf(out, "%s%02X", j ? ":" : "", aux->keyid->data[j]) <= 0) {
        return 0;
      }
    }
    if (BIO_write(out, "\n", 1) <= 0) {
      return 0;
    }
  }
  return 1;
}
