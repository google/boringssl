// Copyright 2016 The BoringSSL Authors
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

#include <gtest/gtest.h>

#include <openssl/asn1.h>
#include <openssl/bytestring.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/obj.h>

#include "../internal.h"
#include "../test/test_util.h"


BSSL_NAMESPACE_BEGIN
namespace {

TEST(ObjTest, TestBasic) {
  static const int kNID = NID_sha256WithRSAEncryption;
  static const char kShortName[] = "RSA-SHA256";
  static const char kLongName[] = "sha256WithRSAEncryption";
  static const char kText[] = "1.2.840.113549.1.1.11";
  static const uint8_t kDER[] = {
      0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
  };

  CBS cbs;
  CBS_init(&cbs, kDER, sizeof(kDER));
  ASSERT_EQ(kNID, OBJ_cbs2nid(&cbs));
  ASSERT_EQ(kNID, OBJ_sn2nid(kShortName));
  ASSERT_EQ(kNID, OBJ_ln2nid(kLongName));
  ASSERT_EQ(kNID, OBJ_txt2nid(kShortName));
  ASSERT_EQ(kNID, OBJ_txt2nid(kLongName));
  ASSERT_EQ(kNID, OBJ_txt2nid(kText));

  ASSERT_STREQ(kShortName, OBJ_nid2sn(kNID));
  ASSERT_STREQ(kLongName, OBJ_nid2ln(kNID));

  ASSERT_EQ(NID_undef, OBJ_sn2nid("this is not an OID"));
  ASSERT_EQ(NID_undef, OBJ_ln2nid("this is not an OID"));
  ASSERT_EQ(NID_undef, OBJ_txt2nid("this is not an OID"));

  CBS_init(&cbs, nullptr, 0);
  ASSERT_EQ(NID_undef, OBJ_cbs2nid(&cbs));

  // 1.2.840.113554.4.1.72585.2 (https://davidben.net/oid).
  static const uint8_t kUnknownDER[] = {
      0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x04, 0x01, 0x84, 0xb7, 0x09, 0x02,
  };
  CBS_init(&cbs, kUnknownDER, sizeof(kUnknownDER));
  ASSERT_EQ(NID_undef, OBJ_cbs2nid(&cbs));

  EXPECT_EQ(NID_undef, OBJ_sn2nid("UNDEF"));
  EXPECT_EQ(NID_undef, OBJ_ln2nid("undefined"));
  EXPECT_EQ(OBJ_get_undef(), OBJ_nid2obj(NID_undef));
}

TEST(ObjTest, TestSignatureAlgorithms) {
  int digest_nid, pkey_nid;
  ASSERT_TRUE(OBJ_find_sigid_algs(NID_sha256WithRSAEncryption, &digest_nid,
                                  &pkey_nid));
  ASSERT_EQ(digest_nid, NID_sha256);
  ASSERT_EQ(pkey_nid, NID_rsaEncryption);

  ASSERT_FALSE(OBJ_find_sigid_algs(NID_sha256, &digest_nid, &pkey_nid));

  int sign_nid;
  ASSERT_TRUE(OBJ_find_sigid_by_algs(&sign_nid, NID_sha256, NID_rsaEncryption));
  ASSERT_EQ(sign_nid, NID_sha256WithRSAEncryption);
  ASSERT_FALSE(OBJ_find_sigid_by_algs(&sign_nid, NID_dsa, NID_rsaEncryption));
}

static bool ExpectObj2Txt(const uint8_t *der, size_t der_len,
                          bool always_return_oid, const char *expected) {
  UniquePtr<ASN1_OBJECT> obj(
      ASN1_OBJECT_create(NID_undef, der, static_cast<int>(der_len),
                         /*sn=*/nullptr, /*ln=*/nullptr));
  if (!obj) {
    return false;
  }

  int expected_len = static_cast<int>(strlen(expected));

  int len = OBJ_obj2txt(nullptr, 0, obj.get(), always_return_oid);
  if (len != expected_len) {
    fprintf(stderr,
            "OBJ_obj2txt of %s with out_len = 0 returned %d, wanted %d.\n",
            expected, len, expected_len);
    return false;
  }

  char short_buf[1];
  OPENSSL_memset(short_buf, 0xff, sizeof(short_buf));
  len = OBJ_obj2txt(short_buf, sizeof(short_buf), obj.get(), always_return_oid);
  if (len != expected_len) {
    fprintf(stderr,
            "OBJ_obj2txt of %s with out_len = 1 returned %d, wanted %d.\n",
            expected, len, expected_len);
    return false;
  }

  if (OPENSSL_memchr(short_buf, '\0', sizeof(short_buf)) == nullptr) {
    fprintf(stderr,
            "OBJ_obj2txt of %s with out_len = 1 did not NUL-terminate the "
            "output.\n",
            expected);
    return false;
  }

  char buf[256];
  len = OBJ_obj2txt(buf, sizeof(buf), obj.get(), always_return_oid);
  if (len != expected_len) {
    fprintf(stderr,
            "OBJ_obj2txt of %s with out_len = 256 returned %d, wanted %d.\n",
            expected, len, expected_len);
    return false;
  }

  if (strcmp(buf, expected) != 0) {
    fprintf(stderr, "OBJ_obj2txt returned \"%s\"; wanted \"%s\".\n", buf,
            expected);
    return false;
  }

  return true;
}

TEST(ObjTest, TestObj2Txt) {
  // kSHA256WithRSAEncryption is the DER representation of
  // 1.2.840.113549.1.1.11, id-sha256WithRSAEncryption.
  static const uint8_t kSHA256WithRSAEncryption[] = {
      0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
  };

  // kBasicConstraints is the DER representation of 2.5.29.19,
  // id-basicConstraints.
  static const uint8_t kBasicConstraints[] = {
      0x55, 0x1d, 0x13,
  };

  // kTestOID is the DER representation of 1.2.840.113554.4.1.72585.0,
  // from https://davidben.net/oid.
  static const uint8_t kTestOID[] = {
      0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x04, 0x01, 0x84, 0xb7, 0x09, 0x00,
  };

  ASSERT_TRUE(
      ExpectObj2Txt(kSHA256WithRSAEncryption, sizeof(kSHA256WithRSAEncryption),
                    true /* don't return name */, "1.2.840.113549.1.1.11"));
  ASSERT_TRUE(
      ExpectObj2Txt(kSHA256WithRSAEncryption, sizeof(kSHA256WithRSAEncryption),
                    false /* return name */, "sha256WithRSAEncryption"));
  ASSERT_TRUE(ExpectObj2Txt(kBasicConstraints, sizeof(kBasicConstraints),
                            true /* don't return name */, "2.5.29.19"));
  ASSERT_TRUE(ExpectObj2Txt(kBasicConstraints, sizeof(kBasicConstraints),
                            false /* return name */,
                            "X509v3 Basic Constraints"));
  ASSERT_TRUE(ExpectObj2Txt(kTestOID, sizeof(kTestOID),
                            true /* don't return name */,
                            "1.2.840.113554.4.1.72585.0"));
  ASSERT_TRUE(ExpectObj2Txt(kTestOID, sizeof(kTestOID), false /* return name */,
                            "1.2.840.113554.4.1.72585.0"));
  // Python depends on the empty OID successfully encoding as the empty
  // string.
  ASSERT_TRUE(ExpectObj2Txt(nullptr, 0, false /* return name */, ""));
  ASSERT_TRUE(ExpectObj2Txt(nullptr, 0, true /* don't return name */, ""));

  // kNonMinimalOID is kBasicConstraints with the final component non-minimally
  // encoded.
  static const uint8_t kNonMinimalOID[] = {0x55, 0x1d, 0x80, 0x13};
  UniquePtr<ASN1_OBJECT> obj(
      ASN1_OBJECT_create(NID_undef, kNonMinimalOID, sizeof(kNonMinimalOID),
                         /*sn=*/nullptr, /*ln=*/nullptr));
  ASSERT_TRUE(obj);
  ASSERT_EQ(-1, OBJ_obj2txt(nullptr, 0, obj.get(), 0));

  // kOverflowOID is the DER representation of
  // 1.2.840.113554.4.1.72585.18446744073709551616. (The final value is 2^64.)
  static const uint8_t kOverflowOID[] = {
      0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x04, 0x01, 0x84, 0xb7, 0x09,
      0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
  };
  obj.reset(ASN1_OBJECT_create(NID_undef, kOverflowOID, sizeof(kOverflowOID),
                               /*sn=*/nullptr, /*ln=*/nullptr));
  ASSERT_TRUE(obj);
  ASSERT_EQ(-1, OBJ_obj2txt(nullptr, 0, obj.get(), 0));

  // kInvalidOID is a mis-encoded version of kBasicConstraints with the final
  // octet having the high bit set.
  static const uint8_t kInvalidOID[] = {0x55, 0x1d, 0x93};
  obj.reset(ASN1_OBJECT_create(NID_undef, kInvalidOID, sizeof(kInvalidOID),
                               /*sn=*/nullptr, /*ln=*/nullptr));
  ASSERT_TRUE(obj);
  ASSERT_EQ(-1, OBJ_obj2txt(nullptr, 0, obj.get(), 0));
}

TEST(ObjTest, CreateAndBuiltinObjects) {
  // Built-in NID_undef object.
  const ASN1_OBJECT *undef = OBJ_get_undef();
  ASSERT_TRUE(undef);
  EXPECT_EQ(NID_undef, OBJ_obj2nid(undef));
  EXPECT_STREQ("UNDEF", OBJ_nid2sn(NID_undef));
  EXPECT_STREQ("undefined", OBJ_nid2ln(NID_undef));
  EXPECT_EQ(nullptr, OBJ_get0_data(undef));
  EXPECT_EQ(0u, OBJ_length(undef));
  EXPECT_EQ(undef, OBJ_dup(undef));
  ASN1_OBJECT_free(const_cast<ASN1_OBJECT *>(undef));

  // Built-in object with DER data.
  const ASN1_OBJECT *sha256 = OBJ_nid2obj(NID_sha256);
  ASSERT_TRUE(sha256);
  EXPECT_EQ(NID_sha256, OBJ_obj2nid(sha256));
  EXPECT_STREQ("SHA256", OBJ_nid2sn(NID_sha256));
  EXPECT_STREQ("sha256", OBJ_nid2ln(NID_sha256));
  static const uint8_t kSHA256DER[] = {0x60, 0x86, 0x48, 0x01, 0x65,
                                       0x03, 0x04, 0x02, 0x01};
  EXPECT_EQ(Bytes(OBJ_get0_data(sha256), OBJ_length(sha256)),
            Bytes(kSHA256DER));
  EXPECT_EQ(sha256, OBJ_dup(sha256));
  ASN1_OBJECT_free(const_cast<ASN1_OBJECT *>(sha256));

  // Built-in NID-only object without DER data.
  const ASN1_OBJECT *nid_only = OBJ_nid2obj(NID_des_ede3_ecb);
  ASSERT_TRUE(nid_only);
  EXPECT_EQ(NID_des_ede3_ecb, OBJ_obj2nid(nid_only));
  EXPECT_EQ(nullptr, OBJ_get0_data(nid_only));
  EXPECT_EQ(0u, OBJ_length(nid_only));
  EXPECT_EQ(nid_only, OBJ_dup(nid_only));

  // Deleted-NID holes, negative NIDs, and out-of-range NIDs return nullptr and
  // push OBJ_R_UNKNOWN_NID.
  for (int unknown_nid : {102, -1, 999999}) {
    SCOPED_TRACE(unknown_nid);
    EXPECT_EQ(nullptr, OBJ_nid2obj(unknown_nid));
    EXPECT_TRUE(ErrorEquals(ERR_get_error(), ERR_LIB_OBJ, OBJ_R_UNKNOWN_NID));
    EXPECT_EQ(nullptr, OBJ_nid2sn(unknown_nid));
    EXPECT_TRUE(ErrorEquals(ERR_get_error(), ERR_LIB_OBJ, OBJ_R_UNKNOWN_NID));
    EXPECT_EQ(nullptr, OBJ_nid2ln(unknown_nid));
    EXPECT_TRUE(ErrorEquals(ERR_get_error(), ERR_LIB_OBJ, OBJ_R_UNKNOWN_NID));
  }

  // Dynamic object added via OBJ_create.
  static const uint8_t kCreatedDER[] = {0x2a, 0x86, 0x48, 0x86, 0xf7,
                                        0x12, 0x04, 0x01, 0x84, 0xb7,
                                        0x09, 0x8f, 0x50};
  int nid = OBJ_create("1.2.840.113554.4.1.72585.2000", "test-sn-2000",
                       "test-ln-2000");
  ASSERT_NE(NID_undef, nid);
  ASN1_OBJECT *created = OBJ_nid2obj(nid);
  ASSERT_TRUE(created);
  EXPECT_STREQ("test-sn-2000", OBJ_nid2sn(nid));
  EXPECT_STREQ("test-ln-2000", OBJ_nid2ln(nid));
  EXPECT_EQ(nid, OBJ_sn2nid("test-sn-2000"));
  EXPECT_EQ(nid, OBJ_ln2nid("test-ln-2000"));
  EXPECT_EQ(nid, OBJ_obj2nid(created));
  EXPECT_EQ(Bytes(OBJ_get0_data(created), OBJ_length(created)),
            Bytes(kCreatedDER));
  EXPECT_EQ(created, OBJ_dup(created));
  ASN1_OBJECT_free(created);
  EXPECT_EQ(created, OBJ_nid2obj(nid));
  EXPECT_EQ(nid, OBJ_obj2nid(created));

  // Dynamic ASN1_OBJECT_create object supports OBJ_dup and ASN1_OBJECT_free.
  UniquePtr<ASN1_OBJECT> dyn(ASN1_OBJECT_create(
      NID_undef, kCreatedDER, sizeof(kCreatedDER), "dyn-sn", "dyn-ln"));
  ASSERT_TRUE(dyn);
  EXPECT_EQ(nid, OBJ_obj2nid(dyn.get()));
  UniquePtr<ASN1_OBJECT> dyn_dup(OBJ_dup(dyn.get()));
  ASSERT_TRUE(dyn_dup);
  EXPECT_NE(dyn.get(), dyn_dup.get());
  EXPECT_EQ(Bytes(OBJ_get0_data(dyn_dup.get()), OBJ_length(dyn_dup.get())),
            Bytes(kCreatedDER));
}

}  // namespace
BSSL_NAMESPACE_END
