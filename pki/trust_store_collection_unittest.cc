// Copyright 2016 The Chromium Authors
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

#include "trust_store_collection.h"

#include <algorithm>
#include <string_view>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

#include <openssl/pool.h>

#include "test_helpers.h"
#include "trust_store.h"
#include "trust_store_in_memory.h"

BSSL_NAMESPACE_BEGIN

namespace {

class TrustStoreCollectionTest : public testing::Test {
 public:
  void SetUp() override {
    ParsedCertificateList chain;
    ASSERT_TRUE(ReadCertChainFromFile(
        "testdata/verify_certificate_chain_unittest/key-rollover/oldchain.pem",
        &chain));

    ASSERT_EQ(3U, chain.size());
    target_ = chain[0];
    oldintermediate_ = chain[1];
    oldroot_ = chain[2];
    ASSERT_TRUE(target_);
    ASSERT_TRUE(oldintermediate_);
    ASSERT_TRUE(oldroot_);

    ASSERT_TRUE(
        ReadCertChainFromFile("testdata/verify_certificate_chain_unittest/"
                              "key-rollover/longrolloverchain.pem",
                              &chain));

    ASSERT_EQ(5U, chain.size());
    newintermediate_ = chain[1];
    newroot_ = chain[2];
    newrootrollover_ = chain[3];
    ASSERT_TRUE(newintermediate_);
    ASSERT_TRUE(newroot_);
    ASSERT_TRUE(newrootrollover_);
  }

 protected:
  std::shared_ptr<const ParsedCertificate> oldroot_;
  std::shared_ptr<const ParsedCertificate> newroot_;
  std::shared_ptr<const ParsedCertificate> newrootrollover_;

  std::shared_ptr<const ParsedCertificate> target_;
  std::shared_ptr<const ParsedCertificate> oldintermediate_;
  std::shared_ptr<const ParsedCertificate> newintermediate_;
};

// Collection contains no stores, should return no results.
TEST_F(TrustStoreCollectionTest, NoStores) {
  ParsedCertificateList issuers;

  TrustStoreCollection collection;
  collection.SyncGetIssuersOf(target_.get(), &issuers);

  EXPECT_TRUE(issuers.empty());
}

// Collection contains only one store.
TEST_F(TrustStoreCollectionTest, OneStore) {
  ParsedCertificateList issuers;

  TrustStoreCollection collection;
  TrustStoreInMemory in_memory;
  in_memory.AddTrustAnchor(newroot_);
  collection.AddTrustStore(&in_memory);
  collection.SyncGetIssuersOf(newintermediate_.get(), &issuers);

  ASSERT_EQ(1U, issuers.size());
  EXPECT_EQ(newroot_.get(), issuers[0].get());

  // newroot_ is trusted.
  CertificateTrust trust = collection.GetTrust(newroot_.get());
  EXPECT_EQ(CertificateTrust::ForTrustAnchor().ToDebugString(),
            trust.ToDebugString());

  // oldroot_ is not.
  trust = collection.GetTrust(oldroot_.get());
  EXPECT_EQ(CertificateTrust::ForUnspecified().ToDebugString(),
            trust.ToDebugString());
}

// SyncGetIssuersOf() should append to its output parameters rather than assign
// them.
TEST_F(TrustStoreCollectionTest, OutputVectorsAppendedTo) {
  ParsedCertificateList issuers;

  // Populate the out-parameter with some values.
  issuers.resize(3);

  TrustStoreCollection collection;
  TrustStoreInMemory in_memory;
  in_memory.AddTrustAnchor(newroot_);
  collection.AddTrustStore(&in_memory);
  collection.SyncGetIssuersOf(newintermediate_.get(), &issuers);

  ASSERT_EQ(4U, issuers.size());
  EXPECT_EQ(newroot_.get(), issuers[3].get());

  // newroot_ is trusted.
  CertificateTrust trust = collection.GetTrust(newroot_.get());
  EXPECT_EQ(CertificateTrust::ForTrustAnchor().ToDebugString(),
            trust.ToDebugString());

  // newrootrollover_ is not.
  trust = collection.GetTrust(newrootrollover_.get());
  EXPECT_EQ(CertificateTrust::ForUnspecified().ToDebugString(),
            trust.ToDebugString());
}

// Collection contains two stores.
TEST_F(TrustStoreCollectionTest, TwoStores) {
  ParsedCertificateList issuers;

  TrustStoreCollection collection;
  TrustStoreInMemory in_memory1;
  TrustStoreInMemory in_memory2;
  in_memory1.AddTrustAnchor(newroot_);
  in_memory2.AddTrustAnchor(oldroot_);
  collection.AddTrustStore(&in_memory1);
  collection.AddTrustStore(&in_memory2);
  collection.SyncGetIssuersOf(newintermediate_.get(), &issuers);

  ASSERT_EQ(2U, issuers.size());
  EXPECT_EQ(newroot_.get(), issuers[0].get());
  EXPECT_EQ(oldroot_.get(), issuers[1].get());

  // newroot_ is trusted.
  CertificateTrust trust = collection.GetTrust(newroot_.get());
  EXPECT_EQ(CertificateTrust::ForTrustAnchor().ToDebugString(),
            trust.ToDebugString());

  // oldroot_ is trusted.
  trust = collection.GetTrust(oldroot_.get());
  EXPECT_EQ(CertificateTrust::ForTrustAnchor().ToDebugString(),
            trust.ToDebugString());

  // newrootrollover_ is not.
  trust = collection.GetTrust(newrootrollover_.get());
  EXPECT_EQ(CertificateTrust::ForUnspecified().ToDebugString(),
            trust.ToDebugString());
}

// Collection contains two stores. The certificate is marked as trusted in one,
// but distrusted in the other.
TEST_F(TrustStoreCollectionTest, DistrustTakesPriority) {
  TrustStoreCollection collection;
  TrustStoreInMemory in_memory1;
  TrustStoreInMemory in_memory2;

  // newroot_ is trusted in store1, distrusted in store2.
  in_memory1.AddTrustAnchor(newroot_);
  in_memory2.AddDistrustedCertificateForTest(newroot_);

  // oldintermediate is distrusted in store1, trusted in store2.
  in_memory1.AddDistrustedCertificateForTest(oldintermediate_);
  in_memory2.AddTrustAnchor(oldintermediate_);

  collection.AddTrustStore(&in_memory1);
  collection.AddTrustStore(&in_memory2);

  // newroot_ is distrusted..
  CertificateTrust trust = collection.GetTrust(newroot_.get());
  EXPECT_EQ(CertificateTrust::ForDistrusted().ToDebugString(),
            trust.ToDebugString());

  // oldintermediate_ is distrusted.
  trust = collection.GetTrust(oldintermediate_.get());
  EXPECT_EQ(CertificateTrust::ForDistrusted().ToDebugString(),
            trust.ToDebugString());

  // newrootrollover_ is unspecified.
  trust = collection.GetTrust(newrootrollover_.get());
  EXPECT_EQ(CertificateTrust::ForUnspecified().ToDebugString(),
            trust.ToDebugString());
}

class TrustStoreCollectionMtcTest : public testing::Test {
 public:
  void SetUp() override {
    ParsedCertificateList chain;
    ASSERT_TRUE(
        ReadCertChainFromFile("testdata/verify_unittest/mtc-leaf.pem", &chain));

    ASSERT_EQ(1U, chain.size());
    mtc_leaf_ = chain[0];
    ASSERT_TRUE(mtc_leaf_);

    // Create modified versions of `mtc_leaf_` with different issuers. These
    // don't need to be able to verify, we just need certs with different
    // issuers to test the issuer lookup.
    static constexpr uint8_t kCaId2[] = {0x81, 0xfd, 0x59, 0x02};  // 32473.2
    mtc_leaf2_ = ModifyLeafWithIssuerCaId(kCaId2);
    ASSERT_TRUE(mtc_leaf2_);

    static constexpr uint8_t kCaId3[] = {0x81, 0xfd, 0x59, 0x03};  // 32473.3
    mtc_leaf3_ = ModifyLeafWithIssuerCaId(kCaId3);
    ASSERT_TRUE(mtc_leaf3_);
  }

  std::shared_ptr<const ParsedCertificate> ModifyLeafWithIssuerCaId(
      Span<const uint8_t> new_ca_id) {
    // The RELATIVE-OID encoding of the CA ID 32473.1 in the issuer name of
    // mtc-leaf.pem.
    static constexpr uint8_t kCaId[] = {0x81, 0xfd, 0x59, 0x01};

    if (new_ca_id.size() != sizeof(kCaId)) {
      ADD_FAILURE() << "invalid replacement CA ID";
      return nullptr;
    }

    std::vector<uint8_t> leaf_der2(mtc_leaf_->der_cert().begin(),
                                   mtc_leaf_->der_cert().end());

    // find the kCaId in leaf_der2 and replace the bytes with
    // new CA id.
    auto it = std::search(leaf_der2.begin(), leaf_der2.end(), std::begin(kCaId),
                          std::end(kCaId));
    if (it == leaf_der2.end()) {
      ADD_FAILURE() << "CA id not found";
      return nullptr;
    }
    std::copy(new_ca_id.begin(), new_ca_id.end(), it);

    CertErrors errors;
    std::shared_ptr<const ParsedCertificate> mtc_leaf2 =
        ParsedCertificate::Create(
            bssl::UniquePtr<CRYPTO_BUFFER>(
                CRYPTO_BUFFER_new(leaf_der2.data(), leaf_der2.size(), nullptr)),
            {}, &errors);
    EXPECT_TRUE(mtc_leaf2) << errors.ToDebugString();
    return mtc_leaf2;
  }

 protected:
  std::shared_ptr<const ParsedCertificate> mtc_leaf_;
  std::shared_ptr<const ParsedCertificate> mtc_leaf2_;
  std::shared_ptr<const ParsedCertificate> mtc_leaf3_;
};

TEST_F(TrustStoreCollectionMtcTest, MtcNoStores) {
  TrustStoreCollection collection;
  ParsedCertificateList issuers;
  collection.SyncGetIssuersOf(mtc_leaf_.get(), &issuers);
  EXPECT_TRUE(issuers.empty());
}

TEST_F(TrustStoreCollectionMtcTest, MtcTwoStores) {
  constexpr uint8_t kCaId1[] = {0x81, 0xfd, 0x59, 0x01};
  constexpr uint8_t kCaId2[] = {0x81, 0xfd, 0x59, 0x02};

  UniquePtr<CRYPTO_BUFFER> ca_spki = ReadCryptoX509MtcTestCaKey();
  std::shared_ptr<const ParsedCertificate> ca_cert1 = MakeMtcCaCertificate(
      MakeSpan(kCaId1), SignatureAlgorithm::kMldsa44, ca_spki.get());
  ASSERT_TRUE(ca_cert1);
  std::shared_ptr<const ParsedCertificate> ca_cert2 = MakeMtcCaCertificate(
      MakeSpan(kCaId2), SignatureAlgorithm::kMldsa44, ca_spki.get());
  ASSERT_TRUE(ca_cert2);

  TrustStoreCollection collection;
  TrustStoreInMemory in_memory1;
  TrustStoreInMemory in_memory2;
  in_memory1.AddCertificate(ca_cert1, MakeMtcCaTrust({}));
  in_memory2.AddCertificate(ca_cert2, MakeMtcCaTrust({}));
  collection.AddTrustStore(&in_memory1);
  collection.AddTrustStore(&in_memory2);

  // Each MTC CA certificate is found as a trusted issuer of the certificates
  // with its CA ID as the issuer.
  for (const auto& [leaf, ca_cert] :
       {std::pair(mtc_leaf_, ca_cert1), std::pair(mtc_leaf2_, ca_cert2)}) {
    ParsedCertificateList issuers;
    collection.SyncGetIssuersOf(leaf.get(), &issuers);
    ASSERT_EQ(issuers.size(), 1u);
    EXPECT_EQ(issuers[0], ca_cert);
    EXPECT_TRUE(collection.GetTrust(issuers[0].get()).IsTrustAnchor());
  }

  ParsedCertificateList issuers;
  collection.SyncGetIssuersOf(mtc_leaf3_.get(), &issuers);
  EXPECT_TRUE(issuers.empty());
}

}  // namespace

BSSL_NAMESPACE_END
