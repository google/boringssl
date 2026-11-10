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

#ifndef BSSL_PKI_TRUST_STORE_H_
#define BSSL_PKI_TRUST_STORE_H_

#include <array>
#include <memory>
#include <optional>

#include <openssl/base.h>
#include <openssl/pool.h>
#include <openssl/sha2.h>

#include "cert_issuer_source.h"
#include "merkle_tree.h"
#include "parsed_certificate.h"
#include "signature_algorithm.h"

BSSL_NAMESPACE_BEGIN

enum class CertificateTrustType {
  // This certificate is explicitly blocked (distrusted).
  DISTRUSTED,

  // The trustedness of this certificate is unknown (inherits trust from
  // its issuer).
  UNSPECIFIED,

  // This certificate is a trust anchor (as defined by RFC 5280).
  TRUSTED_ANCHOR,

  // This certificate can be used as a trust anchor (as defined by RFC 5280) or
  // a trusted leaf, depending on context.
  TRUSTED_ANCHOR_OR_LEAF,

  // This certificate is a directly trusted leaf.
  TRUSTED_LEAF,

  LAST = TRUSTED_ANCHOR
};

struct OPENSSL_EXPORT TrustedSubtree {
  Subtree range;
  std::array<uint8_t, SHA256_DIGEST_LENGTH> hash;
};

struct OPENSSL_EXPORT LogTrustedSubtrees {
  uint16_t log_number;
  std::vector<TrustedSubtree> trusted_subtrees;
};

// Represents an ordered list of trusted subtrees for an MTC CA.
class OPENSSL_EXPORT TrustedSubtreeSet {
 public:
  class Token {
   private:
    explicit Token() = default;
    friend TrustedSubtreeSet;
  };

  // Wraps `trusted_subtrees` in a TrustedSubtreeSet instance if valid,
  // otherwise returns nullptr. Returned TrustedSubtreeSet is guaranteed to be
  // valid.
  static std::shared_ptr<const TrustedSubtreeSet> Create(
      std::vector<LogTrustedSubtrees> trusted_subtrees);

  // This constructor is conceptually private, but needs to be public for
  // make_shared to work. Uses the "passkey idiom" to prevent callers outside
  // of the class from calling it. Outside callers should use Create().
  TrustedSubtreeSet(Token, std::vector<LogTrustedSubtrees> trusted_subtrees);

  TrustedSubtreeSet(const TrustedSubtreeSet &) = delete;
  TrustedSubtreeSet &operator=(const TrustedSubtreeSet &) = delete;

  ~TrustedSubtreeSet() = default;

  // Looks up a `target_range`'s subtree hash within the trusted subtrees for
  // `log_number`. Returns std::nullopt if not found.
  std::optional<TreeHashConstSpan> LookupSubtreeHash(
      uint16_t log_number, Subtree target_range) const;

  std::string DebugString() const;

 private:
  // Returns whether log numbers are greater than zero, and are in sorted order
  // without repeated log numbers, and within each log number the subtrees are
  // valid and listed in order. (An empty list for a log number is valid, and
  // equivalent to that log number being absent.)
  static bool IsValid(const std::vector<LogTrustedSubtrees> &trusted_subtrees);

  // Entries in the vector must be sorted by log number, and each
  // `TrustedSubtree` within must be sorted by their subtree ranges.
  std::vector<LogTrustedSubtrees> trusted_subtrees_;
};

// Describes the level of trust in a certificate.
struct OPENSSL_EXPORT CertificateTrust {
  static CertificateTrust ForTrustAnchor() {
    CertificateTrust result;
    result.type = CertificateTrustType::TRUSTED_ANCHOR;
    return result;
  }

  static CertificateTrust ForTrustAnchorOrLeaf() {
    CertificateTrust result;
    result.type = CertificateTrustType::TRUSTED_ANCHOR_OR_LEAF;
    return result;
  }

  static CertificateTrust ForTrustedLeaf() {
    CertificateTrust result;
    result.type = CertificateTrustType::TRUSTED_LEAF;
    return result;
  }

  static CertificateTrust ForUnspecified() {
    CertificateTrust result;
    return result;
  }

  static CertificateTrust ForDistrusted() {
    CertificateTrust result;
    result.type = CertificateTrustType::DISTRUSTED;
    return result;
  }

  CertificateTrust WithEnforceAnchorExpiry(bool value = true) const {
    CertificateTrust result = *this;
    result.enforce_anchor_expiry = value;
    return result;
  }

  CertificateTrust WithEnforceAnchorConstraints(bool value = true) const {
    CertificateTrust result = *this;
    result.enforce_anchor_constraints = value;
    return result;
  }

  CertificateTrust WithRequireAnchorBasicConstraints(bool value = true) const {
    CertificateTrust result = *this;
    result.require_anchor_basic_constraints = value;
    return result;
  }

  CertificateTrust WithRequireLeafSelfSigned(bool value = true) const {
    CertificateTrust result = *this;
    result.require_leaf_selfsigned = value;
    return result;
  }

  bool IsTrustAnchor() const;
  bool IsTrustLeaf() const;
  bool IsDistrusted() const;
  bool HasUnspecifiedTrust() const;

  std::string ToDebugString() const;

  // FromDebugString does not parse trusted subtrees from the debug string. If
  // there are any trusted_subtrees, they will not round-trip.
  static std::optional<CertificateTrust> FromDebugString(
      const std::string &trust_string);

  // The overall type of trust.
  CertificateTrustType type = CertificateTrustType::UNSPECIFIED;

  // Optionally, enforce extra bits on trust anchors. If these are false, the
  // only fields in a trust anchor certificate that are meaningful are its
  // name and SPKI.
  bool enforce_anchor_expiry = false;
  bool enforce_anchor_constraints = false;
  // Require that X.509v3 trust anchors have a basicConstraints extension.
  // X.509v1 and X.509v2 trust anchors do not support basicConstraints and are
  // not affected.
  // Additionally, this setting only has effect if `enforce_anchor_constraints`
  // is true, which also requires that the extension assert CA=true.
  bool require_anchor_basic_constraints = false;

  // Optionally, require trusted leafs to be self-signed to be trusted.
  bool require_leaf_selfsigned = false;

  // For an MTC CA, a list of trusted subtrees
  // (draft-ietf-plants-merkle-tree-certs, Section 7.4) that are known to be
  // consistent with the relying party's cosigner requirements. A null pointer
  // is equivalent to an empty set (no landmark-relative MTCs from this MTC CA
  // are recognized). Ignored (and should be null) unless this is the trust for
  // an MTC CA.
  std::shared_ptr<const TrustedSubtreeSet> trusted_subtrees;
};

// Interface for finding intermediates / trust anchors, and testing the
// trustedness of certificates.
class OPENSSL_EXPORT TrustStore : public CertIssuerSource {
 public:
  TrustStore() = default;

  TrustStore(const TrustStore &) = delete;
  TrustStore &operator=(const TrustStore &) = delete;

  // Returns the trust of `cert`, which must be non-null.
  virtual CertificateTrust GetTrust(const ParsedCertificate *cert) = 0;

  // Disable async issuers for TrustStore, as it isn't needed.
  void AsyncGetIssuersOf(const ParsedCertificate *cert,
                         std::unique_ptr<Request> *out_req) final;
};

BSSL_NAMESPACE_END

#endif  // BSSL_PKI_TRUST_STORE_H_
