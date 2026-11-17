To file a security issue, use the [Chromium process](https://www.chromium.org/Home/chromium-security/reporting-security-bugs/) and state that the report is for BoringSSL. Ignore parts of that process that apply only to Chrome or Chromium.

# What is a security vulnerability?

This document provides guidelines to help you decide whether to file a finding, not a complete or rigorous policy. Because BoringSSL is a general-purpose library, judging the severity and security impact of a finding unavoidably requires subjective judgment calls from us.

Before you file a report, read the [Chrome Vulnerability Reward Program Rules](https://bughunters.google.com/about/rules/chrome-friends/chrome-vulnerability-reward-program-rules). Although BoringSSL uses the Chromium process, you do not need to show security impact on Chrome or Chromium itself. Instead, describe concrete attack steps that lead to security impact on a reasonable application that uses BoringSSL. Naming an attack class, such as a cross-protocol or downgrade attack, does not describe an attack by itself.

We assume that an attacker can do one or more of the following:

- Act as a network peer or an on-path attacker.
- Supply untrusted input, such as a certificate, a signature, or a protocol message.

However, we assume that the attacker does not control the application, its trusted keys, or its trust anchors, and that the application runs on a supported platform and uses the API as documented.

Under these assumptions, a bug has security impact when it gives the attacker one of the following advantages:

- The attacker learns all or part of a secret key or protected plaintext.
- Verification succeeds for data that the legitimate key holder or trust anchor did not authorize.
- Untrusted input causes memory corruption or an out-of-bounds read.
- Untrusted input causes a denial of service, either due to a crash or a time or memory cost that is disproportionate with the input size.

Conversely, the following do not have security impact on their own:

- BoringSSL behaves differently from a specification or from another implementation, but the difference does not lead to any of the impacts above. File a normal bug or feature request in the [public issue tracker](https://crbug.com/boringssl/new) instead.
- The attacker learns data that the protocol or encoding does not promise to protect. Depending on the protocol, such data may include message lengths, public keys, algorithm choices, and TLS protocol fingerprints.
- The attacker can already achieve the same or a stronger advantage without the bug.
- The attack depends on an application that violates a BoringSSL or language precondition and exhibits undefined behavior.
- The attack relies on a bug in the caller, the platform, or another component outside BoringSSL, while BoringSSL itself behaves as documented.
- A network attacker influences unauthenticated DTLS epoch 0 records before handshake authentication.
- A function leaves residual secret data on the stack or in CPU registers, but the attack needs some other way to read process memory.
- The FIPS service indicator reports an unexpected approval status. This is not a vulnerability, because the approval status is a compliance signal rather than a security property.
- The bug is reachable only after a memory allocation failure, and the attacker has no realistic way to trigger that failure.
- The attack requires an unusual API call pattern that no reasonable application would use. See [expectations on the calling application](#what-are-reasonable-expectations-on-the-calling-application) below.

BoringSSL also aims to protect cryptographic secrets from timing and cache side channels under the [constant-time model](https://www.bearssl.org/constanttime.html), subject to the following caveats:

- Other side channels, such as speculative execution or power analysis, are out of scope. We focus on timing and cache side channels because software can generally eliminate them systematically.
- Practical exploitability is often limited, so barring exceptional circumstances, we treat side-channel issues as low severity or as hardening opportunities.
- Side channels in legacy algorithms such as RC4 are out of scope.
- Some leaks are inherent to the function itself and are therefore out of scope. For example, ASN.1 `RSAPrivateKey` serialization inherently leaks the number of leading zeros in the `d` parameter.
- Real compilers and CPUs do not always match the idealized constant-time model. Although we want to learn about new gaps and mitigate them where feasible, workarounds are not always practical, such as on CPUs with data-dependent integer multiplication.

# What are reasonable expectations on the calling application?

BoringSSL is a C library, so the boundary between a library bug and an application bug can be ambiguous. C API contracts are hard to specify completely, and header documentation itself can have bugs or gaps. We therefore use judgment to decide whether an issue is a library bug, a hardening opportunity, or an application bug.

When we judge a bug report, we consider factors such as the following:

- If a real-world application hits the issue without clear API misuse, we are much more likely to treat it as a BoringSSL bug. If you know of such an application, cite its code.
- If the application violates [API-CONVENTIONS.md](./API-CONVENTIONS.md) or documented function requirements, the bug is usually in the application, though we still consider whether our API is at fault. For example, although BoringSSL does not target full OpenSSL compatibility, many OpenSSL-based applications build against BoringSSL. If a difference from OpenSSL would escape compile-time checks and basic testing and introduce a security issue, we treat it as worth investigating.
- If a bug requires a negative integer when no negative value is valid for that parameter, it is rarely a security bug. In particular, if a [slice parameter](./API-CONVENTIONS.md#slices) is described with a pointer and signed length, a negative length is as much of a caller bug as a length that is larger than the buffer.
- If a bug requires a `NULL` pointer for a parameter that is not optional, we generally do not treat it as a BoringSSL bug.
- If a caller mutates an object while another thread accesses it without synchronization, the data race is a caller bug.

When an application, language runtime like Python, or sandbox runs cryptographic operations on behalf of an untrusted party, inputs that most applications trust, such as a serialized private key, may be attacker-controlled. For example, a browser implementation of [WebCrypto](https://www.w3.org/TR/WebCryptoAPI/) runs cryptographic operations for a web page. The web page already holds its own key, so cryptographic failures against that key do not matter, but the operation must not corrupt memory or crash the browser. In these cases, memory-safety or crash bugs reachable through those untrusted inputs are in scope. However, the calling application must still follow [API-CONVENTIONS.md](./API-CONVENTIONS.md), for example by providing valid pointer-and-length pairs and following thread-safety rules.

In addition, some OpenSSL-derived APIs, such as `EVP_CIPHER`, require complex multi-step call sequences to perform a single operation. We expect an application that exposes BoringSSL to untrusted code to provide interfaces for actual cryptographic operations rather than expose raw OpenSSL call patterns. A bug that is reachable only through an invalid sequence of those calls is therefore rarely in scope.

Finally, if BoringSSL lands a change in response to a report, that does not mean the issue was a BoringSSL bug or a security vulnerability. We may simply be adding a defense-in-depth check or fixing an edge case that no reasonable application would hit.

# FAQ

## I found an issue with an AI tool or a static analyzer. Can I submit its output directly?

No. Before you submit a report generated by an AI tool or a static analyzer, do enough work yourself to validate that the issue falls within BoringSSL's threat model and is reachable through the public API in a reasonable application. AI tools and static analyzers often flag unreachable code, fabricate execution traces, or invent requirements that appear nowhere in the relevant specification or header comments. Confirm the issue yourself, such as with a proof of concept, a sanitizer trace, or your own debugging, and explain its concrete security impact.

## My AI tool assigned a severity rating or bug codes. Should I put them in the report title and description?

No. Keep your report focused on the bug itself. We assess severity ourselves. Generated labels, scores, or bug codes in the title and description only add noise.

## I found that BoringSSL differs from a specification or from another implementation. Is this a security vulnerability?

No, not on its own. A difference between expected and actual behavior is a conformance or interoperability issue rather than an attack, and the difference is often deliberate. For example, BoringSSL may omit a check that has no security benefit, reach an equivalent result in a different way, or reject a faulty peer early. For such a difference to be a vulnerability, the report must show security impact in a realistic deployment, not merely against an application that is itself unreasonably lenient. The expected behavior must also come from a relevant specification or from BoringSSL header documentation, not from an invented convention or a guess. Otherwise, file the report as a conformance or interoperability issue in the [public issue tracker](https://crbug.com/boringssl/new).

Examples:

- Certificate verification accepts a critical `policyConstraints` extension on a leaf certificate that is not a certification authority (CA). This is harmless, because the extension governs only certificates that the subject issues, and RFC 5280 does not require a check on leaf certificates.
- A malformed email address in a Subject Alternative Name (SAN), such as `user@blocked.com.`, does not match an excluded `rfc822Name` subtree for `blocked.com`. RFC 5280 does not require that match. Moreover, the certificate gives an attacker no advantage, because a SAN matters only when it matches the reference identifier, and a reasonable application never uses `user@blocked.com.` as one.
- HPKE key generation for X25519 draws random bytes directly instead of calling `DeriveKeyPair`. However, RFC 9180 does not require `GenerateKeyPair` to use `DeriveKeyPair`, and both methods produce an equivalent random secret key. If an application reuses a key across protocols, that choice is the application's responsibility.
- At the 16-bit epoch limit, DTLS 1.3 fails with `TOO_MANY_KEY_UPDATES` when the peer sets `update_requested`, which deviates from RFC 9147. However, the connection fails closed, and that RFC clause has an [open erratum](https://errata.rfc-editor.org/eid8050/). Check RFC errata before you report a specification deviation.
- A TLS server rejects a `ClientHello` that offers session resumption without the `signature_algorithms` extension. The server may decline resumption and fall back to a full handshake on the same `ClientHello`, and the full handshake needs `signature_algorithms`. Rejecting such a `ClientHello` early therefore exposes faulty clients immediately, rather than only after a ticket key rotation or server restart.

## I found that a parser accepts an input of unlimited size. Is this a denial-of-service vulnerability?

No. As long as BoringSSL's resource usage is proportionate to the input size, the application developer can be assumed responsible for their overall input limits.

Examples:

- `PKCS7_get_PEM_certificates` and `PKCS7_get_PEM_CRLs` decode a [PEM](https://www.rfc-editor.org/info/rfc7468/) object of any size. The cost in time and memory grows in proportion to the input, so a 64 MiB input is expensive only because the application accepted 64 MiB.

## I found an attack that works if another non-BoringSSL component misbehaves. Is this a security vulnerability?

No, not if BoringSSL itself behaves as documented. BoringSSL relies on the hardware, the caller, and the producer of secret inputs to meet their own requirements. If one of them fails to do so, the bug lies in that component rather than in BoringSSL, so report the issue to its owner.

Examples:

- The hardware platform lacks constant-time arithmetic instructions. Practical cryptography depends on constant-time CPU arithmetic, and software workarounds carry prohibitive performance costs. Operand-dependent execution time in instructions such as `umull` on Arm Cortex-M3 or `mul` on Arm Cortex-A55 is therefore out of scope. See BearSSL's [constant-time multiplication notes](https://www.bearssl.org/ctmul.html).
- A caller violates [API-CONVENTIONS.md](./API-CONVENTIONS.md) or documented function requirements, as a test harness does when it passes invalid inputs. See [expectations on the calling application](#what-are-reasonable-expectations-on-the-calling-application) above.
- Caller-provided secret input uses a non-standard encoding. For example, an RFC 5915 `privateKey` octet string without its leading zero bytes already leaks the key's length before BoringSSL parses it, so the fix belongs in the encoder.
- Applications or trusted CAs violate relevant RFCs while BoringSSL follows them. For example, if an attack requires both a misconfigured CA constraint and a buggy application name check, BoringSSL is not at fault.

## I found an attack that requires the attacker to control a trusted input, such as the public key that verifies a signature. Is this a security vulnerability?

No. A vulnerability must give an attacker an advantage that the attacker does not already have. Therefore, if the premise of the attack already grants that advantage, the attack has no security impact.

Examples:

- DSA verification accepts a forged signature when the generator and public key equal `1`. However, an attacker who can overwrite the public key in application memory can already substitute an attacker-controlled key.

## I found that an internal function or status value behaves differently from what I expect. Is this a security vulnerability?

No. Only the headers under `include/openssl` form the public API. Internal functions follow the contracts in the source code, not the contracts that a reader might infer from a function name, so a report must show security impact through the public API alone.

Examples:

- An internal ML-DSA FIPS key generation wrapper returns `approved` after a `not_approved` inner step. This is correct, because both values indicate success and the wrapper adds the pairwise key check that the approved operation requires.

## I found an issue in BoringSSL on an unsupported platform or build configuration. Is this a security vulnerability?

No. BoringSSL supports only the 32-bit and 64-bit two's-complement, little-endian architectures in [target.h](./include/openssl/target.h).

Likewise, if a multithreaded build defines `OPENSSL_NO_THREADS_CORRUPT_MEMORY_AND_LEAK_SECRETS_IF_THREADED`, BoringSSL provides no safety or security guarantees.
