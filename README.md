# dnssec-prover (fork)

A fork of [dnssec-prover](https://git.bitcoin.ninja/index.cgi?p=dnssec-prover)
0.6.10 by Matt Corallo: creation and validation of transferable RFC 9102
proofs of DNS records. Licensed MIT OR Apache-2.0, as upstream.

Used by [sbo](https://github.com/vthunder/sbo) and
[browserid-ng](https://github.com/vthunder/browserid-ng).

## Changes from upstream

1. **Trust-anchor injection.** `verify_rr_stream_with_anchors(rrs, anchors)`
   validates a chain against caller-supplied root DS records.
   `verify_rr_stream` is unchanged and uses the built-in IANA anchors.
2. **DNSSEC algorithm 18 (ML-DSA-44)**, per
   draft-westerbaan-dnssec-mldsa-04: a raw 1312-byte key, a raw 2420-byte
   signature, pure ML-DSA with an empty context over the RFC 4034 signed
   data. Verification uses the RustCrypto `ml-dsa` crate. This is the fork's
   only dependency beyond upstream's, and it raises the minimum Rust version
   to 1.87.
3. **Proofs that end in the root zone.** Upstream revisited the root zone
   until the step limit when a proof had no delegation below the root, and
   failed with `ValidationCountLimited`. The root is now validated once.

## Not carried over

Upstream's Wycheproof vector files and its HTTP proof-server binary.
Algorithm 15 (Ed25519) is absent, as upstream.

## Tests

`cargo test` runs upstream's in-source unit tests and `tests/alg18.rs`: the
draft's key-tag and DS example, a root-only proof signed with algorithm 18,
and rejection of altered records and signatures.
