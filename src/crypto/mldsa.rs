//! ML-DSA-44 verification for DNSSEC algorithm 18
//! (draft-westerbaan-dnssec-mldsa-04): raw 1312-byte key, raw 2420-byte
//! signature, pure ML-DSA with an empty context over the RFC 4034 signed data.

use ml_dsa::{MlDsa44, Signature, VerifyingKey, EncodedVerifyingKey};

/// Validates an ML-DSA-44 signature over `msg` (the whole message, not a hash).
pub fn validate_mldsa44(pk: &[u8], sig: &[u8], msg: &[u8]) -> Result<(), ()> {
	let enc: &EncodedVerifyingKey<MlDsa44> = pk.try_into().map_err(|_| ())?;
	let vk = VerifyingKey::<MlDsa44>::decode(enc);
	let sig = Signature::<MlDsa44>::try_from(sig).map_err(|_| ())?;
	if vk.verify_with_context(msg, &[], &sig) { Ok(()) } else { Err(()) }
}
