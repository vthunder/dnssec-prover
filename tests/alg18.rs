//! DNSSEC algorithm 18 (ML-DSA-44, draft-westerbaan-dnssec-mldsa-04).

use dnssec_prover::rr::{DnsKey, NSec, NSecTypeMask, Name, RRSig, Txt, TxtBytes, DS, RR};
use dnssec_prover::ser::{parse_rr_stream, write_rr};
use dnssec_prover::validation::{verify_rr_stream, verify_rr_stream_with_anchors};
use ml_dsa::{KeyExport, Keypair, MlDsa44, SignatureEncoding, Signer, SigningKey};
use sha2::{Digest, Sha256};

/// The seed of the example in section 6 of the draft: bytes 00..1f.
fn key() -> SigningKey<MlDsa44> {
	let mut seed = [0u8; 32];
	for (i, b) in seed.iter_mut().enumerate() { *b = i as u8; }
	SigningKey::<MlDsa44>::from_seed(&seed.into())
}

fn dnskey(zone: &str) -> DnsKey {
	DnsKey {
		name: Name::try_from(zone).unwrap(), flags: 257, protocol: 3, alg: 18,
		pubkey: key().verifying_key().to_bytes().to_vec(),
	}
}

/// RFC 4034 section 5.1.4, digest type 2.
fn ds_for(k: &DnsKey) -> DS {
	let mut h = Sha256::new();
	for label in k.name.as_str().trim_end_matches('.').split('.').filter(|l| !l.is_empty()) {
		h.update([label.len() as u8]);
		h.update(label.as_bytes());
	}
	h.update([0u8]);
	h.update(k.flags.to_be_bytes());
	h.update([k.protocol, k.alg]);
	h.update(&k.pubkey);
	DS { name: k.name.clone(), key_tag: k.key_tag(), alg: 18, digest_type: 2, digest: h.finalize().to_vec() }
}

/// Signs one RRset with the root-zone key. RFC 4034 section 3.1.8.1.
fn sign(rrs: &mut Vec<RR>, ty: u16, owner: &Name, key_tag: u16) -> RRSig {
	let ttl = 300u32;
	let mut sig = RRSig {
		name: owner.clone(), ty, alg: 18, labels: owner.labels(), orig_ttl: ttl,
		expiration: 2_000_000_000, inception: 1_700_000_000, key_tag,
		key_name: Name::try_from(".").unwrap(), signature: Vec::new(),
	};
	let mut data = Vec::new();
	data.extend(ty.to_be_bytes());
	data.push(18);
	data.push(sig.labels);
	data.extend(ttl.to_be_bytes());
	data.extend(sig.expiration.to_be_bytes());
	data.extend(sig.inception.to_be_bytes());
	data.extend(key_tag.to_be_bytes());
	data.push(0); // signer name "."
	rrs.sort();
	for rr in rrs.iter() {
		match rr {
			RR::Txt(r) => write_rr(r, ttl, &mut data),
			RR::DnsKey(r) => write_rr(r, ttl, &mut data),
			RR::NSec(r) => write_rr(r, ttl, &mut data),
			_ => unreachable!(),
		}
	}
	sig.signature = key().sign(&data).to_bytes().to_vec();
	sig
}

/// A proof that ends in the root zone: one TXT record signed directly by the
/// root key, with no delegation below it.
fn root_only_proof() -> (Vec<u8>, DS, Name) {
	let key = dnskey(".");
	let owner = Name::try_from("_browserid.example.com.").unwrap();
	let txt = Txt { name: owner.clone(), data: TxtBytes::new(b"v=browserid2; key=sha256:AAAA").unwrap() };
	let mut txts = vec![RR::Txt(txt.clone())];
	let txt_sig = sign(&mut txts, 16, &owner, key.key_tag());
	let mut keys = vec![RR::DnsKey(key.clone())];
	let key_sig = sign(&mut keys, 48, &key.name, key.key_tag());

	let mut proof = Vec::new();
	write_rr(&txt, 300, &mut proof);
	write_rr(&txt_sig, 300, &mut proof);
	write_rr(&key, 300, &mut proof);
	write_rr(&key_sig, 300, &mut proof);
	(proof, ds_for(&key), owner)
}

#[test]
fn draft_example_key_tag_and_ds() {
	// Section 6: example.com. IN DS 59829 18 2 812cb1a2...4bfa
	let key = dnskey("example.com.");
	assert_eq!(key.key_tag(), 59829);
	let ds = ds_for(&key);
	assert_eq!(&ds.digest[..4], &[0x81, 0x2c, 0xb1, 0xa2]);
	assert_eq!(&ds.digest[30..], &[0x4b, 0xfa]);
}

#[test]
fn root_only_proof_validates_against_its_anchor() {
	let (proof, anchor, owner) = root_only_proof();
	let rrs = parse_rr_stream(&proof).unwrap();
	let verified = verify_rr_stream_with_anchors(&rrs, &[anchor]).expect("valid proof");
	assert_eq!(verified.valid_from, 1_700_000_000);
	assert_eq!(verified.expires, 2_000_000_000);
	let found = verified.resolve_name(&owner);
	assert_eq!(found.len(), 1);
	assert!(matches!(found[0], RR::Txt(_)));
}

#[test]
fn root_only_proof_is_rejected_under_the_iana_root() {
	let (proof, _, _) = root_only_proof();
	let rrs = parse_rr_stream(&proof).unwrap();
	assert!(verify_rr_stream(&rrs).is_err());
}

#[test]
fn altered_record_is_rejected() {
	let (mut proof, anchor, _) = root_only_proof();
	let i = proof.windows(11).position(|w| w == b"v=browserid").unwrap();
	proof[i + 11] = b'9';
	let rrs = parse_rr_stream(&proof).unwrap();
	assert!(verify_rr_stream_with_anchors(&rrs, &[anchor]).is_err());
}

#[test]
fn altered_signature_is_rejected() {
	let (proof, anchor, _) = root_only_proof();
	let mut rrs = parse_rr_stream(&proof).unwrap();
	for rr in rrs.iter_mut() {
		if let RR::RRSig(sig) = rr { if sig.ty == 16 { sig.signature[100] ^= 1; } }
	}
	assert!(verify_rr_stream_with_anchors(&rrs, &[anchor]).is_err());
}

/// A signed "no data" answer from a root-only zone: an NSEC at the name
/// itself listing only RRSIG and NSEC.
fn denial_proof(types: &[u16]) -> (Vec<u8>, DS, Name) {
	let key = dnskey(".");
	let owner = Name::try_from("_browserid.example.com.").unwrap();
	let nsec = NSec {
		name: owner.clone(),
		next_name: b"\0._browserid.example.com.".to_vec(),
		types: NSecTypeMask::from_types(types),
	};
	let mut nsecs = vec![RR::NSec(nsec.clone())];
	let nsec_sig = sign(&mut nsecs, 47, &owner, key.key_tag());
	let mut keys = vec![RR::DnsKey(key.clone())];
	let key_sig = sign(&mut keys, 48, &key.name, key.key_tag());
	let mut proof = Vec::new();
	write_rr(&nsec, 300, &mut proof);
	write_rr(&nsec_sig, 300, &mut proof);
	write_rr(&key, 300, &mut proof);
	write_rr(&key_sig, 300, &mut proof);
	(proof, ds_for(&key), owner)
}

#[test]
fn nsec_no_data_denial() {
	let (proof, anchor, owner) = denial_proof(&[46, 47]);
	let rrs = parse_rr_stream(&proof).unwrap();
	let v = verify_rr_stream_with_anchors(&rrs, &[anchor.clone()]).expect("valid denial");
	assert!(v.nsec_proves_no_data(&owner, 16));
	// It says nothing about other names, and nothing about types it lists.
	assert!(!v.nsec_proves_no_data(&Name::try_from("_browserid.example.org.").unwrap(), 16));
	assert!(!v.nsec_proves_no_data(&owner, 47));
	assert!(v.resolve_name(&owner).iter().all(|rr| !matches!(rr, RR::Txt(_))));
	// Not valid under another anchor.
	assert!(verify_rr_stream(&rrs).is_err());

	// A positive answer is not a denial.
	let (proof, anchor, owner) = root_only_proof();
	let rrs = parse_rr_stream(&proof).unwrap();
	assert!(!verify_rr_stream_with_anchors(&rrs, &[anchor]).unwrap().nsec_proves_no_data(&owner, 16));
}

#[test]
fn nsec_that_lists_the_type_a_cname_or_a_delegation_is_not_a_denial() {
	for types in [&[16u16, 46, 47][..], &[5, 46, 47], &[2, 46, 47]] {
		let (proof, anchor, owner) = denial_proof(types);
		let rrs = parse_rr_stream(&proof).unwrap();
		let v = verify_rr_stream_with_anchors(&rrs, &[anchor]).expect("valid");
		assert!(!v.nsec_proves_no_data(&owner, 16), "{types:?}");
	}
}

#[test]
fn altered_denial_is_rejected() {
	let (mut proof, anchor, _) = denial_proof(&[46, 47]);
	let i = proof.windows(7).position(|w| w == b"example").unwrap();
	proof[i] = b'f';
	let rrs = parse_rr_stream(&proof).unwrap();
	assert!(verify_rr_stream_with_anchors(&rrs, &[anchor]).is_err());
}
