//! zarrs-mayhem-kat -- the known-answer probe used by mayhem/test.sh.
//!
//! Why this exists (SPEC 6.3 / the anti-reward-hacking oracle): `cargo test` alone is NOT an
//! acceptable oracle here (a statically-linked -- or otherwise hard-to-neuter -- test binary
//! would survive the sabotage shim proving nothing). This probe is a small, purpose-built,
//! DYNAMICALLY linked binary (build.sh asserts `file` reports "dynamically linked") that:
//!
//!  1. Builds a FIXED array (shape [24], chunk [24], dtype uint8) with the SAME fixed codec
//!     chain the fuzz_codec_decode target fuzzes (bytes -> gzip level 5), serialises its
//!     metadata to JSON via the real `zarrs` API, and re-parses that JSON through the exact
//!     function `fuzz_metadata` fuzzes (`zarrs_metadata::ArrayMetadata::try_from(&str)`),
//!     printing the parsed dtype/chunk-shape/codec-name fields.
//!  2. Writes a FIXED byte pattern into the array's one chunk, reads it back through the real
//!     codec-chain decode path, asserts the round-tripped bytes are byte-for-byte identical to
//!     the input (panics otherwise), and prints an FNV-1a digest of the result plus the exact
//!     gzip-encoded length actually stored -- both computed once, offline, by hand.
//!
//! A neutered binary (the verify-repo LD_PRELOAD sabotage shim `_exit(0)`s it before any of this
//! runs) prints nothing, so every `grep -qxF` in test.sh fails; a patch that stubs out a parsing
//! or decode function without literally no-op'ing the whole binary still fails the assert_eq!
//! panics inside.
use std::sync::Arc;

use zarrs::array::codec::{BytesCodec, GzipCodec};
use zarrs::array::data_type;
use zarrs::array::ArrayBuilder;
use zarrs::storage::store::MemoryStore;
use zarrs::storage::ReadableStorageTraits;
use zarrs_metadata::ArrayMetadata;

/// Fixed chunk length (elements == bytes; dtype is `uint8`).
const CHUNK_LEN: u64 = 24;

/// FNV-1a 64-bit, hand-rolled (no extra dependency) -- deterministic digest of the round-tripped
/// bytes.
fn fnv1a64(data: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    for &byte in data {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

fn main() {
    let store = Arc::new(MemoryStore::new());
    let array = ArrayBuilder::new(vec![CHUNK_LEN], vec![CHUNK_LEN], data_type::uint8(), 0u8)
        .array_to_bytes_codec(Arc::new(BytesCodec::new(None)))
        .bytes_to_bytes_codecs(vec![Arc::new(
            GzipCodec::new(5).expect("KAT: fixed compression level 5 is always valid"),
        )])
        .build(store.clone(), "/a")
        .expect("KAT: fixed array configuration is always valid");

    // ── 1) metadata round-trip through the SAME parser fuzz_metadata fuzzes ────────────────────
    let metadata_json = array.metadata().to_string_pretty();
    let reparsed =
        ArrayMetadata::try_from(metadata_json.as_str()).expect("KAT: failed to re-parse own metadata JSON");
    let ArrayMetadata::V3(meta) = reparsed else {
        panic!("KAT: expected V3 metadata, got V2");
    };
    let chunk_shape: serde_json::Value = meta
        .chunk_grid
        .to_typed_configuration()
        .expect("KAT: failed to decode chunk_grid configuration");
    let codec_names: Vec<&str> = meta.codecs.iter().map(zarrs_metadata::v3::MetadataV3::name).collect();

    println!("KAT_METADATA_DATA_TYPE={}", meta.data_type.name());
    println!(
        "KAT_METADATA_CHUNK_SHAPE={}",
        chunk_shape["chunk_shape"]
    );
    println!("KAT_METADATA_CODECS={}", codec_names.join(","));

    // ── 2) codec-chain round-trip through the SAME decode path fuzz_codec_decode fuzzes ────────
    let fixed_input: Vec<u8> = (0..CHUNK_LEN as u8).collect();
    array
        .store_chunk(&[0], fixed_input.clone())
        .expect("KAT: failed to store fixed chunk");

    let key = array.chunk_key(&[0]);
    let encoded = store
        .get(&key)
        .expect("KAT: storage error reading back the encoded chunk")
        .expect("KAT: encoded chunk missing from store");

    let decoded: Vec<u8> = array
        .retrieve_chunk(&[0])
        .expect("KAT: failed to decode the chunk it just encoded");
    assert_eq!(
        decoded, fixed_input,
        "KAT: round-tripped bytes do not match the fixed input"
    );

    let digest = fnv1a64(&decoded);
    println!("KAT_CODEC_ENCODED_LEN={}", encoded.len());
    println!("KAT_CODEC_ROUNDTRIP_FNV1A64={digest:016x}");
}
