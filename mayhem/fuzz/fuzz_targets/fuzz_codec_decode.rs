#![no_main]

// Decode UNTRUSTED chunk bytes through a FIXED codec chain (bytes -> gzip), the binary surface
// where a Zarr implementation's real memory-safety bugs live: the encoder side only ever sees
// data it just produced, but a chunk on disk is exactly as trustworthy as any other file the
// program reads, so the DECODE path must survive an arbitrary byte string standing in for it.
//
// The array shape/chunk-shape/dtype/codec-chain are all FIXED by the harness -- only the raw
// chunk bytes are fuzzer-controlled -- so this exercises `GzipCodec::decode` (bytes-to-bytes)
// feeding `BytesCodec::decode` (array-to-bytes: endianness/size validation +
// `convert_from_bytes_slice`, real transmute-based unsafe code in zarrs itself), all via a
// NO-FILESYSTEM in-memory store (SPEC 6.2 item 13 -- Mayhem mounts the image read-only).
use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use zarrs::array::codec::{BytesCodec, GzipCodec};
use zarrs::array::data_type;
use zarrs::array::{Array, ArrayBuilder};
use zarrs::storage::store::MemoryStore;
use zarrs::storage::{Bytes, WritableStorageTraits};

/// Chunk length in elements == bytes (dtype is `uint8`), so `BytesRepresentation` is a small,
/// fixed size -- this is the harness's OWN bound on the codec chain's declared decoded size
/// (SPEC 6b): a malicious/malformed encoded chunk can only ever decode against this fixed target
/// size, not an attacker-chosen one.
const CHUNK_LEN: u64 = 64;

/// Cap the raw encoded input too: a single-stream `gzip`/DEFLATE decompression bomb is bounded by
/// DEFLATE's own ~1000:1 worst-case ratio (and libFuzzer's own -rss_limit_mb / OOM detection
/// catches any real blow-up as a crash, not a hang), but keeping the fuzzer-controlled input
/// itself small keeps each run cheap.
const MAX_LEN: usize = 1 << 16;

fn build_array() -> (Arc<MemoryStore>, Array<MemoryStore>) {
    let store = Arc::new(MemoryStore::new());
    let array = ArrayBuilder::new(
        vec![CHUNK_LEN],
        vec![CHUNK_LEN],
        data_type::uint8(),
        0u8,
    )
    .array_to_bytes_codec(Arc::new(BytesCodec::new(None)))
    .bytes_to_bytes_codecs(vec![Arc::new(
        GzipCodec::new(5).expect("fixed compression level 5 is always valid"),
    )])
    .build(store.clone(), "/a")
    .expect("fixed array configuration is always valid");
    (store, array)
}

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_LEN {
        return;
    }
    let (store, array) = build_array();
    let key = array.chunk_key(&[0]);
    if store.set(&key, Bytes::copy_from_slice(data)).is_err() {
        return;
    }
    // Decode the fuzzer's raw bytes as if they were a real (possibly corrupt) stored chunk.
    let _ = array.retrieve_chunk::<Vec<u8>>(&[0]);
});
