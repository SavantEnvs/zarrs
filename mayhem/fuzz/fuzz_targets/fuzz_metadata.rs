#![no_main]

// Parse an UNTRUSTED Zarr array-metadata document (a `zarr.json` / `.zarray` the format allows
// either V2 or V3 -- `ArrayMetadata` is an untagged enum over both) via the real public API of
// `zarrs_metadata`. Text input, cheap per-run, and the widest surface: every zarr.json a store
// ever hands to zarrs goes through exactly this parser first.
use libfuzzer_sys::fuzz_target;
use zarrs_metadata::ArrayMetadata;

// A metadata document is a small JSON object in practice (a handful of fields); cap the input so
// a pathological huge document can't dominate a run (SPEC/brief 6b: bound the harness, not just
// hope the parser is fast).
const MAX_LEN: usize = 1 << 16;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_LEN {
        return;
    }
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let _ = ArrayMetadata::try_from(s);
});
