#!/usr/bin/env bash
#
# zarrs/mayhem/test.sh — RUN the project's own cargo test suite AND a known-answer probe, and
# emit a CTRF summary. exit 0 iff nothing failed.
#
# PATCH-grade oracle (SPEC §6.3). Two parts, and the SECOND is the load-bearing one:
#
#  1) The crate's own genuine known-answer suite (built by build.sh on the STABLE toolchain,
#     normal flags): zarrs_metadata's V2/V3 (de)serialisation tests, zarrs's array/codec round
#     trips, storage-adapter tests, etc — several hundred `#[test]`s asserting exact values, not
#     just "did it exit 0".
#
#  2) The KAT probe /mayhem/kat — SPEC §6.3 forbids relying on `cargo test` ALONE as the oracle
#     (its test binaries are ordinary dynamically-linked binaries here, but `cargo test`'s own
#     harness re-links/re-discovers tests in a way that isn't a stable, independently-verifiable
#     target for the shim across toolchain versions). /mayhem/kat is a small, purpose-built,
#     dynamically-linked probe (build.sh asserts `file` reports "dynamically linked", failing the
#     build otherwise) that:
#       - builds a FIXED array + FIXED bytes/gzip codec chain, serialises its metadata, and
#         RE-PARSES that JSON through the exact `ArrayMetadata::try_from(&str)` API
#         fuzz_metadata fuzzes, printing the parsed dtype/chunk-shape/codec-name fields;
#       - writes a FIXED byte pattern into the array's one chunk, decodes it back through the
#         real codec-chain decode path fuzz_codec_decode fuzzes, asserts the round-tripped bytes
#         are byte-for-byte identical to the input (panics otherwise), and prints an FNV-1a
#         digest plus the exact gzip-encoded length actually stored.
#     A neutered binary (verify-repo's LD_PRELOAD sabotage shim `_exit(0)`s it before any of this
#     runs) prints nothing, so every `grep -qxF` below fails — and a patch that stubs a parsing or
#     decode function without literally no-op'ing the whole binary still fails the assert_eq!
#     panics inside.
#
# This script only RUNS things; mayhem/build.sh did the building.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Keep in sync with mayhem/build.sh — the STABLE toolchain that built the test suite + KAT probe.
STABLE="1.94.1"

export RUSTUP_HOME="${RUSTUP_HOME:-/opt/toolchains/rust/rustup}"
export CARGO_HOME="${CARGO_HOME:-/opt/toolchains/rust/cargo}"
export PATH="$CARGO_HOME/bin:$PATH"
: "${SRC:=/mayhem}"
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

PASSED=0; FAILED=0; SKIPPED=0

# ── 1) the project's own cargo test suite (see build.sh for the exact package/feature scoping) ──
if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo not available — cannot run the test suite" >&2
  emit_ctrf "cargo-test+kat" 0 1 0; exit 2
fi

echo "=== running: cargo +$STABLE test (scoped packages; see build.sh) ==="
OUT="$SRC/mayhem-build-test.log"
mkdir -p "$(dirname "$OUT")"
cargo "+$STABLE" test --no-fail-fast \
  -p zarrs --features async \
  -p zarrs_metadata \
  -p zarrs_storage --features zarrs_storage/async \
  -p zarrs_codec --features zarrs_codec/async \
  -p zarrs_chunk_grid \
  -p zarrs_chunk_key_encoding \
  -p zarrs_data_type \
  -p zarrs_metadata_ext \
  -p zarrs_plugin \
  -p zarrs_filesystem \
  > "$OUT" 2>&1; rc=$?
tail -80 "$OUT" || true

# Every `test result: ok/FAILED. P passed; F failed; I ignored; ...` line (one per test binary +
# doctest run) reports real counts; sum them.
while read -r p f i; do
  PASSED=$(( PASSED + p )); FAILED=$(( FAILED + f )); SKIPPED=$(( SKIPPED + i ))
done < <(grep -E '^test result:' "$OUT" | sed -E 's/^test result: [a-zA-Z]+\. ([0-9]+) passed; ([0-9]+) failed; ([0-9]+) ignored;.*/\1 \2 \3/')

if [ "$(( PASSED + FAILED + SKIPPED ))" -eq 0 ]; then
  echo "FAIL: no 'test result:' lines parsed — the suite did not run (cargo exit $rc)" >&2
  emit_ctrf "cargo-test+kat" 0 1 0; exit 1
fi
# A non-zero cargo exit with zero counted failures means a build/harness error: stay honest.
if [ "$rc" -ne 0 ] && [ "$FAILED" -eq 0 ]; then FAILED=$(( FAILED + 1 )); fi

# ── 2) the KAT probe (sabotage-detecting; see header) ────────────────────────────────────────
# UNCONDITIONAL by design: a missing binary is a FAILURE, never a skip. A `[ -x ... ]` guard here
# is how a probe silently stops running and the oracle quietly degrades.
echo "=== KAT probe: /mayhem/kat (dynamically linked; asserts parsed/decoded VALUES) ==="
KAT_OUT="$(/mayhem/kat 2>&1)"; kat_rc=$?
echo "$KAT_OUT"

# Expected values, computed once (offline, by hand / verified against the probe's own fixed
# construction — see mayhem/kat/src/main.rs):
#   metadata: shape=[24], chunk_shape=[24], dtype=uint8, codecs=[bytes, gzip(level 5)]
#   codec round trip: fixed_input = bytes 0..24 (as u8), gzip level 5 -> 44 encoded bytes
#   FNV-1a 64 digest of the roundtripped (== original) bytes = 4d6366cf7d8aa54d
kat_expect() {
  local label="$1" line="$2"
  if printf '%s\n' "$KAT_OUT" | grep -qxF "$line"; then
    echo "KAT PASS: $label"
    PASSED=$(( PASSED + 1 ))
  else
    echo "KAT FAIL: $label — expected exact line: $line" >&2
    FAILED=$(( FAILED + 1 ))
  fi
}

if [ "$kat_rc" -ne 0 ]; then
  echo "KAT FAIL: /mayhem/kat exited $kat_rc (neutered, missing, or parser/codec broken)" >&2
  FAILED=$(( FAILED + 1 ))
fi
kat_expect "metadata: parsed data_type"               'KAT_METADATA_DATA_TYPE=uint8'
kat_expect "metadata: parsed chunk_grid chunk_shape"   'KAT_METADATA_CHUNK_SHAPE=[24]'
kat_expect "metadata: parsed codec chain names"        'KAT_METADATA_CODECS=bytes,gzip'
kat_expect "codec chain: gzip-encoded chunk length"    'KAT_CODEC_ENCODED_LEN=44'
kat_expect "codec chain: round-trip digest (FNV-1a64)" 'KAT_CODEC_ROUNDTRIP_FNV1A64=4d6366cf7d8aa54d'

emit_ctrf "cargo-test+kat" "$PASSED" "$FAILED" "$SKIPPED"
