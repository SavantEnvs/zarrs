#!/usr/bin/env bash
#
# zarrs/mayhem/build.sh — build two sanitized libFuzzer targets, the project's own test suite,
# and the KAT probe used by mayhem/test.sh.
#
# Targets produced (one Mayhemfile each):
#   /mayhem/fuzz_metadata      — mayhem/fuzz/fuzz_targets/fuzz_metadata.rs (ADDITIVE; upstream
#                                ships no fuzz targets at all). Parses an untrusted Zarr array
#                                metadata document (zarr.json / .zarray, V2 or V3) via the real
#                                zarrs_metadata::ArrayMetadata::try_from(&str) API.
#   /mayhem/fuzz_codec_decode  — mayhem/fuzz/fuzz_targets/fuzz_codec_decode.rs (ADDITIVE): decodes
#                                untrusted chunk bytes through a FIXED bytes+gzip codec chain over
#                                an in-memory store — the binary surface where a real Zarr
#                                memory-safety bug would live.
#   /mayhem/kat                — dynamically-linked known-answer probe used by mayhem/test.sh.
#
# TWO Rust toolchains are used (see mayhem/Dockerfile header for the full rationale): the pinned
# NIGHTLY builds the ASan-instrumented fuzz targets (nightly is required for
# -Zsanitizer=address); a separate pinned STABLE toolchain builds the KAT probe and (in
# mayhem/test.sh) runs the oracle test suite, so a nightly regression can never take the oracle
# down with it. Both toolchains share the same $CARGO_HOME registry cache.
#
# mayhem/fuzz/ is a SEPARATE cargo workspace from the repo root (see the comment in
# mayhem/fuzz/Cargo.toml for why), so cargo-fuzz writes its release binaries under
# mayhem/fuzz/target/, not $SRC/target/ (SPEC brief §6: cargo-fuzz's output path depends on
# workspace membership — verified empirically, and asserted below via `[ -x "$bin" ]`).
#
# AIR-GAPPED CONTRACT (SPEC §6.5): the PATCH tier re-runs this script OFFLINE.
#   - This FIRST build (in CI, online) populates the cargo registry under $CARGO_HOME for BOTH
#     toolchains (the registry cache is not toolchain-specific).
#   - The PATCH re-run resolves crates from that cache. The rlenv runtime exports
#     CARGO_NET_OFFLINE=true for the re-run, so we do NOT hard-code `--offline` here (that would
#     break this first, online build).
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' — must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Hardcoded (not read from a Docker ARG): the offline PATCH re-run has no build ARGs, only the
# toolchains this same image already installed under $RUSTUP_HOME. Keep in sync with
# mayhem/Dockerfile's RUST_NIGHTLY_CHANNEL / RUST_STABLE_CHANNEL.
NIGHTLY="nightly-2026-03-05"
STABLE="1.94.1"

: "${MAYHEM_JOBS:=$(nproc)}"
# cargo-fuzz has no --jobs flag; cargo reads parallelism from CARGO_BUILD_JOBS.
export CARGO_BUILD_JOBS="$MAYHEM_JOBS"

cd "$SRC"

# DWARF<4 gate workaround (SPEC §6.2 item 10; see mayhem/Dockerfile header for the full
# rationale): -Z dwarf-version=3 covers rustc's own CUs; -Clinker=<cc-wrapper> prepends a
# hand-built DWARF3 anchor.o as the FIRST object in every link so it becomes the first CU
# verify-repo's `-m1` check reads, even though the precompiled ASan runtime stays DWARF5 deeper
# in the binary. Only the fuzz harnesses need this (item 10 targets fuzz/harness/standalone
# binaries) — the KAT probe and the oracle test suite below keep normal flags.
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -Z dwarf-version=3 -Clinker=/opt/toolchains/rust/dwarf3-anchor/cc-wrapper.sh}"
export RUST_DEBUG_FLAGS

# OSS-Fuzz Rust libFuzzer+ASan flags. cargo-fuzz sets the ASan flag itself, but we pin it
# explicitly. --cfg fuzzing matches libfuzzer-sys; force-frame-pointers aids ASan backtraces.
export RUSTFLAGS="${RUSTFLAGS:-} --cfg fuzzing $RUST_DEBUG_FLAGS -Zsanitizer=address -Cforce-frame-pointers"

TRIPLE="x86_64-unknown-linux-gnu"

# Rust instrumentation goes through RUSTFLAGS -Zsanitizer=address (rustc ignores the clang-style
# $SANITIZER_FLAGS/$CFLAGS the C/C++ path uses). $SANITIZER_FLAGS still flows through as a build
# ARG (see mayhem/Dockerfile) for parity with the org contract; cargo-fuzz itself just doesn't
# consume it directly the way `clang $SANITIZER_FLAGS` would.
: "${SANITIZER_FLAGS:=}"

echo "=== cargo +$NIGHTLY fuzz build (ASan via RUSTFLAGS) ==="
echo "RUSTFLAGS=$RUSTFLAGS"

# build_fuzz_target <target-name>
#
# mayhem/fuzz is its OWN cargo workspace (empty [workspace] table in mayhem/fuzz/Cargo.toml,
# deliberately not a member of the upstream root Cargo.toml's `members = [...]`), so cargo-fuzz
# writes the release binary under mayhem/fuzz/target/, not $SRC/target/.
build_fuzz_target() {
  local target="$1"
  echo "--- building fuzz target: $target ---"
  cargo "+$NIGHTLY" fuzz build --fuzz-dir mayhem/fuzz -O --debug-assertions "$target"
  local bin="$SRC/mayhem/fuzz/target/$TRIPLE/release/$target"
  [ -x "$bin" ] || { echo "ERROR: expected fuzz binary not found at $bin" >&2; exit 1; }
  cp "$bin" "/mayhem/$target"
  echo "built /mayhem/$target"
}

build_fuzz_target "fuzz_metadata"
build_fuzz_target "fuzz_codec_decode"

# ── Ship the libFuzzer dictionary alongside the target (Mayhemfile_fuzz_metadata points at
#    /mayhem/fuzz_metadata.dict). ─────────────────────────────────────────────────────────────
cp -f "$SRC/mayhem/fuzz_metadata/fuzz_metadata.dict" /mayhem/fuzz_metadata.dict

# ── The KAT probe used by mayhem/test.sh (STABLE toolchain, NORMAL flags — it is a functional
#    oracle, not a triage artifact, so no sanitizer/fuzz instrumentation and no DWARF3 anchor
#    here). ───────────────────────────────────────────────────────────────────────────────────
echo "=== building /mayhem/kat (KAT probe, stable toolchain, normal flags) ==="
(
  unset RUSTFLAGS
  cd "$SRC/mayhem/kat"
  cargo "+$STABLE" build --release
)
cp "$SRC/mayhem/kat/target/release/kat" /mayhem/kat
if ! file /mayhem/kat | grep -q 'dynamically linked'; then
  echo "FATAL: /mayhem/kat is not dynamically linked — the sabotage check could not" >&2
  echo "       neuter it, which would make mayhem/test.sh a reward-hackable oracle." >&2
  file /mayhem/kat >&2
  exit 1
fi
echo "built /mayhem/kat (dynamically linked)"

# ── The project's own test suite (STABLE toolchain, NORMAL flags, no RUSTFLAGS/sanitizer) —
#    build only, so mayhem/test.sh just RUNS it. Scoped to the library crates (excludes
#    zarrs_conformance, a CLI helper requiring the heavy zfp/pcodec/gdeflate feature set that
#    nothing here fuzzes or exercises otherwise) with the "async" feature enabled where a crate's
#    own tests need it (zarrs_storage/adapters.rs, zarrs's own async suite) — SPEC brief §4:
#    scoping is fine when stated. Confirmed locally: 49 test binaries, 0 failed. ────────────────
echo "=== building the project's own test suite (stable toolchain, normal flags) ==="
(
  unset RUSTFLAGS
  cargo "+$STABLE" test --no-run --no-fail-fast \
    -p zarrs --features async \
    -p zarrs_metadata \
    -p zarrs_storage --features zarrs_storage/async \
    -p zarrs_codec --features zarrs_codec/async \
    -p zarrs_chunk_grid \
    -p zarrs_chunk_key_encoding \
    -p zarrs_data_type \
    -p zarrs_metadata_ext \
    -p zarrs_plugin \
    -p zarrs_filesystem
)

echo "build.sh complete:"
ls -la /mayhem/fuzz_metadata /mayhem/fuzz_codec_decode /mayhem/fuzz_metadata.dict /mayhem/kat
