# Pinned CI tool versions (security review R27-L6). Sourced by ci.sh and fuzz-smoke.sh.
# Bump only in a reviewed commit.
RUST_TOOLCHAIN="1.100.1"          # also rust-toolchain.toml
CARGO_DENY_VERSION="0.22.3"
CARGO_AUDIT_VERSION="0.23.0"
CARGO_FUZZ_VERSION="0.13.2"
# Fuzzing needs nightly for -Zsanitizer; pin the date when CI runs it remotely.
FUZZ_NIGHTLY="${FUZZ_NIGHTLY:-nightly}"
