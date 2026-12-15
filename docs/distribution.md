# Distribution

Version 0.1.0 is licensed under Apache-2.0. No external Rust crates.
This does not mean the executable has no runtime libraries: the normal GNU
Linux Rust toolchain links system libraries. No static or universal Linux
compatibility claim is made.

The dependency-free Cargo.lock is checked with `--locked --offline`. CI uses hosted Ubuntu 22.04
and 24.04 runners; the kernel and hard stack limit must satisfy the documented
profile. Unsupported environments fail rather than silently skip the campaign.

Build with `cargo build --locked --offline --release`, or run
`bash scripts/package.sh` on a supported Linux x86-64 host with GNU tar and gzip.
The archive includes the binary, license text, documentation and
historical evidence with its scripts. Archive metadata is normalized; this is
not a guarantee of bit-identical compiler output. The script refuses an
existing dist directory. CI checks the checksum, extracts the actual binary,
compares it byte-for-byte with the build output, and runs all 74 differential
cases and four unknown-chain controls against that extracted binary. The
report and the exact archive are retained as artifacts. These are repeat
functional checks, not proof of universal correctness.

For each release, run CI on the final commit, inspect package and log evidence,
then distribute the exact validated archive. Verify the downloaded archive
with `sha256sum -c SHA256SUMS` from its download directory before extracting.
The scripts do not publish releases or change repository visibility.
