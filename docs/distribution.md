# Distribution candidate

The candidate is private and not yet released. Proposed license: Apache-2.0;
explicit approval is required before publication. No external Rust crates.
This does not mean the executable has no runtime libraries: the normal GNU
Linux Rust toolchain links system libraries. No static or universal Linux
compatibility claim is made.

The dependency-free version-4 Cargo.lock is staged from the manifest; Cargo
must accept it with `--locked --offline` in the native validation. No previously
validated Rust source or test has been modified. CI uses hosted Ubuntu 22.04
and 24.04 runners; the kernel and hard stack limit must satisfy the documented
profile. Unsupported environments fail rather than silently skip the campaign.

Build with `cargo build --locked --offline --release`, or run
`bash scripts/package.sh` on a supported Linux x86-64 host with GNU tar and gzip.
The archive includes the binary, proposed license text, documentation and
historical evidence with its scripts. Archive metadata is normalized; this is
not a guarantee of bit-identical compiler output. The script refuses an
existing dist directory. CI checks the checksum, extracts the actual binary,
compares it byte-for-byte with the build output, and runs all 74 differential
cases and four unknown-chain controls against that extracted binary. The
report and the exact archive are retained as artifacts. These are repeat
functional checks, not proof of universal correctness.

Before a public release: approve the license, finalize package version, run CI
on the final commit, inspect package and log evidence, then distribute the
exact validated archive. No repository publication or release is performed by
these scripts.
