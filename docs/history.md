# ExecBudget EXP-008 — Rust reference port

Uncompiled research candidate. This package ports the frozen EXP-007 Python
model to a dependency-free Rust library. It makes no OS queries and handles
lengths only. It is restricted to modern native Linux x86-64 with 4 KiB pages,
and valid, externally resolved shebang chains. `None` for the stack means
explicitly unlimited; `Chain::Unknown` indicates unavailable chain information.
A budget verdict is not a guarantee of launch success or errno precedence.

The original Python model SHA-256 is
`d45b41776ff8eaa6afc441a6fbb823d2c8fc616f13bb406b68f6c67fc4134d8a`.
The local reference corpus contains 121 native scenarios from EXP-007.
An external non-root Arch Linux run of the same campaign reported 121/121
matches, 69 E2BIG and 52 successful launches, with 9/9 Python unit tests.
Only the external aggregate terminal summary was supplied, not its raw JSON.
The two campaigns reuse the same seed, so they are not independent datasets.

## Validate

    cargo test --offline

No dependencies, no installation or root privileges. The tests contain 377
fixtures: 121 from the local kernel campaign and 256 synthetic inputs from a
separate fixed seed, with all 13 output fields checked against the Python
reference. There are also explicit invalid-input, unknown-chain and large-value
tests. The synthetic inputs are cross-language conformance tests, not actual
kernel experiments. Arithmetic is checked in u128/i128; unrepresentable
results return an explicit overflow error. This differs from Python's unbounded
integer semantics outside the representable domain.

Regenerate fixtures with `python3 reference/generate_vectors.py`; the generator
requires Python 3.10+. The Rust toolchain was unavailable when this package was
assembled. The Python reference passed its 9 unit tests and repeated fixture
generation produced byte-identical outputs. No Rust test result is claimed yet.

Not a release. No CLI, shebang parser, environment reader, or architecture
probe has been implemented. The library's caller must supply the correct profile
and validated chain; unknown or unsupported conditions should not be silently
classified as successful execution.

## BUILD-002 — isolated adapters

The EXP-008 Rust reference port compiled successfully on Arch Linux: all four
Rust test functions passed, including the 377-vector conformity test. The new
profile and header modules do not change the accounting function. They have
seven additional Rust test functions, not yet compiled in the research
container. Run `EXECBUDGET_TEST_LIVE_PROFILE=1 cargo test --offline -j2` on a
supported Linux host to include the live profile check.

The profile adapter observes soft RLIMIT_STACK via `/proc/self/limits`,
AT_PAGESZ via native 64-bit auxiliary vector, and kernel release. It intentionally
admits only 6.x/7.x native Linux x86-64, 4 KiB pages; that gate is not proof of
kernel configuration or absence of vendor patches. Limits can change after
observation. Auxv data other than page size is discarded and never reported.

The pure header adapter recognizes a conservative subset of shebangs and native
ELF candidates. It counts bytes, not Unicode characters, and keeps the optional
interpreter argument as one string. Relative interpreters, CR/NUL in shebangs,
ambiguous truncation and foreign ELF are unknown. A recognized ELF header is
not an executable validation. No filesystem resolution or execution is done.
Binfmt_misc, execveat, shell fallback, and user-space re-execution by interpreters
(such as env) are outside scope. No claim of end-to-end launch prediction yet.

## BUILD-003 — bounded executable-chain resolution

`resolve::resolve(&Path)` observes up to five local file headers, following
symlinks without canonicalizing the spelling of the path passed to execve.
It records only the lengths of interpreter and optional argument strings in a
resolved chain. The caller supplies the initial path byte length to `predict`.
A missing, malformed, unsupported or cyclic chain yields a structured reason
and an observed rewrite count; `Resolution::chain()` returns `Chain::Unknown`
for every incomplete observation. Initial aggregate/string violations can
still be detected by the unchanged core with an unknown chain.

This resolver accepts explicit paths only (no PATH search or shell fallback).
It checks for regular files and some execute mode bits, reads at most 256 bytes
per file, and compares metadata across open/read. It follows at most four
shebang rewrites. These checks are not permission validation, an ELF loader
validator or TOCTOU protection. Files may change after observation. Use only
trusted, stable local paths; remote filesystems or special-file substitution
can still block or have other effects. `binfmt_misc`, other architectures,
execveat and runtime interpreter re-execution remain outside the model.
The profile observation is a separate prerequisite for interpreting results.

Five deterministic resolver tests use an injected header reader; three further
integration tests cover local file/symlink behavior, nonregular files, and an
opt-in live native ELF check. The original four Rust test functions passed on
Arch Linux in EXP-008. BUILD-002/003 add fifteen Rust test functions which are
not yet compiled; the nine Python reference tests passed in BUILD-003. The
accounting function and previous fixtures remain unchanged. Validate with:

    EXECBUDGET_TEST_LIVE_PROFILE=1 cargo test --offline -j2 -- --nocapture

No dependency download or root privileges required. The live checks assume a
supported native profile and /bin/true is an ordinary native ELF executable.

## BUILD-004 — length-only command-line interface

BUILD-003 passed all 19 Rust test functions on native Arch Linux with live
checks enabled (377 reference fixtures included). The detected stack was
8 MiB, page size 4096. The four new parser tests and three CLI integration
functions in BUILD-004 are not yet compiled. The accounting and adapter
modules remain byte-identical to BUILD-003.

Example (after `cargo build --offline`):

    printf 'argv0 4\nenv-mode explicit\narg 0 100000\n' | target/debug/execbudget --path /bin/true

This describes argv0 of four bytes plus 100000 empty arguments and a completely
empty intended environment. Lengths exclude NUL, and an environment entry
length includes its name and equals sign when present. Use `argv0 none` only
for an entirely empty argument vector. `env-mode explicit` is mandatory: supply
all intended environment entries, including inherited values if applicable;
no actual environment is measured. The CLI observes its own stack limit, so
use it only to model a target with that same soft limit. It never executes the
target. It accepts an exact path, not a shell command or PATH lookup. It accepts
at most 1 MiB ASCII on stdin and 8192 groups; grouped counts need no expansion.
Reports use key=value text; paths and input content are never echoed. Exit 0
means within the modeled budget, 2 over budget, 3 unknown, 64 invalid input,
74 I/O failure. Even exit 0 is not a guarantee that execve succeeds. An
oversized individual string or initial aggregate can still be reported when
the executable chain is unknown; this is not a guarantee of errno precedence.
No raw secrets need to be passed to the CLI. No shell fallback, runtime
interpreter exec, foreign architecture or unsupported kernel is modeled.

## BUILD-005 — native CLI differential campaign

No changes to any Rust source or existing Rust test. New seed 505027: 74
synthetic execve attempts (24 randomized, 36 exact peak boundaries, 8
single-string limits, 6 pointer-heavy cases). The reference-only run on a
Linux 6.18.64 x86-64 host with 4 KiB pages matched all 74 observed outcomes:
46 success, 28 E2BIG, no unexpected return. Raw evidence is in
`reference/build005-reference-results.json`. This run does not test Rust.

Run from this directory on a supported host with a hard stack limit of at
least 32 MiB or unlimited and an executable /tmp:

    EXECBUDGET_TEST_LIVE_PROFILE=1 cargo test --offline -j2
    cargo build --offline --release -j2
    python3 reference/cli_campaign.py /path/to/new-report.json --binary target/release/execbudget

The same synthetic lengths and stack limits are given to the CLI and the
native C probe; only the probe executes /bin/true or temporary scripts
leading to it. Both receive an empty inherited environment. Stack limits
are changed only in children. CLI output is compared field by field with
the frozen Python model, and the verdict independently with the real syscall
outcome. A resolved chain is required on every native case; four additional
CLI-only controls verify unknown chains with and without a known size
violation. These four controls are not syscall predictions. No actual
argument content, environment content, or personal paths are recorded in
results; the kernel release, binary hash, synthetic lengths, and outcomes
are recorded. A mismatch or an unexpected result fails the campaign. The
reference-only mode is a harness verification, not CLI validation. No Rust
compiler is available in the BUILD-005 preparation environment.
