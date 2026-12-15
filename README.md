# ExecBudget

[**Avernell Labs**](https://github.com/avernell) · LAB-003 · [Release v0.1.0](https://github.com/avernell/execbudget/releases/tag/v0.1.0)


Diagnose Linux `E2BIG` argument and environment budget limits before a launch.
A dependency-free Rust library with a length-only command-line interface.

**Version 0.1.0.** Native Linux x86-64, 4 KiB pages,
modern 6.x/7.x kernels, ordinary ELF and supported absolute shebang chains.

## Quick start

```sh
cargo build --offline --release
printf 'argv0 4\nenv-mode explicit\narg 0 100000\n' | target/release/execbudget --path /bin/true
```

Input describes the full intended argument vector and environment. Lengths
exclude terminating NUL; environment entry lengths include the name and `=`
when present. `argv0 none` denotes an entirely empty vector. `arg LENGTH COUNT`
and `env LENGTH COUNT` group equal lengths without allocating the actual strings.
The CLI does not count its inherited environment or execute the target.
Its observed soft stack limit must match the modeled launch context.

## Library

```rust
use execbudget::{predict, Chain, Group, Input};
let tail = [Group { bytes: 0, count: 100_000 }];
let report = predict(Input {
    stack_bytes: Some(8 * 1024 * 1024),
    path_bytes: 9,
    argv0_bytes: Some(4),
    tail: &tail,
    env: &[],
    chain: Chain::Resolved(&[]), // caller has established the chain
}).unwrap();
assert_eq!(report.peak_bytes, 900_023);
```

The core has no OS queries. The separate `profile` and `resolve` adapters
observe the local profile and executable headers. `None` stack means explicitly
unlimited, not unknown. `Chain::Unknown` preserves uncertainty.

## Scope and limits

- `WithinBudget` means modeled limits are respected, not guaranteed launch.
- `OverBudget` means a modeled constraint is violated, not a guaranteed errno
  or errno ordering. Positive aggregate headroom can coexist with an oversized
  individual string.
- `Unknown` means a necessary observation is unavailable or unsupported.
- The CLI accepts explicit paths only, not PATH search or shell fallback.
  It uses trusted, stable local files; header inspection is not a sandbox,
  executable loader validation, or protection against races.
- Foreign ELF, relative shebang interpreters, more than four rewrites,
  `binfmt_misc`, `execveat`, and runtime interpreter re-execution are outside
  scope. Kernel version gating is not proof of exact kernel configuration.
- No environment or argument contents are required; reports contain lengths,
  counts and enum values. This is not anonymization of arbitrary input.

CLI exit codes: 0 within modeled budget, 2 over budget, 3 unknown,
64 invalid input, 74 I/O error. Input is bounded to 1 MiB and 8192 groups.

## Validation

```sh
EXECBUDGET_TEST_LIVE_PROFILE=1 cargo test --offline
cargo build --offline --release
python3 -m unittest discover -s reference
python3 reference/audit_build005.py
python3 reference/cli_campaign.py /tmp/execbudget-new-report.json --binary target/release/execbudget
```

Use a new report filename. The native differential campaign needs Python 3.10+,
C compiler, executable /tmp and a hard stack limit of at least 32 MiB or unlimited.
It changes stack limits only in test children and uses synthetic input.
See [validation](docs/validation.md) for the evidence and its limits.
[Development history](docs/history.md) is archival and includes superseded status.

Licensed under [Apache-2.0](LICENSE). See [distribution](docs/distribution.md) for packaging and verification.
