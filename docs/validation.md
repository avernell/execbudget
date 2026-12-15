# Validation evidence

BUILD-005 native CLI campaign: Arch Linux 7.3.8-arch1-1, x86-64, 4096-byte pages,
seed 505027. The submitted terminal reported 26 Rust test functions passing,
including the 377-vector reference test and opt-in live checks. The raw JSON
is retained byte-for-byte in `reference/build005-native-results.json`.
Historical binary SHA-256:
`c9806bc454e018946b082e493799e06f8e053badf2d82bac649ec8612b165214`.

| Native cases | Matches |
| --- | ---: |
| Random configurations | 24/24 |
| Exact peak boundaries | 36/36 |
| Individual strings | 8/8 |
| Pointer-heavy vectors | 6/6 |
| Total | 74/74 |

46 successful target exits, 28 observed E2BIG errors (errno 7), no unexpected
outcomes. All 13 fields of each CLI report match the reference dictionary.
All 36 boundary cases match: 12 at +1 byte headroom, 12 at zero, 12 at -1.
Four additional CLI-only controls match (two Unknown and two OverBudget with
an independently known oversized environment string). They are not native
syscall observations. The audit script recomputes the reference from raw input
lengths, checks recorded native outcomes and verifies the stored summary.
Chain resolution match flags are recorded by the campaign; the audit does not
re-run resolution or establish executable provenance independently.

The earlier reference-only campaign on Linux 6.18.64 also matched all 74
observations, using the same seed. This is a repeat across two environments,
not 148 independent random cases. The 377 Rust/Python fixtures are conformance
checks, not 377 independent native experiments. No population accuracy,
performance superiority, or compatibility outside the tested profile is claimed.
No released binary has yet been built from this candidate.
