# Processing classes after the refactor

The refactor moves existing processing responsibilities into classes. It preserves the HTTP endpoints, JSON report structure, SQLite schema, request limits, authentication and verification rules.

| Class | File | Responsibility |
| --- | --- | --- |
| `InputParser` | `verification.py` | Validates single-package input and reads lockfile/project context. |
| `Collector` | `verification.py` | Shared HTTP transport, conditional cache requests, concurrency and rate-limit handling. |
| `PackagistCollector` | `verification.py` | Collects and expands the selected Packagist version record. |
| `GitHubCollector` | `verification.py` | Resolves supported tags, annotated tags and development branches. |
| `EvidenceNormalizer` | `records.py` | Interprets repository identities and recognised distribution URLs and compares their components. |
| `VerificationEngine` | `verification.py` | Coordinates metadata investigation and verifies supported artifact evidence. |
| `ResultClassifier` | `review.py` | Classifies reference comparisons, file evidence labels and report coverage. |
| `ScanService` | `verification.py` | Runs targets in batches of four for dashboard and CLI. |

The dashboard uses `ScanService.batches()` to stream progress. The CLI uses `ScanService.run()` to collect the same ordered results. Source collectors share the existing `Collector` transport, so cache and rate-limit state remain shared across a scan.

## Compatibility

`LockfileParser` remains an alias for `InputParser`. Existing `verify()`, `classify()`, normalisation functions and `summarize()` forward to the relevant service. `app.proof_for` remains an alias for `VerificationEngine.verify_artifact`. These entry points preserve existing tests and integrations.

Saved evidence and findings remain JSON-compatible dictionaries. The paper's domain diagram can describe those concepts, but it should not claim that dedicated `Evidence` and `Finding` Python classes already exist. The concrete methods also differ from the original conceptual UML method names. `Collector` is a concrete shared transport, rather than an abstract class.

## Current behaviour

- No automatic private-package detection or new private-prefix setting was added.
- Rule 1.1 qualifies commit comparisons by repository identity. Normalised GitHub names are used for same-name observations; when multiple names are involved, available numeric GitHub IDs distinguish renames/redirects from different repositories. Missing identity does not establish a match. A fork relationship is contextual information, not repository identity or approval.
- Rule 1.3 resolves verification conditions in `expectations.py` before searching for attestations. `checksums.py` records the applicable reference and its source. `ResultClassifier.summarize()` aggregates every saved check for the dashboard and exports. See [verification rules](RULES.md).
- Report exports and database formats are unchanged.

## Validation

## Reference classification (rule 1.1)

Each reference pair includes its repositories, commits, identity basis, classification kind and reason. Different repositories produce `Different repository`, not a stable-release conflict, even when commit text matches. Within one repository, supported release selections produce `Match` or `Conflict` (`stable_release_mismatch`); development selections produce `Match` or `Branch differs`. Missing repository or commit evidence produces `Unable to compare`. A same-repository conflict remains visible even when other pairs involve forks. Repository identity lookup failures remain explicit coverage gaps.

The dashboard, JSON/Markdown/PDF reports and CLI/SARIF retain the comparison context. Numeric identity lookups are conditional on multiple recorded repository names. Historical reports are not silently reclassified; run a new scan to use rule 1.1. The classifications do not establish historical tag movement, malicious intent, code safety or team approval.

Run the deterministic context and regression tests with `python -B -m unittest discover -s Composight -v`. Context tests include controlled remote responses and an unmodified saved Grav lockfile with controlled observations; they are not live incident detection or user acceptance results.

The pre-refactor and refactored implementations produced identical complete results in twelve deterministic comparisons: seven metadata scenarios, three malformed-input cases, and two checks using a previously collected genuine PHPStan bundle (matching and modified file).

Regression tests also exercise the streaming scan route, saved results, shared scan service, concurrent history updates, evidence wording and signature/provenance handling. Run them from the workspace with:

```powershell
# Run regressions against temporary databases and controlled public responses.
.\.composight-env\Scripts\python.exe -m unittest discover -s Composight -v
```
