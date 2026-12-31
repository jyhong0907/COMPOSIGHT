# COMPOSIGHT rules 1.3

These are internal application rules, not a security certification. Current agreement cannot prove historical agreement or absence of malicious code.

|Rule|Inputs and conditions|Output and example|Test coverage|
|---|---|---|---|
|R1 Repository identity|Normalized GitHub URLs; numeric repository IDs when distinct names require lookup. Fork identity remains distinct.|Same ID after rename: same repository. Fork with different ID: Different repository.|test_reference_context|
|R2 Stable release|Same repository, exact release selection, complete commits.|Same commit: Match. Different commits: Conflict; cause unknown.|test_reference_context|
|R3 Development reference|Same repository and supported development version.|Different current commits: Branch differs, with observation times.|test_reference_context|
|R4 Distribution repository|Supported archive URL repository against source/registry repository.|Different destination: Different. Unsupported URL: unable.|test_distribution_rules; test_reference_context|
|R5 URL revision|API zipball/tarball and github.com archive refs/tags, refs/heads, or complete commit URLs. Exact selector resolved; annotated tags peeled up to six objects.|Resolved URL commit compared within same repository. Ambiguous tag/branch: unavailable with reason. Full URL commit is recorded, existence not queried.|test_distribution_rules|
|R6 Distribution reference|URL resolved commit, source.reference and dist.reference, within comparable repository context.|Match, Different, or Unable to compare. Raw original values retained.|test_distribution_rules; test_reference_context|
|R7 Availability|Missing fields, unsupported URLs, absent records, access failures, timeout and rate limit.|Preserve reason and coverage. A partial Match does not imply full coverage.|test_reference_context|

## Demonstration

Use samples/original.lock and samples/modified.lock for basic comparisons. evaluation/controlled contains source_repository, source_commit, clone_spelling, archive_repository, archive_selector, dist_commit, github_tag_changed, github_timeout and all_records_changed_together scenarios. These are controlled cases, not forensic reproductions of real incidents. The unit tests additionally demonstrate repository rename IDs, fork context, development differences, exact download tag resolution and ambiguous selectors.

## Detection boundary

If the lockfile, registry and current GitHub tag all agree on newly substituted code, current comparison can return Match. Establishing historical substitution needs a trusted previous snapshot or other historical evidence. A repository difference or commit conflict alone does not establish malicious intent.

## Reports

New selector resolution observations store the exact query URL, observation time, resolved commit and annotated-tag chain. Dashboard and exported review findings derive from these saved observations; exports must not query current tags to reinterpret old scans. Old reports lacking selector resolutions retain unavailable coverage.

## File evidence in 1.3

The policy in `expectations.py` is fixed before searching for signed evidence. An explicit repository takes precedence, followed by a supported lockfile source and Packagist source. PHPStan has a specific fallback for its build repository when the Packagist support link matches. Other support links and archive repositories are search hints. They cannot become trusted just by returning a signed statement.

For that repository the check uses an explicit commit, a full source reference from the same repository, or a GitHub reference resolved for the selected version. GitHub Actions repository and issuer checks are the default. An exact signer and issuer replace that identity policy together. The expected workflow identity is redacted and a fingerprint is saved to prevent retries silently dropping the restriction. The signed evidence itself may identify the workflow.

For a signed statement, the verifier checks signature and signer policy together, the selected SHA-256 subject, supported statement and build profile, source repository and exact resolved commit. Steps without a result are marked Not evaluated. A direct signature alone supplies no build statement. An accepted policy is relative to its recorded inputs. It cannot establish team approval or code safety.

A manual SHA-256 takes precedence. Otherwise the app checks supported publisher endpoints, GitHub asset digests and checksum attachments for matching release files. A conflicting set of values is left unresolved. A generated archive may have no named checksum. A signed subject comparison is tracked separately from a standalone reference hash.

## Reading the results

- Home summarises the latest scan. Commit and download counts include completed comparisons with differences. A package can be in both the verified provenance and review counts for different files or checks.
- A file count uses unique SHA-256 values within each package. The selector retains every check. An earlier failed or incomplete lookup remains visible even after a later success. Listing a ZIP alone creates no verified result. Checking a member also saves its parent hash if needed.
- Review counts cover differences, failed checks and lookup errors. Incomplete coverage also includes missing evidence and exclusions. The two groups can overlap. A missing optional checksum is not automatically a failure.
- Old scans retain the original saved verification verdicts. Reopen a file and run a new check to apply the new identity policy. The app cannot reconstruct missing historical conditions.
- Run `test_evidence_review.py` with the regression suite. Network responses use controlled fixtures. The PHPStan test uses the saved real bundle and PHAR in `../tmp/fyp-validation` when present.
