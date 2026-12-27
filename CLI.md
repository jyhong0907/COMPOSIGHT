# Command-line scans

Run these commands from `C:\Users\User\Documents\ChatGPT\HJY`. The CLI uses the same metadata and file verification code as the dashboard. It updates the SQLite public-response cache but does not add CLI scans to dashboard history.

```powershell
# Scan the project's selected dependencies and save a JSON report.
.\.composight-env\Scripts\python.exe Composight/cli.py --lock path/to/composer.lock --manifest path/to/composer.json --output report.json

# Emit SARIF for a pipeline or compatible code review system.
.\.composight-env\Scripts\python.exe Composight/cli.py --lock path/to/composer.lock --format sarif --output report.sarif

# Also download supported archives and check their available provenance.
.\.composight-env\Scripts\python.exe Composight/cli.py --lock path/to/composer.lock --check-files --output report.json

# Run the regression checks against an isolated temporary database.
.\.composight-env\Scripts\python.exe -m unittest discover -s Composight -v
```

`--manifest` is optional. `--no-dev` excludes development dependencies. Without `--output`, the report is written to stdout.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Requested checks completed without a reported difference. This does not establish that code is safe. |
| 1 | Checks found a reference, repository, distribution metadata or file verification difference. Investigate the report; a difference is not automatically an attack. |
| 2 | Invalid input, an operational failure, skipped entries or incomplete required evidence. This takes precedence over code 1 when both apply. |

With `--check-files`, a file without verified supported provenance leaves the result incomplete (code 2). Absence of provenance does not establish that the file is malicious. Without that option, missing file evidence does not make the metadata-only scan incomplete.

SARIF includes differences and coverage gaps, with the lockfile location, package and observed values. SARIF's `executionSuccessful` is false for incomplete scans; pipeline configuration must also check the process exit code. Uploading SARIF alone may not fail a pipeline.

## GitHub authentication

Set `GITHUB_TOKEN` in the process environment before starting either `cli.py` or `run.py`. In CI, use the platform's secret/environment mechanism. The application reads it at startup and sends it only to HTTPS `api.github.com` requests. It is not written to scan reports or the database. The dashboard's token setting can replace or clear it for that server process.

Use public read access appropriate to the endpoints being queried. A token increases the available API quota; it does not guarantee every lookup succeeds or grant access to every repository.

## Coverage and limits

Automatic downloads remain limited to recognised GitHub archive endpoints and the existing 500 MB file limit. Attestation discovery and verification retain their existing supported locations and formats. The CLI does not introduce universal attestation discovery, GitLab support or malware detection.

`dist.shasum` comparisons are labelled **metadata only**. Matching two recorded checksums is separate from hashing downloaded bytes and verifying them against a trusted reference.

The optional genuine-bundle regression uses the previously collected PHPStan files in `tmp/fyp-validation`; it is skipped if those local fixtures are absent. Other regression tests use controlled responses, not live services.
