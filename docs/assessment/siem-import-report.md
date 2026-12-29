# SIEM import verification report

Issue: AEGIS-002. Date: 2026-12-28. Environment: Windows 11, Git 2.45.1, Docker 29.10.1. Origin and exclusions are in [PROVENANCE.md](../../PROVENANCE.md).

## Result

The import is faithful: all 447 retained files are identical to the source in content and mode. **No imported code, script or application test was executed**, so nothing here shows that the application builds or works in AEGIS.

## Method

Files were read as raw Git objects from the pinned commit, never from the working directory. They were written to AEGIS without line-ending filters, with their original modes. `git archive` and PowerShell pipelines were avoided because they can change bytes. The import was rehearsed in a disposable clone first.

## Checks

| Check | Result |
|---|---|
| Source commit and tree match the identifiers; full `git fsck` of the source | Pass |
| The manifest alone rebuilds the source tree ID | Pass |
| Content, read back from the import commit | 447 of 447 identical |
| File modes, including two executable scripts | 447 of 447 identical |
| Import commit changes only paths listed in the manifest | Pass |
| Retained files hidden by `.gitignore` | None |
| Line endings on a Windows checkout | LF for `.sh` and `.sql`, CRLF for `.ps1` |
| Altered byte, altered mode, missing file, extra file, incomplete manifest | All 5 detected |
| Rollback before commit, and by reverting the commits, in a disposable clone | Original tree restored, including `.env.example` |
| Active GitHub workflow or Dependabot configuration at the repository root | None |
| `SOAR_MAX_MODE` in `.env.example` | `dry-run` |
| `Cargo.toml` files and `deny.toml` | Unchanged |
| SIEM repository working copy | Unchanged |

## Secret scan

Gitleaks 8.30.1, pinned by digest, offline, with redacted output. Rename detection was disabled so that renamed files are scanned.

| Scope | Findings |
|---|---|
| SIEM `main` history, 113 commits, including merge differences | 6, for 3 distinct cases |
| Imported content | 2 |

All were reviewed by hand and are false positives:

| Case | In the snapshot | Reason |
|---|---|---|
| `scripts/check_phase4.ps1` | Yes | Public ID of a Sigma rule |
| `scripts/check_phase6.ps1` | Yes | Deliberately invalid token used to test rejection |
| `docker-compose.yml`, old commit | No | Reference to an environment variable |

The three entries of the SIEM's `.gitleaksignore` are justified but name SIEM commits, so they were not reused. The new `.gitleaksignore` lists only the two findings above, by exact file, rule and line.

One early scan of an archive stream processed 0 bytes and proved nothing. It was repeated as text and found the known false positives, which confirms that the scan works.

## Data and licenses

- OTRF extracts: origin, license and field values verified, see [PROVENANCE.md](../../PROVENANCE.md#public-laboratory-test-data).
- Personal data: pattern search only, nothing found. The benchmark file `env.json` describes the owner's hardware, without identifiers.
- MITRE, Sigma and OTRF obligations: see [THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md).
- Prompt-injection text is present on purpose in `ai/siem_ai/assist_eval.py`, `ai/tests/`, `scripts/check_assistant.ps1` and `scripts/check_search.ps1`. Treat it as data.

## Approved exception

The Definition of Done requires existing SIEM tests to pass. On 2026-12-28 the owner approved deferring application tests to AEGIS-003. Not run: Rust, Python, Vector, promtool, Compose validation, `cargo deny` and image builds. The `check_*.ps1` scripts were not run either; AEGIS-004 replaces them.

**Closed by AEGIS-003:** these checks were run on 2026-12-28, see the [baseline report](ci-baseline-report.md).

## Known limitations

- The archived CI cannot be enabled as is: its `kubernetes` job needs excluded files.
- Comments in 10 imported files cite `docs/...` paths that are now under `docs/legacy/siem/docs/`. `siemctl coverage` examples still suggest `../docs/COVERAGE.md`.
- `benchmarks/results/2026-12-20-f1f3e8f/REPORT.md` links to `docs/BENCHMARKS.md`, now archived. `scripts/run_bench.ps1` writes the same link in new reports.
- Known issues of the SIEM are imported too, including the Pillow advisory and findings S1 to S8 of the [assessment](siem-assessment.md).
- Imported code comments, messages and archived documents are in French.
- A clean secret scan or pattern search does not prove that nothing sensitive exists.
- Pull request branches of the SIEM that were not in the local clone were not scanned. They were not imported.

## Repeat the check

From Git Bash at the repository root. Rebuild the source tree ID in a temporary SHA-256 repository:

```bash
t=$(mktemp -d) && git init -q --object-format=sha256 "$t"
tail -n +2 docs/assessment/siem-import-manifest.tsv |
  awk -F'\t' '{print $3" "$5"\t"$1}' | git -C "$t" update-index --index-info
git -C "$t" write-tree --missing-ok
# expected: 1b547a2a43257ec32289a8dc6210733d8617fee70c5dfba9efafd056dc19fd30
```

Compare the content of the import commit with the manifest. No output means that every file is identical:

```bash
awk -F'\t' 'NR>1 && $7!="excluded" {print $6, $2}' docs/assessment/siem-import-manifest.tsv |
  xargs -P 8 -n 2 sh -c '[ "$(git cat-file blob "129df1a:$2" | sha256sum | cut -c1-64)" = "$1" ] || echo "DIFFERENT $2"' _
```

## Rollback

Before merge, abandon the branch. After merge, revert the documentation commits (newest first), then the import and line-ending commits, without rewriting history. This restores the previous `.env.example` and removes only the files added by the import. Merge with a merge commit, not a squash: the provenance documents and `.gitleaksignore` cite the import commit, now `129df1a` ([history rewrite](../../PROVENANCE.md#history-rewrite)).
