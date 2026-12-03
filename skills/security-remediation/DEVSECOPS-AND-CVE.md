# DevSecOps, CVE, and Automated Baseline Scanning

Use this companion during **Phase 1 (Reconnaissance)** and **Phase 2 (Coverage-led hunting)** or in **DevSecOps & Auto-Fix mode (`/security-remediation`)** to run deterministic baseline checks for live CVEs, leaked secrets, infrastructure misconfigurations, and static source patterns before or alongside agent-led hunting.

## Overview

`scan-project.py` is a zero-dependency Python 3 scanner bundled in this skill directory. It provides five automated capabilities that complement LLM source hunting:

1. **Live OSV.dev Batch CVE Lookup + Runtime CVE/EOL Audit + Offline Floor**:
   - Parses multi-ecosystem lockfiles and manifests: JavaScript/TS (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `package.json`), Python (`requirements.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `pyproject.toml`), Go (`go.mod`), PHP (`composer.lock`, `composer.json`), Ruby (`Gemfile.lock`), Rust (`Cargo.lock`), Java (`pom.xml`), and Elixir (`mix.lock`).
   - Queries `https://api.osv.dev/v1/querybatch` in batches and hydrates vulnerability details from `https://api.osv.dev/v1/vulns/<id>` (`CVE-*`, `GHSA-*`, `GO-*`, `PYSEC-*`, `RUSTSEC-*`, `EEF-*`, severity, and patched version `Fix: >=...`).
   - **Runtime CVE & EOL Scanning**: Detects pinned and cycle-scoped runtimes for **Node.js, Go, Python, PHP, Ruby, and Java** across `Dockerfile`/`Dockerfile.*`, `.nvmrc`, `.node-version`, `package.json`, `go.mod`, `.go-version`, `.python-version`, `runtime.txt`, `Pipfile`, `pyproject.toml`, `.php-version`, `composer.json`, `.ruby-version`, `Gemfile`, `Gemfile.lock`, `.java-version`, `.sdkmanrc`, `pom.xml`, and `.tool-versions`. Checks exact runtime pins against live feeds (`nodejs/security-wg`, `OSV.dev Go/stdlib`, `endoflife.date`) and checks active/floating tags for End-of-Life (`*-EOL`).
   - Falls back automatically to embedded offline package and runtime CVE/EOL tables when running with `--no-osv` or in an air-gapped sandbox.
2. **Secret, `.env`, & Git History Hygiene**:
   - Detects tracked `.env` files (via `git ls-files`), missing `.gitignore` entries, hardcoded private keys with actual key material (`SEC-SECRET-001` — ignores bare PEM header constants), database URLs with literal credentials (`SEC-SECRET-002`), cloud/SaaS API tokens (`SEC-SECRET-003`), and hardcoded auth secrets (`SEC-SECRET-004`).
   - Supports `--git-history` to inspect recent commits (`git log -p -n 50`) for secrets that were committed and later deleted.
3. **High-Signal Context-Aware SAST & Next.js Server Action IDOR Heuristics**:
   - **SQL Injection (`SAST-SQLI-001`, `SAST-SQLI-002`, `SAST-SQLI-003`)**:
     - `SAST-SQLI-001`: Flags raw JS/TS template interpolation in `.query()` / `.execute()` / `sql.raw()` / `$queryRawUnsafe`.
     - `SAST-SQLI-002`: Context-aware SQL string concatenation analyzer. Inspects operands and enclosing function/package scope so provably safe patterns — compile-time table constants (`constant.TABLE_*`, file/package `const` strings), static column slices, `strings.Join(placeholders, ...)`, parameterized `whereBuilder` / `(where, args)` returns, log/error messages, and `_test.go` / unit test mocks — are **not** flagged, while untrusted variable concatenation is caught.
     - `SAST-SQLI-003`: Flags unsafe SQL format-string / interpolation sinks (`fmt.Sprintf` in Go with `%s`/`%v`/`%q` on unvalidated values, and Python f-string / `.format()` / `%` SQL formatting), while ignoring parameterized `%d`/`%f` pagination or validated identifier/constant builders.
   - Flags unverified session cookie `.split(".")[0]` parsing (`SEC-AUTH-001`), leaked password reset URLs in API responses (`SEC-AUTH-002`), raw DOM XSS sinks (`SAST-XSS-001`), dynamic code execution (`SAST-EVAL-001`), SSRF (`SAST-SSRF-001`), path traversal (`SAST-PATH-001`), weak crypto (`SAST-CRYPTO-001`), and `"use server"` actions that execute `.update()` / `.delete()` without workspace/tenant authorization (`SAST-IDOR-001` / `SAST-IDOR-002`).
   - **Test & Mock Exclusion**: Test, spec, mock, and fixture files (`*_test.go`, `*.test.*`, `*.spec.*`, `test_*.py`, `__tests__/`, etc.) skip SAST rules by default to prevent sqlmock/fixture noise; pass `--include-tests` to include them.
4. **Container, CI/CD, & Next.js Config Auditing**:
   - Inspects the **final runtime stage** of `Dockerfile` / `Dockerfile.*` for non-root `USER` (resolving `ENV`/`ARG` variables like `USER ${SERVICE_NAME}` — `SEC-DOCKER-003`), multi-stage corepack/tooling cache leakage (`SEC-DOCKER-004`/`005`), `.dockerignore` (`.env` / `.git` exclusions — `SEC-DOCKER-001`/`002`), GitHub Actions `.github/workflows/*.yml` (`${{ github.event.* }}` script injection in `run:` blocks — `SEC-CI-001`), and `next.config.ts` (`ignoreBuildErrors: true`).
5. **Coverage Ledger & Findings Contract Helpers**:
   - `--emit-ledger <path>` generates an initial `coverage-ledger.json` skeleton from discovered API routes, Server Actions, auth modules, and database adapters.
   - `--validate-findings <path>` provides a Python fallback validator when Node.js is unavailable.

---

## CLI Usage

Run `scan-project.py` from the target repository root:

```bash
# Standard Markdown report (Live OSV.dev CVE + Secrets + SAST/IDOR + Infra)
python3 <skill-dir>/scan-project.py <target-dir> --format markdown

# Save Markdown report directly to a file
python3 <skill-dir>/scan-project.py <target-dir> --format markdown -o <output-dir>/DEVSECOPS-SCAN.md

# JSON output for programmatic consumption
python3 <skill-dir>/scan-project.py <target-dir> --format json
```

### Specialized Flags

| Flag | Purpose |
|------|---------|
| `--staged` | Scan only staged Git files (`git diff --cached`) in `< 1s` for pre-commit checks |
| `--git-history` | Scan the last 50 Git commits (`git log -p -n 50`) for leaked credentials/tokens |
| `--fix-cve` | Automatically add or update `"overrides"` in `package.json` with minimum patched versions (`>=...`) from OSV.dev |
| `--no-osv` | Skip live OSV.dev API calls and use only the offline CVE table (for strict air-gapped environments) |
| `--include-tests` | Also run SAST rules on test, mock, and fixture files (skipped by default to eliminate mock/fixture noise) |
| `--emit-ledger <file>` | Write an initial `coverage-ledger.json` inventory of entry points |
| `--validate-findings <file>` | Validate `findings.json` structure and required fields |
| `-o, --output <file>` | Write scanner output directly to a file |

---

## Mapping Scanner Output into the Audit Workflow

Scanner results are **leads and deterministic dependency facts**, not a substitute for source verification:

1. **Code & SAST Rules (`SEC-AUTH-*`, `SEC-IDOR-*`, `SEC-SQL-*`, `SEC-XSS-*`, `SEC-RCE-*`)**:
   - Feed every code match into **Phase 2 (Coverage-led hunting)** and **Phase 3 (Candidate validation)**.
   - Verify whether upstream middleware, framework defaults, or caller constraints neutralize the sink before promoting to `confirmed`.
   - For example, `SEC-IDOR-001` flags `"use server"` files containing `.update()` / `.delete()` without a workspace check in the same file; a hunter must inspect each exported function in that file to trace which specific actions lack tenant/workspace verification.
2. **Dependency CVEs (`CVE-*`, `GHSA-*`, `OSV-*`)**:
   - Check whether the vulnerable package is a production runtime dependency or a build/dev-only dependency, and whether the vulnerable API surface is reachable in the target.
   - Include the complete OSV.dev CVE table in the report's dependency appendix or remediation plan.
3. **Secret & Git Hygiene Findings (`SEC-SECRET-*`, `SEC-ENV-*`, `SEC-GIT-*`)**:
   - Verify whether matched strings are live/default credentials or benign test placeholders (`example`, `changeme`, `${VAR:-default}` variable expansions).
   - Never copy raw secret values into retained report artifacts; redact the middle characters when citing evidence.
