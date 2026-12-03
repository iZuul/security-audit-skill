---
name: security-all
description: Run unified 360° security review combining DevSecOps baseline scanning (OSV.dev CVEs, leaked secrets, SAST) and Cloudflare 6-phase adversarial audit into a single consolidated master report (SECURITY-ALL-REPORT.md). Triggered via /security-all or when the user asks for a complete or all-in-one security audit.
---

# Unified Security Review (`security-all`)

Orchestrate both `security-remediation` (DevSecOps baseline + auto-fix) and `security-audit` (Cloudflare 6-phase adversarial hunting) to produce a single, comprehensive `SECURITY-ALL-REPORT.md`.

## Execution Workflow

### 1. Phase 1: Deterministic DevSecOps Baseline (with Trivy)
Run the scanner to discover all locked package CVEs, git commit leaks, SAST/Dockerfile leads, and Trivy filesystem/misconfig findings:
```bash
python3 <skill-dir>/../security-remediation/scan-project.py . --trivy --format markdown -o ./DEVSECOPS-BASELINE.md
```

- **Local Container Image Scan**: If the user supplies a local container image tag (e.g. `/security-all localhost/specva-admin:sec-verify`), run with `--image <image-tag>` instead of only `--trivy` (never trigger `docker build` automatically).
- **Opt-out (`--no-trivy`)**: If the user passes `--no-trivy` (or asks to skip Trivy / run without Trivy), omit `--trivy` and run:
  ```bash
  python3 <skill-dir>/../security-remediation/scan-project.py . --format markdown -o ./DEVSECOPS-BASELINE.md
  ```

### 2. Phase 2: Adversarial Verification & Hunting
Using the methodology from `../security-audit/HUNTING.md` and domain companions:
- Verify if any discovered CVEs or SAST findings violate real trust boundaries and are reachable by external actors.
- Run adversarial verifiers to challenge and disprove candidate findings.
- Check architecture, session handling, tenant isolation, and client-side boundaries.

### 3. Phase 3: Consolidated Master Report Generation
Derive and write `SECURITY-ALL-REPORT.md` at the project root strictly adhering to [../../standards/REPORT-STANDARDIZATION.md](../../standards/REPORT-STANDARDIZATION.md):

- **Header**: Standard document metadata, technology stack, audit standard, audit date, execution scope, and overall posture (`ASSESSED (Action Required)` or `HARDENED & VERIFIED`).
- **Executive Summary & Risk Matrix**: Standard GFM pipe table (no ASCII-art boxes) with threat categories: Supply Chain, Broken Access Control / IDOR, Auth & Sessions, Network/SSRF, Injection, Secrets & Git, and Container/CI, including Remediated counts and Status.
- **Section 1: Supply Chain & Dependency CVEs**: Standard GFM table (`Severity | Package | Locked Version | Dependency Type | Introduced By / Parent | Advisory / CVE ID | Reachability Assessment & Exploitability | Patched Version | Remediation Status`).
- **Section 2: Secret, Environment & Git History Hygiene**: Subsections A (Git history last 50 commits), B (Environment files & `.gitignore`), C (Container & runtime leaks).
- **Section 3: Verified Source Code & Architectural Vulnerabilities**: Standard finding cards using `[SEC-*]` rule IDs with File & Location links, Trust Boundary, Vulnerability snippet, Exploitation & Impact, Surgical Fix, Verification, and Remediation Status. **Never** place provably safe patterns (compile-time constants like `constant.TABLE_*`, parameterized query builders with bound args, test mocks/fixtures, PEM header string constants) into Section 3.
- **Section 4: Triaged False Positives**: Structured GFM table (`Rule ID | File & Location | Context / Triggered Pattern | Triage Verdict (Why It Is Safe)`). Record only genuinely ambiguous leads that required manual code-flow verification — do not bloat this table with provably safe constant/test-mock patterns already filtered by the scanner.
- **Section 5: Actionable Remediation Roadmap**: Prioritized fixes (Priority 1: Dependencies, Priority 2: Source code, Priority 3: Infrastructure) with a verification & regression checklist.
