"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const SCANNER_PATH = path.join(__dirname, "scan-project.py");

function makeTempFixture(files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "security-remediation-scan-test-"));
  for (const [relPath, content] of Object.entries(files)) {
    const fullPath = path.join(dir, relPath);
    fs.mkdirSync(path.dirname(fullPath), { recursive: true });
    fs.writeFileSync(fullPath, content, "utf8");
  }
  return dir;
}

test("scan-project.py detects offline CVEs, IDOR in Server Actions, and SQL injection", () => {
  const dir = makeTempFixture({
    ".gitignore": ".env\nnode_modules\n",
    "package.json": JSON.stringify({
      name: "fixture-app",
      dependencies: {
        next: "14.2.0",
        ws: "8.17.0",
      },
    }),
    "package-lock.json": JSON.stringify({
      name: "fixture-app",
      lockfileVersion: 3,
      packages: {
        "node_modules/next": { version: "14.2.0" },
        "node_modules/ws": { version: "8.17.0" },
      },
    }),
    "src/actions/items.ts": [
      '"use server";',
      'import { db } from "@/lib/db";',
      "export async function deleteItem(id: string) {",
      "  const user = await getCurrentUser();",
      "  await db.delete(items).where(eq(items.id, id));",
      "}",
    ].join("\n"),
    "src/lib/sql.ts": [
      "export function runRaw(db: any, table: string) {",
      "  return db.execute(`SELECT * FROM ${table}`);",
      "}",
    ].join("\n"),
  });

  try {
    const stdout = execFileSync(
      "python3",
      [SCANNER_PATH, dir, "--no-osv", "--format", "json"],
      { encoding: "utf8" }
    );
    const report = JSON.parse(stdout);
    const vulns = report.dependency_audit.vulnerabilities;
    assert.ok(vulns.some((v) => v.package === "next" && v.via.includes("CVE-2025-29927")), "Should detect Next.js CVE-2025-29927");
    assert.ok(vulns.some((v) => v.package === "ws" && v.via.includes("CVE-2024-37890")), "Should detect ws CVE-2024-37890");

    const ruleIds = new Set(report.findings.map((f) => f.rule_id));
    assert.ok(ruleIds.has("SAST-IDOR-001"), "Should detect Server Action IDOR candidate");
    assert.ok(ruleIds.has("SAST-SQLI-001"), "Should detect raw SQL interpolation");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("scan-project.py ignores Docker Compose ${VAR:-default} expansions while catching literal DB credentials", () => {
  const dir = makeTempFixture({
    ".gitignore": ".env\n",
    "docker-compose.yml": [
      "services:",
      "  app:",
      "    environment:",
      '      DATABASE_URL: "postgresql://${POSTGRES_USER:-user}:${POSTGRES_PASSWORD:-pass}@db:5432/app"',
    ].join("\n"),
    "src/config.ts": 'export const DB = "postgresql://admin:SuperSecretProd99@prod.db.internal:5432/main";\n',
  });

  try {
    const stdout = execFileSync(
      "python3",
      [SCANNER_PATH, dir, "--no-osv", "--format", "json"],
      { encoding: "utf8" }
    );
    const report = JSON.parse(stdout);
    const secretFindings = report.findings.filter((f) => f.rule_id === "SEC-SECRET-002");
    assert.equal(secretFindings.length, 1);
    assert.equal(secretFindings[0].file, "src/config.ts");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("scan-project.py --emit-ledger generates a coverage ledger of entry points", () => {
  const dir = makeTempFixture({
    ".gitignore": ".env\n",
    "src/actions/accounts.ts": '"use server";\nexport async function updateAccount() {}\n',
    "src/app/api/webhook/route.ts": "export async function POST() {}\n",
  });
  const ledgerPath = path.join(dir, "ledger.json");

  try {
    execFileSync(
      "python3",
      [SCANNER_PATH, dir, "--no-osv", "--emit-ledger", ledgerPath],
      { encoding: "utf8" }
    );
    const ledger = JSON.parse(fs.readFileSync(ledgerPath, "utf8"));
    assert.equal(ledger.schema_version, "1.0-security-remediation-cf-hybrid");
    assert.equal(ledger.units.length, 2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("scan-project.py parses pnpm-lock.yaml with quoted scoped packages and detects @sentry/nextjs CVE", () => {
  const dir = makeTempFixture({
    ".gitignore": ".env\n",
    "pnpm-lock.yaml": [
      "lockfileVersion: '9.0'",
      "packages:",
      "  '@sentry/nextjs@10.38.0':",
      "    resolution: {integrity: sha512-mock}",
      "  'next@14.2.0':",
      "    resolution: {integrity: sha512-mock}",
    ].join("\n"),
  });

  try {
    const stdout = execFileSync(
      "python3",
      [SCANNER_PATH, dir, "--no-osv", "--format", "json"],
      { encoding: "utf8" }
    );
    const report = JSON.parse(stdout);
    const sentryVuln = report.dependency_audit.vulnerabilities.find(
      (v) => v.package === "@sentry/nextjs"
    );
    assert.ok(sentryVuln, "Expected @sentry/nextjs to be detected in quoted pnpm-lock.yaml");
    assert.match(sentryVuln.via, /CVE-2026-114139/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("scan-project.py traces dependency origin and detects inBundle bundled dependencies", () => {
  const dir = makeTempFixture({
    ".gitignore": ".env\n",
    "package.json": JSON.stringify({
      name: "fixture-app",
      devDependencies: {
        "@semantic-release/npm": "^13.0.0",
      },
    }),
    "package-lock.json": JSON.stringify({
      name: "fixture-app",
      lockfileVersion: 3,
      packages: {
        "": {
          devDependencies: {
            "@semantic-release/npm": "^13.0.0",
          },
        },
        "node_modules/@semantic-release/npm": {
          version: "13.0.0",
          dev: true,
          dependencies: {
            npm: "11.21.0",
          },
        },
        "node_modules/npm": {
          version: "11.21.0",
          dev: true,
        },
        "node_modules/npm/node_modules/undici": {
          version: "6.28.0",
          inBundle: true,
          dev: true,
        },
      },
    }),
  });

  try {
    const stdout = execFileSync(
      "python3",
      [SCANNER_PATH, dir, "--no-osv", "--format", "json"],
      { encoding: "utf8" }
    );
    const report = JSON.parse(stdout);
    const undiciVuln = report.dependency_audit.vulnerabilities.find(
      (v) => v.package === "undici"
    );
    assert.ok(undiciVuln, "Expected undici to be detected");
    assert.equal(undiciVuln.inBundle, true, "Expected inBundle to be true");
    assert.equal(undiciVuln.dep_type, "Bundled (inBundle)", "Expected dep_type to be Bundled (inBundle)");
    assert.match(
      undiciVuln.introduced_by,
      /npm/,
      "Expected introduced_by to indicate parent npm"
    );
    assert.match(
      undiciVuln.introduced_by,
      /@semantic-release\/npm/,
      "Expected introduced_by to trace via @semantic-release/npm"
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("scan-project.py detects Dockerfile corepack cache leakage (SEC-DOCKER-004), avoids double-reporting & false positives, and supports Dockerfile.* variants", () => {
  const dir = makeTempFixture({
    ".gitignore": ".env\n",
    ".dockerignore": ".env*\nnode_modules\n",
    // 1. Custom stage name with corepack cache leak -> SEC-DOCKER-004 only (no duplicate SEC-DOCKER-005)
    "apps/admin/Dockerfile.prod": `
FROM node:22.23.4-alpine AS common
RUN corepack enable && corepack prepare pnpm@9.0.0 --activate

FROM common AS runner
WORKDIR /app
USER node
CMD ["node", "server.js"]
`.trim(),
    // 2. Clean minimal base stage inherited by runner -> NEITHER SEC-DOCKER-004 nor SEC-DOCKER-005
    "apps/clean/Dockerfile": `
FROM node:22.23.4-alpine AS base
RUN apk add --no-cache libc6-compat tzdata

FROM base AS runner
WORKDIR /app
USER node
CMD ["node", "server.js"]
`.trim(),
    // 3. Build stage with cache cleanup inherited by runner -> SEC-DOCKER-005 only
    "apps/built/Dockerfile": `
FROM node:22.23.4-alpine AS builder
RUN corepack enable && corepack prepare pnpm@9.0.0 --activate && pnpm build && rm -rf /root/.cache

FROM builder AS runner
WORKDIR /app
USER node
CMD ["node", "server.js"]
`.trim(),
  });

  try {
    const stdout = execFileSync(
      "python3",
      [SCANNER_PATH, dir, "--no-osv", "--format", "json"],
      { encoding: "utf8" }
    );
    const report = JSON.parse(stdout);
    const adminFindings = report.findings.filter((f) => f.file === "apps/admin/Dockerfile.prod");
    const cleanFindings = report.findings.filter((f) => f.file === "apps/clean/Dockerfile");
    const builtFindings = report.findings.filter((f) => f.file === "apps/built/Dockerfile");

    assert.ok(adminFindings.some((f) => f.rule_id === "SEC-DOCKER-004"), "Expected SEC-DOCKER-004 on Dockerfile.prod with custom stage name");
    assert.ok(!adminFindings.some((f) => f.rule_id === "SEC-DOCKER-005"), "Should not double-report SEC-DOCKER-005 when SEC-DOCKER-004 fires");

    assert.equal(cleanFindings.length, 0, "Clean minimal base stage should produce zero false positives");

    assert.ok(!builtFindings.some((f) => f.rule_id === "SEC-DOCKER-004"), "Cleaned cache should not fire SEC-DOCKER-004");
    assert.ok(builtFindings.some((f) => f.rule_id === "SEC-DOCKER-005"), "Expected SEC-DOCKER-005 when runner inherits builder stage");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("scan-project.py parses Trivy JSON container scan findings correctly", () => {
  const trivySample = {
    Results: [
      {
        Target: "root/.cache/node/corepack/v1/pnpm/9.0.0/dist/node_modules/tar/package.json",
        Class: "lang-pkgs",
        Type: "node-pkg",
        Vulnerabilities: [
          {
            VulnerabilityID: "CVE-2026-59873",
            PkgName: "tar",
            InstalledVersion: "6.2.1",
            FixedVersion: "7.5.19",
            Severity: "CRITICAL",
            Title: "tar: node-tar: Denial of Service via crafted gzip bomb",
          },
          {
            VulnerabilityID: "CVE-2026-00001",
            PkgName: "busybox",
            InstalledVersion: "1.36.0",
            FixedVersion: "1.36.1",
            Severity: "LOW",
            Title: "Minor low-severity OS issue",
          },
        ],
      },
    ],
  };

  const pyCode = `
import json, sys, importlib.util
from pathlib import Path
scanner_path = Path("${SCANNER_PATH}").resolve()
spec = importlib.util.spec_from_file_location("scan_project", scanner_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

sample = json.loads('''${JSON.stringify(trivySample)}''')
findings = mod.parse_trivy_json(sample, allowed_severities={"HIGH", "CRITICAL"})
print(json.dumps(findings))
`;

  const stdout = execFileSync(
    "python3",
    ["-c", pyCode],
    { encoding: "utf8" }
  );
  const findings = JSON.parse(stdout);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].rule_id, "TRIVY-CVE-2026-59873");
  assert.equal(findings[0].severity, "CRITICAL");
  assert.match(findings[0].file, /corepack/);
  assert.match(findings[0].title, /tar@6.2.1/);
});
