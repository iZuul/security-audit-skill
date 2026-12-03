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

test("scan-project.py ignores safe SQL constants/parameterized builders/tests and supports --include-tests", () => {
  const dir = makeTempFixture({
    ".gitignore": ".env\n",
    "repository/mysql/block_va.go": [
      "package mysql",
      "const forUpdateClause = \"\\nFOR UPDATE\"",
      "const tempCallbackTable = \"temp_callback\"",
      "const getAllTempCallbackQuery = \"SELECT id FROM \" + tempCallbackTable",
      "var partnerCols = []string{\"partner_service_id\", \"host_sftp\"}",
      "func GetFirstBlockedVAByVA(ctx context.Context) error {",
      '  query := "SELECT id, partner_service_id, va FROM " + constant.TABLE_VA_BLOCKED + " ORDER BY datetime_created ASC LIMIT 1;"',
      "  return db.QueryRowContext(ctx, query).Scan()",
      "}",
      "func LockRow(ctx context.Context, id string) error {",
      '  _, err := db.QueryContext(ctx, "SELECT id FROM flows WHERE id = $1" + forUpdateClause, id)',
      "  return err",
      "}",
      "func DynamicCols(ctx context.Context, ids []string) error {",
      "  var placeholders []string",
      "  var args []any",
      "  for i, id := range ids {",
      "    args = append(args, id)",
      '    placeholders = append(placeholders, fmt.Sprintf("$%d", i+1))',
      "  }",
      '  q := "SELECT " + strings.Join(partnerCols, ", ") + " FROM " + constant.CollPartner + " WHERE id IN (" + strings.Join(placeholders, ", ") + ")"',
      "  _, err := db.QueryContext(ctx, q, args...)",
      "  return err",
      "}",
      "func SafeBuilder(ctx context.Context, name string) error {",
      "  whereClause, args := buildWhere(name)",
      '  countQuery := "SELECT COUNT(*) FROM " + constant.CollLogAuditTrail + whereClause',
      "  var b whereBuilder",
      '  b.add("name = ?", name)',
      '  q2 := "SELECT COUNT(*) FROM " + constant.CollPartner + b.clause()',
      '  limitClause := fmt.Sprintf(" OFFSET %d", 10)',
      '  q3 := "SELECT id FROM " + constant.CollPartner + limitClause',
      "  _, _ = db.QueryRowContext(ctx, countQuery, args...), db.QueryRowContext(ctx, q2, b.args...)",
      "  _, err := db.QueryContext(ctx, q3)",
      "  return err",
      "}",
      "func SafeStaticUpdate(ctx context.Context, roleID string, id string) error {",
      '  query := ""',
      "  var queryValues []any",
      '  query += "role_id=?,"',
      "  queryValues = append(queryValues, roleID)",
      "  query = query[:len(query)-1]",
      '  query = "UPDATE user SET " + query',
      '  query += " WHERE user_id=?"',
      "  queryValues = append(queryValues, id)",
      "  _, err := db.ExecContext(ctx, query, queryValues...)",
      "  return err",
      "}",
      "func LogError(err error) {",
      '  exception.Log.Errorln("Failed Update data biller : " + err.Error())',
      "}",
    ].join("\n"),
    "repository/mysql/block_va_test.go": [
      "package mysql",
      "func TestSQLMock(name string) {",
      '  q := "SELECT * FROM users WHERE name = \'" + name + "\'"',
      "  _ = q",
      "}",
    ].join("\n"),
    "app/safe_queries.py": [
      "def get_user(cursor, uid):",
      '    cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))',
    ].join("\n"),
  });

  try {
    const stdout = execFileSync(
      "python3",
      [SCANNER_PATH, dir, "--no-osv", "--format", "json"],
      { encoding: "utf8" }
    );
    const report = JSON.parse(stdout);
    const sqli = report.findings.filter((f) => f.rule_id.startsWith("SAST-SQLI-"));
    assert.equal(sqli.length, 0, `Expected 0 SQLi findings for safe patterns, got: ${JSON.stringify(sqli)}`);

    // With --include-tests, the unsafe concatenation inside _test.go should be flagged
    const stdoutTests = execFileSync(
      "python3",
      [SCANNER_PATH, dir, "--no-osv", "--include-tests", "--format", "json"],
      { encoding: "utf8" }
    );
    const reportTests = JSON.parse(stdoutTests);
    const testHits = reportTests.findings.filter(
      (f) => f.rule_id === "SAST-SQLI-002" && f.file === "repository/mysql/block_va_test.go"
    );
    assert.equal(testHits.length, 1, "Expected --include-tests to flag unsafe SQL concat in _test.go");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("scan-project.py detects real SQL injection in Go concatenation, Go fmt.Sprintf, and Python interpolation", () => {
  const dir = makeTempFixture({
    ".gitignore": ".env\n",
    "repository/unsafe.go": [
      "package repo",
      'const andPartnerServiceIDIn = "AND partner_service_id IN(\'%s\')"',
      "func UnsafeQueries(req Req, payload DashboardParams) {",
      '  q1 := "SELECT * FROM users WHERE name = \'" + req.Name + "\'"',
      '  q2 := "SELECT * FROM " + constant.TABLE_USERS + " WHERE id = " + req.ID',
      '  where := " WHERE name = \'" + req.Name + "\'"',
      '  q3 := "SELECT * FROM users" + where',
      '  f1 := fmt.Sprintf(andPartnerServiceIDIn, strings.Join(payload.PartnerServiceIDs, "\',\'"))',
      '  f2 := fmt.Sprintf("ORDER BY %s %s", payload.SortBy, payload.OrderBy)',
      '  f3 := fmt.Sprintf("LIMIT %s, %s", payload.Offset, payload.Limit)',
      "  _, _, _, _, _, _ = q1, q2, q3, f1, f2, f3",
      "}",
    ].join("\n"),
    "app/unsafe.py": [
      "def find_user(cursor, email):",
      '    q1 = f"SELECT * FROM users WHERE email = \'{email}\'"',
      '    q2 = "SELECT * FROM users WHERE email = \'{}\'".format(email)',
      "    return q1, q2",
    ].join("\n"),
  });

  try {
    const stdout = execFileSync(
      "python3",
      [SCANNER_PATH, dir, "--no-osv", "--format", "json"],
      { encoding: "utf8" }
    );
    const report = JSON.parse(stdout);
    const sqli2Lines = report.findings
      .filter((f) => f.rule_id === "SAST-SQLI-002" && f.file === "repository/unsafe.go")
      .map((f) => f.line);
    const sqli3GoLines = report.findings
      .filter((f) => f.rule_id === "SAST-SQLI-003" && f.file === "repository/unsafe.go")
      .map((f) => f.line);
    const sqli3PyLines = report.findings
      .filter((f) => f.rule_id === "SAST-SQLI-003" && f.file === "app/unsafe.py")
      .map((f) => f.line);

    assert.deepEqual(sqli2Lines, [4, 5, 7], "Should catch direct, mixed-constant, and tainted-var SQL concatenation");
    assert.deepEqual(sqli3GoLines, [8, 9, 10], "Should catch fmt.Sprintf SQLi in IN('%s'), ORDER BY, and LIMIT");
    assert.deepEqual(sqli3PyLines, [2, 3], "Should catch Python f-string and .format() SQLi");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("scan-project.py ignores PEM header constants while detecting real PEM private keys (SEC-SECRET-001)", () => {
  const dir = makeTempFixture({
    ".gitignore": ".env\n",
    "helpers/rsa.go": [
      "package helpers",
      "const (",
      '  prefixPrivateKeyPKCS8 = "-----BEGIN PRIVATE KEY-----"',
      '  suffixPrivateKeyPKCS8 = "-----END PRIVATE KEY-----"',
      ")",
    ].join("\n"),
    "secrets/multiline.pem": [
      "-----BEGIN RSA PRIVATE KEY-----",
      "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M5gS5y9n8y4v1x0y",
      "-----END RSA PRIVATE KEY-----",
    ].join("\n"),
    "secrets/inline.ts":
      'export const KEY = "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC";\n',
  });

  try {
    const stdout = execFileSync(
      "python3",
      [SCANNER_PATH, dir, "--no-osv", "--format", "json"],
      { encoding: "utf8" }
    );
    const report = JSON.parse(stdout);
    const pemFindings = report.findings.filter((f) => f.rule_id === "SEC-SECRET-001");
    assert.deepEqual(
      pemFindings.map((f) => f.file).sort(),
      ["secrets/inline.ts", "secrets/multiline.pem"],
      "Should ignore PEM header constants in helpers/rsa.go while catching real PEM keys"
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("scan-project.py evaluates SEC-DOCKER-003 on the final runtime stage and resolves ${VAR} USER", () => {
  const dir = makeTempFixture({
    ".gitignore": ".env\n",
    "ok/Dockerfile": [
      "FROM golang:1.24-alpine AS builder",
      "RUN go build -o app .",
      "FROM alpine:3.22",
      'ENV SERVICE_NAME="portal-be"',
      "USER ${SERVICE_NAME}",
      'CMD ["./app"]',
    ].join("\n"),
    "builder-only-user/Dockerfile": [
      "FROM node:22-alpine AS builder",
      "USER node",
      "FROM alpine:3.22",
      'CMD ["./app"]',
    ].join("\n"),
    "root-uid/Dockerfile": [
      "FROM alpine:3.22",
      "USER 0",
      'CMD ["./app"]',
    ].join("\n"),
  });

  try {
    const stdout = execFileSync(
      "python3",
      [SCANNER_PATH, dir, "--no-osv", "--format", "json"],
      { encoding: "utf8" }
    );
    const report = JSON.parse(stdout);
    const dockerUserFindings = report.findings.filter((f) => f.rule_id === "SEC-DOCKER-003");
    assert.deepEqual(
      dockerUserFindings.map((f) => f.file).sort(),
      ["builder-only-user/Dockerfile", "root-uid/Dockerfile"],
      "Should accept USER ${SERVICE_NAME} in final stage and flag missing/root USER in final stage"
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("scan-project.py extracts multi-ecosystem lockfiles (poetry, uv, Pipfile, composer, Gemfile, Cargo, pom, mix) and flags offline CVEs", () => {
  const dir = makeTempFixture({
    ".gitignore": ".env\n",
    "go.mod": "module example.com/app\ngo 1.26.1\nrequire golang.org/x/net v0.35.0\n",
    "poetry.lock": [
      "[[package]]",
      'name = "Django"',
      'version = "4.2.10"',
    ].join("\n"),
    "uv.lock": [
      "[[package]]",
      'name = "requests"',
      'version = "2.31.0"',
    ].join("\n"),
    "Pipfile.lock": JSON.stringify({
      default: {
        cryptography: { version: "==42.0.0" },
      },
      develop: {
        pytest: { version: "==8.3.0" },
      },
    }),
    "composer.json": JSON.stringify({
      require: {
        php: ">=8.2",
        "ext-json": "*",
        "laravel/framework": "^10.40.0",
      },
    }),
    "Gemfile.lock": [
      "GEM",
      "  specs:",
      "    rack (2.2.8)",
      "    nokogiri (1.16.0-x86_64-linux)",
    ].join("\n"),
    "Cargo.lock": [
      "[[package]]",
      'name = "openssl"',
      'version = "0.10.60"',
    ].join("\n"),
    "pom.xml": [
      "<project>",
      "  <dependencies>",
      "    <dependency>",
      "      <groupId>org.apache.logging.log4j</groupId>",
      "      <artifactId>log4j-core</artifactId>",
      "      <version>2.14.1</version>",
      "    </dependency>",
      "    <dependency>",
      "      <groupId>com.example</groupId>",
      "      <artifactId>prop-ver</artifactId>",
      "      <version>${project.version}</version>",
      "    </dependency>",
      "  </dependencies>",
      "</project>",
    ].join("\n"),
    "mix.lock": '%{\n  "phoenix": {:hex, :phoenix, "1.7.14", "abc", [:mix], [], "hexpm", "def"},\n}\n',
  });

  try {
    const pyCode = `
import json, importlib.util
from pathlib import Path
spec = importlib.util.spec_from_file_location("scan_project", Path("${SCANNER_PATH}").resolve())
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
deps, _ = mod.extract_locked_dependencies(Path("${dir}"))
print(json.dumps(sorted(deps)))
`;
    const depsOut = execFileSync("python3", ["-c", pyCode], { encoding: "utf8" });
    const deps = JSON.parse(depsOut);
    const has = (eco, pkg, ver) => deps.some(([e, p, v]) => e === eco && p === pkg && v === ver);

    assert.ok(has("PyPI", "django", "4.2.10"), "Should parse poetry.lock");
    assert.ok(has("PyPI", "requests", "2.31.0"), "Should parse uv.lock");
    assert.ok(has("PyPI", "cryptography", "42.0.0"), "Should parse Pipfile.lock");
    assert.ok(has("Packagist", "laravel/framework", "10.40.0"), "Should parse composer.json fallback");
    assert.ok(!deps.some(([, p]) => p === "php" || p === "ext-json"), "Should skip php/ext-* pseudo-packages");
    assert.ok(has("RubyGems", "rack", "2.2.8"), "Should parse Gemfile.lock");
    assert.ok(has("RubyGems", "nokogiri", "1.16.0"), "Should strip platform suffix in Gemfile.lock");
    assert.ok(has("crates.io", "openssl", "0.10.60"), "Should parse Cargo.lock");
    assert.ok(has("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"), "Should parse pom.xml");
    assert.ok(!deps.some(([, p]) => p === "com.example:prop-ver"), "Should skip ${...} Maven property versions");
    assert.ok(has("Hex", "phoenix", "1.7.14"), "Should parse mix.lock");

    const stdout = execFileSync(
      "python3",
      [SCANNER_PATH, dir, "--no-osv", "--format", "json"],
      { encoding: "utf8" }
    );
    const report = JSON.parse(stdout);
    const vulns = report.dependency_audit.vulnerabilities;
    for (const pkg of [
      "golang.org/x/net",
      "django",
      "requests",
      "cryptography",
      "laravel/framework",
      "rack",
      "openssl",
      "org.apache.logging.log4j:log4j-core",
    ]) {
      assert.ok(vulns.some((v) => v.package === pkg), `Expected offline CVE detection for ${pkg}`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("scan-project.py detects runtime CVEs & EOL versions while ignoring floating/patched/open-ended specs", () => {
  const vulnDir = makeTempFixture({
    ".gitignore": ".env\n",
    "Dockerfile": "FROM node:22.10.0-alpine\nUSER node\n",
    "eol/Dockerfile": "FROM node:18-alpine\nUSER node\n",
    "go.mod": "module example.com/app\ngo 1.22.0\n",
    ".python-version": "3.11.4\n",
    "composer.json": JSON.stringify({
      config: { platform: { php: "8.2.15" } },
    }),
    "Gemfile.lock": "RUBY VERSION\n   ruby 3.2.1p31\n",
  });

  const safeDir = makeTempFixture({
    ".gitignore": ".env\n",
    "Dockerfile": "FROM node:22.23.4-alpine\nUSER node\n",
    "web/Dockerfile": "FROM node:22-alpine\nUSER node\n",
    "api/Dockerfile": "FROM golang:1.27-bookworm\nUSER nobody\n",
    "ml/Dockerfile": "FROM python:3.12-slim\nUSER nobody\n",
    "package.json": JSON.stringify({
      name: "safe-app",
      engines: { node: ">=18.0.0" },
    }),
  });

  try {
    const vulnOut = execFileSync(
      "python3",
      [SCANNER_PATH, vulnDir, "--no-osv", "--format", "json"],
      { encoding: "utf8" }
    );
    const vulnReport = JSON.parse(vulnOut);
    const rtVulns = vulnReport.dependency_audit.vulnerabilities.filter((v) => v.dep_type === "Runtime");

    assert.ok(rtVulns.some((v) => v.package === "runtime:nodejs" && v.range === "22.10.0" && v.via.includes("CVE-2026-111497")), "Should catch vulnerable Node 22.10.0");
    assert.ok(rtVulns.some((v) => v.package === "runtime:nodejs" && v.range === "18" && v.via.includes("NODEJS-EOL")), "Should catch EOL Node 18 floating tag");
    assert.ok(rtVulns.some((v) => v.package === "runtime:go" && v.range === "1.22.0" && v.via.includes("GO-2025-3420")), "Should catch Go 1.22.0 CVE");
    assert.ok(rtVulns.some((v) => v.package === "runtime:go" && v.range === "1.22.0" && v.via.includes("GO-EOL")), "Should catch Go 1.22 EOL");
    assert.ok(rtVulns.some((v) => v.package === "runtime:python" && v.range === "3.11.4" && v.via.includes("CVE-2024-6232")), "Should catch Python 3.11.4 CVE");
    assert.ok(rtVulns.some((v) => v.package === "runtime:php" && v.range === "8.2.15" && v.via.includes("CVE-2024-4577")), "Should catch PHP 8.2.15 CVE");
    assert.ok(rtVulns.some((v) => v.package === "runtime:ruby" && v.range === "3.2.1" && v.via.includes("CVE-2024-49761")), "Should catch Ruby 3.2.1 CVE");

    const safeOut = execFileSync(
      "python3",
      [SCANNER_PATH, safeDir, "--no-osv", "--format", "json"],
      { encoding: "utf8" }
    );
    const safeReport = JSON.parse(safeOut);
    const safeRtVulns = safeReport.dependency_audit.vulnerabilities.filter((v) => v.dep_type === "Runtime");
    assert.equal(safeRtVulns.length, 0, `Expected 0 runtime findings for patched/floating/open-ended runtimes, got: ${JSON.stringify(safeRtVulns)}`);
  } finally {
    fs.rmSync(vulnDir, { recursive: true, force: true });
    fs.rmSync(safeDir, { recursive: true, force: true });
  }
});

test("scan-project.py _match_node_wg_advisory matches vulnerable ranges and respects patched boundaries", () => {
  const pyCode = `
import json, importlib.util
from pathlib import Path
spec = importlib.util.spec_from_file_location("scan_project", Path("${SCANNER_PATH}").resolve())
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
vuln = "22.x || 24.x || 26.x"
patched = "^22.23.4 || ^24.22.1 || ^26.12.1"
print(json.dumps({
    "v22_old": mod._match_node_wg_advisory((22, 23, 3), vuln, patched),
    "v22_patched": mod._match_node_wg_advisory((22, 23, 4), vuln, patched),
    "v24_old": mod._match_node_wg_advisory((24, 22, 0), vuln, patched),
    "v20_unaffected": mod._match_node_wg_advisory((20, 19, 0), vuln, patched),
}))
`;
  const out = JSON.parse(execFileSync("python3", ["-c", pyCode], { encoding: "utf8" }));
  assert.equal(out.v22_old, "22.23.4");
  assert.equal(out.v22_patched, null);
  assert.equal(out.v24_old, "24.22.1");
  assert.equal(out.v20_unaffected, null);
});
