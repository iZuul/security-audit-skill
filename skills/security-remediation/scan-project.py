#!/usr/bin/env python3
"""
security-remediation: Zero-dependency project security scanner & remediation engine.
Detects tech stack, checks git/env hygiene, audits dependencies (local CLI / OSV API),
and scans source code for hardcoded secrets, config leaks, and SAST vulnerability patterns.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import urllib.error
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

IGNORE_DIRS = {
    ".git",
    "node_modules",
    ".next",
    "dist",
    "build",
    "out",
    ".turbo",
    "coverage",
    "__pycache__",
    ".venv",
    "venv",
    "vendor",
    ".agents",
    ".agent",
    ".gemini",
    ".claude",
}

CODE_EXTENSIONS = {
    ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
    ".py", ".go", ".php", ".rb", ".java", ".sql",
}

CONFIG_EXTENSIONS = {
    ".json", ".yaml", ".yml", ".toml", ".ini", ".conf", ".pem", ".key",
}

SECRET_RULES = [
    (
        "CRITICAL",
        "SEC-SECRET-001",
        "Private Key Block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    (
        "CRITICAL",
        "SEC-SECRET-002",
        "Hardcoded Database Connection URI with Password",
        re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://(?:\$\{[^}]+\}|[^/\s:@\"'`$])+:(?!\$\{[^}]+\}@)([^@\s\"'`]{3,})@[^/\s\"'`]+"),
    ),
    (
        "HIGH",
        "SEC-SECRET-003",
        "AWS Access Key ID",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "HIGH",
        "SEC-SECRET-004",
        "Generic Hardcoded Secret / Token Assignment",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret[_-]?key|auth[_-]?secret|jwt[_-]?secret|private[_-]?key|access[_-]?token)\b"
            r"\s*[:=]\s*[\"']([A-Za-z0-9_\-+/=]{16,})[\"']"
        ),
    ),
    (
        "HIGH",
        "SEC-SECRET-005",
        "GitHub / GitLab / Slack / Stripe Live Token",
        re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,}|glpat-[A-Za-z0-9\-_]{20}|xox[baprs]-[A-Za-z0-9\-]{10,}|sk_live_[A-Za-z0-9]{20,})\b"),
    ),
    (
        "MEDIUM",
        "SEC-CONFIG-001",
        "Fallback Hardcoded Secret in Code",
        re.compile(r"process\.env\.[A-Z0-9_]*(?:SECRET|KEY|TOKEN|PASSWORD)[A-Z0-9_]*\s*(?:\|\||\?\?)\s*[\"'][^\"']+[\"']"),
    ),
    (
        "MEDIUM",
        "SEC-CONFIG-002",
        "Public Exposure of Sensitive Env Var (NEXT_PUBLIC_ / VITE_)",
        re.compile(r"\b(?:NEXT_PUBLIC_|VITE_)[A-Z0-9_]*(?:SECRET|PRIVATE|PASSWORD|DATABASE_URL)[A-Z0-9_]*\b"),
    ),
    (
        "MEDIUM",
        "SEC-CONFIG-003",
        "Wildcard CORS Origin",
        re.compile(r"Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*[\"']"),
    ),
]

SAST_RULES = [
    (
        "CRITICAL",
        "SAST-SQLI-001",
        "Potential SQL Injection via Raw String Interpolation",
        re.compile(r"(?:sql\.raw|\.query|\.execute|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*`[^`]*\$\{"),
    ),
    (
        "CRITICAL",
        "SAST-CMDI-001",
        "Potential Command Injection (exec / execSync / child_process with interpolation)",
        re.compile(r"\b(?:exec|execSync|popen|system|passthru|shell_exec)\s*\(\s*(?:`[^`]*\$\{|[^)]*\+)"),
    ),
    (
        "HIGH",
        "SAST-XSS-001",
        "Potential XSS via dangerouslySetInnerHTML / innerHTML / v-html",
        re.compile(r"(?:dangerouslySetInnerHTML|\.innerHTML\s*=|v-html\s*=)"),
    ),
    (
        "HIGH",
        "SAST-EVAL-001",
        "Dangerous Dynamic Code Execution (eval / new Function)",
        re.compile(r"\b(?:eval|new\s+Function)\s*\("),
    ),
    (
        "MEDIUM",
        "SAST-SSRF-001",
        "Potential SSRF (fetch/axios with direct request parameter)",
        re.compile(r"\b(?:fetch|axios\.(?:get|post|request))\s*\(\s*(?:req\.|request\.|params\.|searchParams\.)"),
    ),
    (
        "MEDIUM",
        "SAST-PATH-001",
        "Potential Path Traversal (fs operation with request input)",
        re.compile(r"\bfs\.(?:readFile|readFileSync|createReadStream|unlink|writeFile)\s*\([^)]*(?:req\.|params\.|searchParams)"),
    ),
    (
        "MEDIUM",
        "SAST-CRYPTO-001",
        "Weak Hash Algorithm (MD5 / SHA1) or Math.random() for Token/Secret",
        re.compile(r"(?:createHash\s*\(\s*[\"'](?:md5|sha1)[\"']\s*\)|Math\.random\s*\(\s*\)[^;\n]*(?:token|secret|password|key|otp|id))", re.IGNORECASE),
    ),
]


def detect_stack(root: Path) -> Dict[str, Any]:
    stack: Dict[str, Any] = {
        "languages": [],
        "frameworks": [],
        "package_managers": [],
        "orm": [],
        "auth": [],
        "runtimes": [],
    }
    pkg_json = root / "package.json"
    if pkg_json.exists():
        stack["languages"].append("JavaScript/TypeScript")
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
            deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
            if "next" in deps:
                stack["frameworks"].append(f"Next.js ({deps['next']})")
            if "react" in deps:
                stack["frameworks"].append(f"React ({deps['react']})")
            if "express" in deps:
                stack["frameworks"].append("Express")
            if "drizzle-orm" in deps:
                stack["orm"].append(f"Drizzle ORM ({deps['drizzle-orm']})")
            if "prisma" in deps or "@prisma/client" in deps:
                stack["orm"].append("Prisma")
            if "pg" in deps:
                stack["orm"].append("node-postgres (pg)")
            if "better-auth" in deps:
                stack["auth"].append(f"Better Auth ({deps['better-auth']})")
            if "next-auth" in deps:
                stack["auth"].append("NextAuth.js")
        except Exception:
            pass

    if (root / "package-lock.json").exists():
        stack["package_managers"].append("npm")
    if (root / "pnpm-lock.yaml").exists():
        stack["package_managers"].append("pnpm")
    if (root / "yarn.lock").exists():
        stack["package_managers"].append("yarn")
    if (
        (root / "requirements.txt").exists()
        or (root / "pyproject.toml").exists()
        or (root / "poetry.lock").exists()
        or (root / "uv.lock").exists()
        or (root / "Pipfile.lock").exists()
    ):
        stack["languages"].append("Python")
    if (root / "go.mod").exists():
        stack["languages"].append("Go")
    if (root / "composer.json").exists() or (root / "composer.lock").exists():
        stack["languages"].append("PHP")
    if (root / "Gemfile").exists() or (root / "Gemfile.lock").exists():
        stack["languages"].append("Ruby")
    if (root / "Cargo.toml").exists() or (root / "Cargo.lock").exists():
        stack["languages"].append("Rust")
    if (root / "pom.xml").exists() or (root / "build.gradle").exists() or (root / "build.gradle.kts").exists():
        stack["languages"].append("Java")
    if (root / "mix.exs").exists() or (root / "mix.lock").exists():
        stack["languages"].append("Elixir")

    for rt in detect_runtimes(root):
        label = f"{rt['runtime']} {rt['version']} ({rt['source']})"
        if label not in stack["runtimes"]:
            stack["runtimes"].append(label)

    return stack


def check_git_env_hygiene(root: Path) -> List[Dict[str, Any]]:
    findings = []
    # Check if git tracks any .env files
    if (root / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "ls-files"],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=10,
            )
            if proc.returncode == 0:
                tracked = proc.stdout.splitlines()
                for f in tracked:
                    basename = os.path.basename(f)
                    if basename.startswith(".env") and not basename.endswith((".example", ".sample", ".template")):
                        findings.append({
                            "severity": "CRITICAL",
                            "rule_id": "SEC-GIT-001",
                            "title": "Environment file tracked in Git repository",
                            "file": f,
                            "line": 1,
                            "snippet": f"`{f}` is tracked by git and may leak secrets in commit history.",
                        })
        except Exception:
            pass

    # Check .gitignore for .env coverage
    gitignore = root / ".gitignore"
    if gitignore.exists():
        content = gitignore.read_text(encoding="utf-8", errors="ignore")
        if ".env" not in content:
            findings.append({
                "severity": "HIGH",
                "rule_id": "SEC-GIT-002",
                "title": ".env* missing from .gitignore",
                "file": ".gitignore",
                "line": 1,
                "snippet": "Add `.env*` (and `!.env.example`) to `.gitignore`.",
            })
    return findings


# Offline database of high-impact CVEs for airgapped/sandbox environments:
# Format: (ecosystem, package_name, max_vulnerable_version_exclusive, cve_id, severity, summary)
OFFLINE_KNOWN_CVES: List[Tuple[str, str, Tuple[int, int, int], str, str, str]] = [
    ("npm", "next", (14, 2, 25), "CVE-2025-29927", "CRITICAL", "Next.js Middleware Authorization Bypass via x-middleware-subrequest header (<14.2.25 / <15.2.3)"),
    ("npm", "next", (14, 1, 1), "CVE-2024-34351", "HIGH", "Next.js Server-Side Request Forgery (SSRF) in Server Actions"),
    ("npm", "@sentry/nextjs", (10, 75, 2), "CVE-2026-114139", "CRITICAL", "Sentry Next.js Middleware Bypass when using tunnelRoute (<9.47.2 / <10.75.2 / <11.0.0-rc.1)"),
    ("npm", "axios", (1, 7, 4), "CVE-2024-39338", "HIGH", "Axios Server-Side Request Forgery (SSRF) and credential leak"),
    ("npm", "jsonwebtoken", (9, 0, 0), "CVE-2022-23529", "CRITICAL", "jsonwebtoken unrestricted key retrieval / RCE in verify()"),
    ("npm", "ws", (8, 17, 1), "CVE-2024-37890", "HIGH", "ws DoS when handling request with many HTTP headers"),
    ("npm", "braces", (3, 0, 3), "CVE-2024-4068", "HIGH", "braces Regular Expression Denial of Service (ReDoS)"),
    ("npm", "micromatch", (4, 0, 8), "CVE-2024-4067", "MEDIUM", "micromatch Regular Expression Denial of Service (ReDoS)"),
    ("npm", "cross-spawn", (7, 0, 5), "CVE-2024-21538", "HIGH", "cross-spawn Regular Expression Denial of Service (ReDoS)"),
    ("npm", "path-to-regexp", (0, 1, 10), "CVE-2024-45296", "HIGH", "path-to-regexp backtracking ReDoS vulnerability"),
    ("npm", "cookie", (0, 7, 0), "CVE-2024-47764", "LOW", "cookie accepts out-of-bounds characters in name, path, and domain"),
    ("npm", "undici", (6, 28, 1), "CVE-2024-51752", "HIGH", "undici CRLF injection and HTTP request splitting (<6.28.1)"),
    ("npm", "brace-expansion", (5, 1, 0), "CVE-2024-4068", "HIGH", "brace-expansion regular expression denial of service (<5.1.0)"),
    ("npm", "ip-address", (10, 6, 0), "CVE-2021-23424", "HIGH", "ip-address incorrect IP parsing / DoS (<10.6.0)"),
    ("npm", "postcss-selector-parser", (7, 1, 5), "CVE-2025-24976", "HIGH", "postcss-selector-parser ReDoS vulnerability (<7.1.5)"),
    ("PyPI", "fastapi", (0, 109, 1), "CVE-2024-24762", "HIGH", "FastAPI / python-multipart ReDoS vulnerability"),
    ("PyPI", "django", (4, 2, 16), "CVE-2024-45230", "HIGH", "Django potential DoS in urlize() and AdminPasswordChangeForm"),
    ("PyPI", "requests", (2, 32, 0), "CVE-2024-35195", "MEDIUM", "Requests subsequent requests ignore verify=False session state"),
    ("PyPI", "cryptography", (42, 0, 4), "CVE-2024-26130", "HIGH", "NULL pointer dereference in PKCS12 parsing"),
    ("Go", "golang.org/x/net", (0, 36, 0), "GO-2025-3503", "HIGH", "golang.org/x/net HTTP/2 & HTML parser vulnerabilities (<0.36.0)"),
    ("Go", "golang.org/x/crypto", (0, 35, 0), "GO-2025-3487", "HIGH", "golang.org/x/crypto SSH / misuse vulnerability (<0.35.0)"),
    ("Packagist", "symfony/http-foundation", (6, 4, 15), "CVE-2024-50340", "MEDIUM", "Symfony HttpFoundation request / host header issue"),
    ("Packagist", "laravel/framework", (10, 48, 22), "CVE-2024-52301", "HIGH", "Laravel query-string environment manipulation (<10.48.22)"),
    ("RubyGems", "rails", (7, 0, 8), "CVE-2024-26143", "MEDIUM", "Ruby on Rails translation/XSS & ReDoS vulnerabilities"),
    ("RubyGems", "rack", (2, 2, 10), "CVE-2024-47887", "HIGH", "Ruby Rack ReDoS / header parsing vulnerabilities"),
    ("crates.io", "openssl", (0, 10, 66), "RUSTSEC-2024-0357", "HIGH", "rust-openssl buffer/TLS safety vulnerabilities (<0.10.66)"),
    ("Maven", "org.apache.logging.log4j:log4j-core", (2, 17, 1), "CVE-2021-44228", "CRITICAL", "Apache Log4j2 JNDI RCE (Log4Shell)"),
    ("Maven", "org.springframework:spring-core", (5, 3, 20), "CVE-2022-22965", "CRITICAL", "Spring Framework RCE (Spring4Shell)"),
]


def parse_semver(ver_str: str) -> Optional[Tuple[int, int, int]]:
    m = re.match(r"^[vV]?(\d+)\.(\d+)\.(\d+)", ver_str.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def find_chain_bfs(
    name: str,
    dep_graph: Dict[str, Set[str]],
    direct_prod: Dict[str, str],
    direct_dev: Dict[str, str],
    max_depth: int = 4,
) -> str:
    if name in direct_prod:
        return direct_prod[name]
    if name in direct_dev:
        return direct_dev[name]
    queue: List[List[str]] = [[name]]
    visited = {name}
    while queue:
        path = queue.pop(0)
        curr = path[-1]
        curr_name = curr.split("@")[0] if not curr.startswith("@") else "@" + curr[1:].split("@")[0]
        for parent in dep_graph.get(curr_name, set()):
            parent_name = parent.split("@")[0] if not parent.startswith("@") else "@" + parent[1:].split("@")[0]
            if parent_name in direct_prod:
                return f"{direct_prod[parent_name]} -> " + " -> ".join([parent] + path[:-1])
            if parent_name in direct_dev:
                return f"{direct_dev[parent_name]} -> " + " -> ".join([parent] + path[:-1])
            if parent_name not in visited and len(path) < max_depth:
                visited.add(parent_name)
                queue.append(path + [parent])
    return "Transitive"


def extract_locked_dependencies(
    root: Path,
) -> Tuple[List[Tuple[str, str, str]], Dict[Tuple[str, str, str], Dict[str, Any]]]:
    """
    Extract (ecosystem, package_name, version) tuples and lineage metadata
    from project lockfiles/manifests.
    Returns:
        (locked_deps, dep_metadata)
    """
    deps: Dict[Tuple[str, str, str], bool] = {}
    dep_metadata: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    # 1. npm: package-lock.json
    pkg_lock = root / "package-lock.json"
    if pkg_lock.exists():
        try:
            data = json.loads(pkg_lock.read_text(encoding="utf-8", errors="ignore"))
            packages = data.get("packages", {})
            root_pkg = packages.get("", {})
            direct_prod_pkg = {k: "Direct (dependencies)" for k in root_pkg.get("dependencies", {}).keys()}
            direct_dev_pkg = {k: "Direct (devDependencies)" for k in root_pkg.get("devDependencies", {}).keys()}

            for p_key, p_val in packages.items():
                if p_key and not p_key.startswith("node_modules") and isinstance(p_val, dict):
                    for d in p_val.get("dependencies", {}).keys():
                        direct_prod_pkg.setdefault(d, f"{p_key}: Direct (dependencies)")
                    for d in p_val.get("devDependencies", {}).keys():
                        direct_dev_pkg.setdefault(d, f"{p_key}: Direct (devDependencies)")

            dep_graph_pkg: Dict[str, Set[str]] = {}
            for pkg_path, meta in packages.items():
                if not pkg_path or not isinstance(meta, dict):
                    continue
                p_name = pkg_path.split("node_modules/")[-1]
                p_ver = meta.get("version", "")
                p_tag = f"{p_name}@{p_ver}" if p_ver else p_name
                for child in meta.get("dependencies", {}).keys():
                    dep_graph_pkg.setdefault(child, set()).add(p_tag)

            for pkg_path, meta in packages.items():
                if not pkg_path or not isinstance(meta, dict):
                    continue
                ver = meta.get("version", "")
                parts = pkg_path.split("node_modules/")
                name = parts[-1]
                if not name or not ver:
                    continue
                deps[("npm", name, ver)] = True
                in_bundle = bool(meta.get("inBundle"))
                is_dev = bool(meta.get("dev"))

                if in_bundle or len(parts) > 2:
                    parent_pkg = parts[-2].rstrip("/")
                    p_chain = find_chain_bfs(parent_pkg, dep_graph_pkg, direct_prod_pkg, direct_dev_pkg)
                    chain = f"Bundled in {parent_pkg} (inBundle: true, via {p_chain})"
                    dep_metadata[("npm", name, ver)] = {
                        "dep_type": "Bundled (inBundle)",
                        "introduced_by": f"{parent_pkg} (via {p_chain})",
                        "chain": chain,
                        "in_bundle": True,
                        "is_dev": is_dev,
                        "type": "bundled",
                        "parent": parent_pkg,
                    }
                elif name in direct_prod_pkg:
                    parent_src = direct_prod_pkg[name].split(":")[0] if ":" in direct_prod_pkg[name] else "-"
                    dep_metadata[("npm", name, ver)] = {
                        "dep_type": "Direct (Prod)",
                        "introduced_by": parent_src,
                        "chain": direct_prod_pkg[name],
                        "in_bundle": False,
                        "is_dev": False,
                        "type": "direct",
                        "parent": None,
                    }
                elif name in direct_dev_pkg:
                    parent_src = direct_dev_pkg[name].split(":")[0] if ":" in direct_dev_pkg[name] else "-"
                    dep_metadata[("npm", name, ver)] = {
                        "dep_type": "Direct (Dev)",
                        "introduced_by": parent_src,
                        "chain": direct_dev_pkg[name],
                        "in_bundle": False,
                        "is_dev": True,
                        "type": "direct",
                        "parent": None,
                    }
                else:
                    chain = find_chain_bfs(name, dep_graph_pkg, direct_prod_pkg, direct_dev_pkg)
                    dep_metadata[("npm", name, ver)] = {
                        "dep_type": "Transitive",
                        "introduced_by": chain,
                        "chain": chain,
                        "in_bundle": False,
                        "is_dev": is_dev,
                        "type": "transitive",
                        "parent": None,
                    }
        except Exception:
            pass

    # 2. pnpm: pnpm-lock.yaml (supports v6 and v9 with quoted scoped packages)
    pnpm_lock = root / "pnpm-lock.yaml"
    if pnpm_lock.exists():
        try:
            content = pnpm_lock.read_text(encoding="utf-8", errors="ignore")
            # First, check targeted bundled dependencies in node_modules if present on disk
            bundled_map: Dict[str, Dict[str, Any]] = {}
            try:
                candidates = list((root / "node_modules").glob("*/node_modules/*")) + list((root / "node_modules/.pnpm").glob("*/node_modules/*/node_modules/*"))
                for p in candidates:
                    if p.is_dir() and (p / "package.json").exists():
                        try:
                            pj = json.loads((p / "package.json").read_text(encoding="utf-8", errors="ignore"))
                            c_name = pj.get("name", p.name)
                            c_ver = pj.get("version", "")
                            p_dir = p.parent.parent
                            p_pj = p_dir / "package.json"
                            p_name = p_dir.name
                            p_ver = ""
                            if p_pj.exists():
                                p_meta = json.loads(p_pj.read_text(encoding="utf-8", errors="ignore"))
                                p_name = p_meta.get("name", p_name)
                                p_ver = p_meta.get("version", "")
                            parent_tag = f"{p_name}@{p_ver}" if p_ver else p_name
                            bundled_map[c_name] = {
                                "version": c_ver,
                                "parent": parent_tag,
                                "parent_name": p_name,
                                "in_bundle": True,
                            }
                            deps[("npm", c_name, c_ver)] = True
                        except Exception:
                            pass
            except Exception:
                pass

            if HAS_YAML:
                data = yaml.safe_load(content) or {}
                importers = data.get("importers", {})
                direct_prod_pnpm: Dict[str, str] = {}
                direct_dev_pnpm: Dict[str, str] = {}
                for imp_name, imp_data in importers.items():
                    prefix = f"{imp_name}: " if imp_name not in (".", "") else ""
                    for name in imp_data.get("dependencies", {}).keys():
                        direct_prod_pnpm[name] = f"{prefix}Direct (dependencies)"
                    for name in imp_data.get("devDependencies", {}).keys():
                        direct_dev_pnpm[name] = f"{prefix}Direct (devDependencies)"

                dep_graph_pnpm: Dict[str, Set[str]] = {}
                snapshots = data.get("snapshots") or data.get("packages") or {}
                for pkg_id, pkg_info in snapshots.items():
                    clean_id = pkg_id.split("(")[0]
                    if "@" in clean_id:
                        if clean_id.startswith("@"):
                            parts = clean_id[1:].split("@")
                            p_name = "@" + parts[0]
                            p_ver = parts[1] if len(parts) > 1 else ""
                        else:
                            parts = clean_id.split("@")
                            p_name = parts[0]
                            p_ver = parts[1] if len(parts) > 1 else ""
                    else:
                        p_name, p_ver = clean_id, ""

                    if p_name and p_ver:
                        deps[("npm", p_name, p_ver)] = True

                    if isinstance(pkg_info, dict):
                        for c_name in pkg_info.get("dependencies", {}).keys():
                            p_tag = f"{p_name}@{p_ver}" if p_ver else p_name
                            dep_graph_pnpm.setdefault(c_name, set()).add(p_tag)

                for (eco, name, ver) in list(deps.keys()):
                    if eco != "npm":
                        continue
                    if name in bundled_map:
                        b_info = bundled_map[name]
                        p_pkg = b_info["parent_name"]
                        p_chain = find_chain_bfs(p_pkg, dep_graph_pnpm, direct_prod_pnpm, direct_dev_pnpm)
                        chain = f"Bundled in {b_info['parent']} (inBundle: true, via {p_chain})"
                        dep_metadata[(eco, name, ver)] = {
                            "dep_type": "Bundled (inBundle)",
                            "introduced_by": f"{b_info['parent']} (via {p_chain})",
                            "chain": chain,
                            "in_bundle": True,
                            "is_dev": "dev" in p_chain.lower(),
                            "type": "bundled",
                            "parent": b_info["parent"],
                        }
                    elif name in direct_prod_pnpm:
                        parent_src = direct_prod_pnpm[name].split(":")[0] if ":" in direct_prod_pnpm[name] else "-"
                        dep_metadata[(eco, name, ver)] = {
                            "dep_type": "Direct (Prod)",
                            "introduced_by": parent_src,
                            "chain": direct_prod_pnpm[name],
                            "in_bundle": False,
                            "is_dev": False,
                            "type": "direct",
                            "parent": None,
                        }
                    elif name in direct_dev_pnpm:
                        parent_src = direct_dev_pnpm[name].split(":")[0] if ":" in direct_dev_pnpm[name] else "-"
                        dep_metadata[(eco, name, ver)] = {
                            "dep_type": "Direct (Dev)",
                            "introduced_by": parent_src,
                            "chain": direct_dev_pnpm[name],
                            "in_bundle": False,
                            "is_dev": True,
                            "type": "direct",
                            "parent": None,
                        }
                    else:
                        chain = find_chain_bfs(name, dep_graph_pnpm, direct_prod_pnpm, direct_dev_pnpm)
                        dep_metadata[(eco, name, ver)] = {
                            "dep_type": "Transitive",
                            "introduced_by": chain,
                            "chain": chain,
                            "in_bundle": False,
                            "is_dev": False,
                            "type": "transitive",
                            "parent": None,
                        }
            else:
                for m in re.finditer(r"^\s*['\"]?/?(@?[a-zA-Z0-9._\-/]+)@(\d+\.\d+\.\d+[^\s(:'\"]*)", content, re.MULTILINE):
                    name = m.group(1)
                    ver = m.group(2)
                    deps[("npm", name, ver)] = True
                    if name in bundled_map:
                        b_info = bundled_map[name]
                        dep_metadata[("npm", name, ver)] = {
                            "dep_type": "Bundled (inBundle)",
                            "introduced_by": b_info['parent'],
                            "chain": f"Bundled in {b_info['parent']} (inBundle: true)",
                            "in_bundle": True,
                            "is_dev": True,
                            "type": "bundled",
                            "parent": b_info["parent"],
                        }
                    else:
                        dep_metadata.setdefault(("npm", name, ver), {
                            "dep_type": "Transitive",
                            "introduced_by": "-",
                            "chain": "Transitive",
                            "in_bundle": False,
                            "is_dev": False,
                            "type": "transitive",
                            "parent": None,
                        })
        except Exception:
            pass

    # 3. yarn: yarn.lock
    yarn_lock = root / "yarn.lock"
    if yarn_lock.exists():
        try:
            curr_pkgs: List[str] = []
            for line in yarn_lock.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not line.startswith(" ") and "@" in line:
                    curr_pkgs = []
                    for part in line.rstrip(":").split(","):
                        part = part.strip().strip('"').strip("'")
                        if "@" in part:
                            name = part.rsplit("@", 1)[0]
                            if name:
                                curr_pkgs.append(name)
                elif line.strip().startswith("version") and curr_pkgs:
                    v_match = re.search(r'version[:\s]+["\']?([0-9a-zA-Z._\-+]+)', line)
                    if v_match:
                        v = v_match.group(1)
                        for p in curr_pkgs:
                            deps[("npm", p, v)] = True
                            dep_metadata.setdefault(("npm", p, v), {
                                "dep_type": "Transitive",
                                "introduced_by": "-",
                                "chain": "Transitive",
                                "in_bundle": False,
                                "is_dev": False,
                                "type": "transitive",
                                "parent": None,
                            })
                    curr_pkgs = []
        except Exception:
            pass

    # 4. Manifest fallback: root & monorepo workspace package.json files
    pkg_files = [root / "package.json"] + list(root.glob("apps/*/package.json")) + list(root.glob("packages/*/package.json"))
    for pf in pkg_files:
        if pf.exists():
            try:
                pj_data = json.loads(pf.read_text(encoding="utf-8", errors="ignore"))
                rel_prefix = f"{pf.parent.relative_to(root)}: " if pf.parent != root else ""
                for sec in ("dependencies", "devDependencies"):
                    is_d = (sec == "devDependencies")
                    for name, spec in pj_data.get(sec, {}).items():
                        clean_v = re.sub(r"^[~^>=< ]+", "", spec).split(" ")[0]
                        if re.match(r"^\d+\.\d+\.\d+", clean_v):
                            deps.setdefault(("npm", name, clean_v), True)
                            dep_metadata[("npm", name, clean_v)] = {
                                "dep_type": "Direct (Dev)" if is_d else "Direct (Prod)",
                                "introduced_by": rel_prefix.rstrip(": ") if rel_prefix else "-",
                                "chain": f"{rel_prefix}Direct ({sec})",
                                "in_bundle": False,
                                "is_dev": is_d,
                                "type": "direct",
                                "parent": None,
                            }
            except Exception:
                pass

    # 5. Python: requirements.txt
    req_txt = root / "requirements.txt"
    if req_txt.exists():
        try:
            for line in req_txt.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                m = re.match(r"^([a-zA-Z0-9_.\-]+)\s*==\s*([0-9a-zA-Z_.\-]+)", line)
                if m:
                    p_name = m.group(1).lower()
                    p_ver = m.group(2)
                    deps[("PyPI", p_name, p_ver)] = True
                    dep_metadata[("PyPI", p_name, p_ver)] = {
                        "dep_type": "Direct (Prod)",
                        "introduced_by": "requirements.txt",
                        "chain": "Direct (requirements.txt)",
                        "in_bundle": False,
                        "is_dev": False,
                        "type": "direct",
                        "parent": None,
                    }
        except Exception:
            pass

    # 5b. Python: poetry.lock / uv.lock / Pipfile.lock / pyproject.toml fallback
    def _parse_toml_pkg_lock(lock_path: Path, ecosystem: str, lowercase_name: bool = True) -> None:
        if not lock_path.exists():
            return
        try:
            blocks = re.split(r"(?m)^\[\[package\]\]\s*$", lock_path.read_text(encoding="utf-8", errors="ignore"))
            for blk in blocks[1:]:
                nm = re.search(r'(?m)^name\s*=\s*["\']([^"\']+)["\']', blk)
                vm = re.search(r'(?m)^version\s*=\s*["\']([^"\']+)["\']', blk)
                if nm and vm:
                    p_name = nm.group(1).strip()
                    if lowercase_name:
                        p_name = p_name.lower()
                    p_ver = vm.group(1).strip()
                    if not p_name or not p_ver:
                        continue
                    deps[(ecosystem, p_name, p_ver)] = True
                    dep_metadata.setdefault((ecosystem, p_name, p_ver), {
                        "dep_type": "Transitive",
                        "introduced_by": lock_path.name,
                        "chain": f"Locked ({lock_path.name})",
                        "in_bundle": False,
                        "is_dev": False,
                        "type": "transitive",
                        "parent": None,
                    })
        except Exception:
            pass

    _parse_toml_pkg_lock(root / "poetry.lock", "PyPI", lowercase_name=True)
    _parse_toml_pkg_lock(root / "uv.lock", "PyPI", lowercase_name=True)

    pipfile_lock = root / "Pipfile.lock"
    if pipfile_lock.exists():
        try:
            pl_data = json.loads(pipfile_lock.read_text(encoding="utf-8", errors="ignore"))
            for sec, is_dev, dep_type in (
                ("default", False, "Direct (Prod)"),
                ("develop", True, "Direct (Dev)"),
            ):
                for name, meta in (pl_data.get(sec) or {}).items():
                    if not isinstance(meta, dict):
                        continue
                    v_spec = str(meta.get("version", "")).strip()
                    if v_spec.startswith("=="):
                        p_name = name.lower()
                        p_ver = v_spec[2:].strip()
                        if p_name and p_ver:
                            deps[("PyPI", p_name, p_ver)] = True
                            dep_metadata[("PyPI", p_name, p_ver)] = {
                                "dep_type": dep_type,
                                "introduced_by": f"Pipfile.lock ({sec})",
                                "chain": f"Direct (Pipfile.lock {sec})",
                                "in_bundle": False,
                                "is_dev": is_dev,
                                "type": "direct",
                                "parent": None,
                            }
        except Exception:
            pass

    pyproject = root / "pyproject.toml"
    has_py_lock = any((root / lf).exists() for lf in ("requirements.txt", "poetry.lock", "uv.lock", "Pipfile.lock"))
    if pyproject.exists() and not has_py_lock:
        try:
            py_content = pyproject.read_text(encoding="utf-8", errors="ignore")
            for dm in re.finditer(r'["\']([a-zA-Z0-9_.\-]+)\s*==\s*([0-9]+\.[0-9]+[^"\'\s,;]+)["\']', py_content):
                p_name = dm.group(1).lower()
                p_ver = dm.group(2).strip()
                deps.setdefault(("PyPI", p_name, p_ver), True)
                dep_metadata.setdefault(("PyPI", p_name, p_ver), {
                    "dep_type": "Direct (Prod)",
                    "introduced_by": "pyproject.toml",
                    "chain": "Direct (pyproject.toml)",
                    "in_bundle": False,
                    "is_dev": False,
                    "type": "direct",
                    "parent": None,
                })
        except Exception:
            pass

    # 6. Go: go.mod
    go_mod = root / "go.mod"
    if go_mod.exists():
        try:
            for line in go_mod.read_text(encoding="utf-8", errors="ignore").splitlines():
                m = re.match(r"^\s*(?:require\s+)?([a-zA-Z0-9_.\-/]+)\s+(v\d+\.\d+\.\d+[^\s/]*)", line)
                if m:
                    g_name = m.group(1)
                    g_ver = m.group(2).lstrip("v")
                    is_ind = "// indirect" in line
                    deps[("Go", g_name, g_ver)] = True
                    dep_metadata[("Go", g_name, g_ver)] = {
                        "dep_type": "Transitive" if is_ind else "Direct (Prod)",
                        "introduced_by": "go.mod (indirect)" if is_ind else "go.mod",
                        "chain": "Transitive (go.mod indirect)" if is_ind else "Direct (go.mod)",
                        "in_bundle": False,
                        "is_dev": False,
                        "type": "transitive" if is_ind else "direct",
                        "parent": None,
                    }
        except Exception:
            pass

    # 7. PHP: composer.lock (with composer.json fallback)
    comp_lock = root / "composer.lock"
    if comp_lock.exists():
        try:
            data = json.loads(comp_lock.read_text(encoding="utf-8", errors="ignore"))
            for pkg in data.get("packages", []):
                name = pkg.get("name", "")
                ver = pkg.get("version", "").lstrip("v")
                if name and ver:
                    deps[("Packagist", name, ver)] = True
                    dep_metadata[("Packagist", name, ver)] = {
                        "dep_type": "Direct (Prod)",
                        "introduced_by": "composer.lock",
                        "chain": "Direct (composer.lock)",
                        "in_bundle": False,
                        "is_dev": False,
                        "type": "direct",
                        "parent": None,
                    }
            for pkg in data.get("packages-dev", []):
                name = pkg.get("name", "")
                ver = pkg.get("version", "").lstrip("v")
                if name and ver:
                    deps[("Packagist", name, ver)] = True
                    dep_metadata[("Packagist", name, ver)] = {
                        "dep_type": "Direct (Dev)",
                        "introduced_by": "composer.lock (dev)",
                        "chain": "Direct (composer.lock dev)",
                        "in_bundle": False,
                        "is_dev": True,
                        "type": "direct",
                        "parent": None,
                    }
        except Exception:
            pass
    elif (root / "composer.json").exists():
        try:
            cj = json.loads((root / "composer.json").read_text(encoding="utf-8", errors="ignore"))
            for sec, is_dev, dep_type in (
                ("require", False, "Direct (Prod)"),
                ("require-dev", True, "Direct (Dev)"),
            ):
                for name, spec in (cj.get(sec) or {}).items():
                    if name == "php" or name.startswith(("ext-", "lib-", "composer-")):
                        continue
                    clean_v = re.sub(r"^[~^v= ]+", "", str(spec)).split()[0].lstrip("v")
                    if re.match(r"^\d+\.\d+\.\d+", clean_v):
                        deps.setdefault(("Packagist", name, clean_v), True)
                        dep_metadata.setdefault(("Packagist", name, clean_v), {
                            "dep_type": dep_type,
                            "introduced_by": "composer.json",
                            "chain": f"Direct ({sec})",
                            "in_bundle": False,
                            "is_dev": is_dev,
                            "type": "direct",
                            "parent": None,
                        })
        except Exception:
            pass

    # 8. Ruby: Gemfile.lock
    gem_lock = root / "Gemfile.lock"
    if gem_lock.exists():
        try:
            in_gem_specs = False
            for raw_line in gem_lock.read_text(encoding="utf-8", errors="ignore").splitlines():
                if raw_line.strip() == "GEM":
                    in_gem_specs = True
                    continue
                if in_gem_specs and raw_line and not raw_line.startswith(" "):
                    in_gem_specs = False
                    continue
                if in_gem_specs:
                    gm = re.match(r"^    ([a-zA-Z0-9_.\-]+)\s+\((\d+\.\d+\.\d+[^)]*)\)$", raw_line)
                    if gm:
                        r_name = gm.group(1)
                        r_ver = re.sub(r"-(?:x86|arm|aarch64|java|darwin|linux|mingw|mswin).*$", "", gm.group(2))
                        deps[("RubyGems", r_name, r_ver)] = True
                        dep_metadata.setdefault(("RubyGems", r_name, r_ver), {
                            "dep_type": "Transitive",
                            "introduced_by": "Gemfile.lock",
                            "chain": "Locked (Gemfile.lock)",
                            "in_bundle": False,
                            "is_dev": False,
                            "type": "transitive",
                            "parent": None,
                        })
        except Exception:
            pass

    # 9. Rust: Cargo.lock
    _parse_toml_pkg_lock(root / "Cargo.lock", "crates.io", lowercase_name=False)

    # 10. Java: pom.xml
    pom_xml = root / "pom.xml"
    if pom_xml.exists():
        try:
            pom_text = pom_xml.read_text(encoding="utf-8", errors="ignore")
            pom_text = re.sub(r"<!--.*?-->", "", pom_text, flags=re.DOTALL)
            for dep_blk in re.findall(r"<dependency>(.*?)</dependency>", pom_text, flags=re.DOTALL):
                gm = re.search(r"<groupId>\s*([^<\s]+)\s*</groupId>", dep_blk)
                am = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", dep_blk)
                vm = re.search(r"<version>\s*([^<\s]+)\s*</version>", dep_blk)
                if gm and am and vm:
                    ver = vm.group(1).strip()
                    if "${" in ver or not re.match(r"^\d+", ver):
                        continue
                    coord = f"{gm.group(1).strip()}:{am.group(1).strip()}"
                    sm = re.search(r"<scope>\s*([^<\s]+)\s*</scope>", dep_blk)
                    is_dev = bool(sm and sm.group(1).strip().lower() == "test")
                    deps[("Maven", coord, ver)] = True
                    dep_metadata.setdefault(("Maven", coord, ver), {
                        "dep_type": "Direct (Dev)" if is_dev else "Direct (Prod)",
                        "introduced_by": "pom.xml",
                        "chain": "Direct (pom.xml)",
                        "in_bundle": False,
                        "is_dev": is_dev,
                        "type": "direct",
                        "parent": None,
                    })
        except Exception:
            pass

    # 11. Elixir: mix.lock
    mix_lock = root / "mix.lock"
    if mix_lock.exists():
        try:
            for line in mix_lock.read_text(encoding="utf-8", errors="ignore").splitlines():
                mm = re.match(r'^\s*"([^"]+)"\s*:\s*\{:hex,\s*:[^,]+,\s*"([^"]+)"', line)
                if mm:
                    e_name, e_ver = mm.group(1), mm.group(2)
                    deps[("Hex", e_name, e_ver)] = True
                    dep_metadata.setdefault(("Hex", e_name, e_ver), {
                        "dep_type": "Transitive",
                        "introduced_by": "mix.lock",
                        "chain": "Locked (mix.lock)",
                        "in_bundle": False,
                        "is_dev": False,
                        "type": "transitive",
                        "parent": None,
                    })
        except Exception:
            pass

    return list(deps.keys()), dep_metadata


def query_osv_api(
    deps: List[Tuple[str, str, str]],
    dep_metadata: Optional[Dict[Tuple[str, str, str], Dict[str, Any]]] = None,
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """
    Query https://api.osv.dev/v1/querybatch in batches of 500 packages,
    then hydrate vulnerability details (CVE aliases, severity, summary).
    """
    if not deps:
        return [], None

    vulns_found: List[Dict[str, Any]] = []
    vuln_cache: Dict[str, Tuple[str, str, str, str]] = {}
    batch_size = 500

    for i in range(0, len(deps), batch_size):
        chunk = deps[i : i + batch_size]
        payload = {
            "queries": [
                {"package": {"ecosystem": eco, "name": name}, "version": ver}
                for eco, name, ver in chunk
            ]
        }
        req = urllib.request.Request(
            "https://api.osv.dev/v1/querybatch",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "security-remediation-scanner/1.0"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                resp_data = json.loads(resp.read().decode("utf-8"))
        except Exception as e:
            return [], f"OSV.dev API unreachable ({e})"

        results = resp_data.get("results", [])
        for (eco, pkg_name, pkg_ver), res_item in zip(chunk, results):
            if not res_item or "vulns" not in res_item:
                continue
            pkg_vulns = [
                v for v in res_item["vulns"]
                if v.get("id", "UNKNOWN").startswith(("CVE-", "GHSA-", "PYSEC-", "GO-", "RUSTSEC-", "EEF-", "OSV-", "BIT-", "GSD-"))
            ]
            # Cap hydration to 15 newest advisories per package to keep network latency bounded
            hydrate_cap = 15
            hydrate_set = {v.get("id") for v in pkg_vulns[-hydrate_cap:]}
            for v in pkg_vulns:
                vuln_id = v.get("id", "UNKNOWN")

                if vuln_id in vuln_cache:
                    cve_id, sev, summary, fixed_ver = vuln_cache[vuln_id]
                elif vuln_id not in hydrate_set:
                    cve_id = vuln_id
                    summary = f"OSV Advisory {vuln_id} (unhydrated; >{hydrate_cap} advisories on {pkg_name})"
                    sev = "MEDIUM"
                    fixed_ver = ""
                else:
                    cve_id = vuln_id
                    summary = f"OSV Advisory {vuln_id}"
                    sev = "MEDIUM"
                    fixed_ver = ""

                    # Hydrate CVE alias, severity, summary, and fixed version from OSV vuln endpoint
                    try:
                        detail_req = urllib.request.Request(
                            f"https://api.osv.dev/v1/vulns/{vuln_id}",
                            headers={"User-Agent": "security-remediation-scanner/1.0"},
                        )
                        with urllib.request.urlopen(detail_req, timeout=5) as d_resp:
                            d_data = json.loads(d_resp.read().decode("utf-8"))
                            aliases = d_data.get("aliases", [])
                            cves = [a for a in aliases if a.startswith("CVE-")]
                            if cves:
                                cve_id = f"{cves[0]} ({vuln_id})" if vuln_id != cves[0] else cves[0]
                            summary = (d_data.get("summary") or d_data.get("details", "")[:120] or summary).strip()
                            db_sev = d_data.get("database_specific", {}).get("severity", "")
                            if db_sev:
                                sev = str(db_sev).upper()
                                if sev == "MODERATE":
                                    sev = "MEDIUM"
                            fixed_candidates: List[str] = []
                            for aff in d_data.get("affected", []):
                                for rng in aff.get("ranges", []):
                                    for ev in rng.get("events", []):
                                        if "fixed" in ev:
                                            fixed_candidates.append(ev["fixed"])
                            if fixed_candidates:
                                cur_sv = parse_semver(pkg_ver)
                                best_fix = ""
                                if cur_sv:
                                    for cand in fixed_candidates:
                                        csv = parse_semver(cand)
                                        if csv and csv[0] == cur_sv[0] and csv[1] == cur_sv[1] and csv >= cur_sv:
                                            best_fix = cand
                                            break
                                    if not best_fix:
                                        for cand in fixed_candidates:
                                            csv = parse_semver(cand)
                                            if csv and csv >= cur_sv:
                                                best_fix = cand
                                                break
                                fixed_ver = best_fix or fixed_candidates[0]
                    except Exception:
                        pass

                    vuln_cache[vuln_id] = (cve_id, sev, summary, fixed_ver)

                meta = dep_metadata.get((eco, pkg_name, pkg_ver)) or dep_metadata.get(("npm", pkg_name, pkg_ver)) if dep_metadata else None
                if not meta and dep_metadata:
                    for (m_eco, m_name, m_ver), m_info in dep_metadata.items():
                        if m_name == pkg_name:
                            meta = m_info
                            break

                dep_type = meta.get("dep_type", "Transitive") if meta else "Transitive"
                intro = meta.get("introduced_by", "-") if meta else "-"
                in_bundle = meta.get("in_bundle", False) if meta else False

                fix_note = f" (Fix: >={fixed_ver})" if fixed_ver else ""
                vulns_found.append({
                    "package": pkg_name,
                    "severity": sev if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "MEDIUM",
                    "range": pkg_ver,
                    "dep_type": dep_type,
                    "introduced_by": intro,
                    "inBundle": in_bundle,
                    "fixAvailable": bool(fixed_ver),
                    "fixedIn": fixed_ver,
                    "via": f"[{cve_id}] {summary}{fix_note}",
                })

    return vulns_found, None


def check_offline_cve_db(
    deps: List[Tuple[str, str, str]],
    dep_metadata: Optional[Dict[Tuple[str, str, str], Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Check locked dependencies against built-in offline CVE rules & pre-release checks."""
    findings: List[Dict[str, Any]] = []
    for eco, name, ver in deps:
        parsed = parse_semver(ver)
        meta = dep_metadata.get((eco, name, ver)) if dep_metadata else None
        if not meta and dep_metadata:
            for (m_eco, m_name, m_ver), m_info in dep_metadata.items():
                if m_name == name:
                    meta = m_info
                    break

        dep_type = meta.get("dep_type", "Transitive") if meta else "Transitive"
        intro = meta.get("introduced_by", "-") if meta else "-"
        in_bundle = meta.get("in_bundle", False) if meta else False

        if parsed:
            for rule_eco, rule_pkg, max_ver, cve_id, sev, desc in OFFLINE_KNOWN_CVES:
                if eco == rule_eco and name == rule_pkg:
                    # Special handling for Next.js 15.x CVE-2025-29927 (< 15.2.3)
                    if rule_pkg == "next" and cve_id == "CVE-2025-29927" and parsed[0] == 15:
                        if parsed < (15, 2, 3):
                            findings.append({
                                "package": name,
                                "severity": sev,
                                "range": ver,
                                "dep_type": dep_type,
                                "introduced_by": intro,
                                "inBundle": in_bundle,
                                "fixAvailable": True,
                                "via": f"[{cve_id}] {desc}",
                            })
                    elif parsed < max_ver:
                        findings.append({
                            "package": name,
                            "severity": sev,
                            "range": ver,
                            "dep_type": dep_type,
                            "introduced_by": intro,
                            "inBundle": in_bundle,
                            "fixAvailable": True,
                            "via": f"[{cve_id}] {desc}",
                        })

        if any(k in name for k in ("auth", "neon", "jwt", "crypto", "sql", "pg", "next")) and (
            "-beta" in ver or "-alpha" in ver or "-rc" in ver
        ):
            findings.append({
                "package": name,
                "severity": "LOW",
                "range": ver,
                "dep_type": dep_type,
                "introduced_by": intro,
                "inBundle": in_bundle,
                "fixAvailable": True,
                "via": f"Pre-release version ({ver}) used in security-sensitive dependency",
            })

    return findings


# Offline runtime CVE floor: (runtime, cycle_prefix_or_none, max_vulnerable_exclusive, cve_id, severity, summary, fixed_ver)
OFFLINE_RUNTIME_CVES: List[Tuple[str, Optional[str], Tuple[int, int, int], str, str, str, str]] = [
    ("nodejs", "18", (18, 20, 8), "CVE-2025-23083", "HIGH", "Node.js 18.x multiple security vulnerabilities (<18.20.8)", "18.20.8"),
    ("nodejs", "20", (20, 19, 0), "CVE-2025-23083", "HIGH", "Node.js 20.x path/permission/HTTP security fixes (<20.19.0)", "20.19.0"),
    ("nodejs", "22", (22, 23, 4), "CVE-2026-111497", "HIGH", "Node.js 22.x Brotli decoder buffer overflow and security fixes (<22.23.4)", "22.23.4"),
    ("nodejs", "24", (24, 22, 1), "CVE-2026-111497", "HIGH", "Node.js 24.x Brotli decoder buffer overflow and security fixes (<24.22.1)", "24.22.1"),
    ("go", "1.22", (1, 22, 12), "GO-2025-3420", "HIGH", "Go 1.22 stdlib security vulnerabilities (<1.22.12)", "1.22.12"),
    ("go", "1.23", (1, 23, 8), "GO-2025-3563", "HIGH", "Go 1.23 stdlib security vulnerabilities (<1.23.8)", "1.23.8"),
    ("go", "1.24", (1, 24, 2), "GO-2025-3563", "HIGH", "Go 1.24 stdlib security vulnerabilities (<1.24.2)", "1.24.2"),
    ("go", "1.27", (1, 27, 4), "GO-2026-6859", "MEDIUM", "Go 1.27 stdlib security fix (<1.27.4)", "1.27.4"),
    ("python", "3.11", (3, 11, 11), "CVE-2024-6232", "HIGH", "CPython tarfile ReDoS & venv activation injection (<3.11.11)", "3.11.11"),
    ("python", "3.12", (3, 12, 8), "CVE-2024-6232", "HIGH", "CPython tarfile ReDoS & venv activation injection (<3.12.8)", "3.12.8"),
    ("php", "8.2", (8, 2, 20), "CVE-2024-4577", "CRITICAL", "PHP CGI argument injection & security fixes (<8.2.20)", "8.2.20"),
    ("php", "8.3", (8, 3, 8), "CVE-2024-4577", "CRITICAL", "PHP CGI argument injection & security fixes (<8.3.8)", "8.3.8"),
    ("ruby", "3.2", (3, 2, 6), "CVE-2024-49761", "HIGH", "Ruby REXML ReDoS vulnerability (<3.2.6)", "3.2.6"),
    ("ruby", "3.3", (3, 3, 6), "CVE-2024-49761", "HIGH", "Ruby REXML ReDoS vulnerability (<3.3.6)", "3.3.6"),
]

# Offline End-of-Life cycle table: {runtime: {cycle: (eol_date_iso, recommended_upgrade)}}
OFFLINE_RUNTIME_EOL: Dict[str, Dict[str, Tuple[str, str]]] = {
    "nodejs": {
        "14": ("2023-04-30", "22 or 24"),
        "16": ("2023-09-11", "22 or 24"),
        "18": ("2025-04-30", "22 or 24"),
        "19": ("2023-06-01", "22 or 24"),
        "20": ("2026-04-30", "22 or 24"),
        "21": ("2024-06-01", "22 or 24"),
        "23": ("2025-06-01", "24"),
    },
    "go": {
        "1.19": ("2023-08-08", "1.26 or 1.27"),
        "1.20": ("2024-02-06", "1.26 or 1.27"),
        "1.21": ("2024-08-13", "1.26 or 1.27"),
        "1.22": ("2025-02-11", "1.26 or 1.27"),
        "1.23": ("2025-08-12", "1.26 or 1.27"),
        "1.24": ("2026-02-10", "1.26 or 1.27"),
        "1.25": ("2026-08-19", "1.26 or 1.27"),
    },
    "python": {
        "3.7": ("2023-06-27", "3.12+"),
        "3.8": ("2024-10-07", "3.12+"),
        "3.9": ("2025-10-31", "3.12+"),
        "3.10": ("2026-10-31", "3.12+"),
    },
    "php": {
        "7.4": ("2022-11-28", "8.3 or 8.4"),
        "8.0": ("2023-11-26", "8.3 or 8.4"),
        "8.1": ("2025-12-31", "8.3 or 8.4"),
    },
    "ruby": {
        "3.0": ("2024-04-23", "3.3+"),
        "3.1": ("2025-03-31", "3.3+"),
        "3.2": ("2026-03-31", "3.3+"),
    },
    "java": {
        "8": ("2030-12-31", "21 or 25"),
        "9": ("2018-03-20", "21 or 25"),
        "10": ("2018-09-25", "21 or 25"),
        "12": ("2019-09-17", "21 or 25"),
        "13": ("2020-03-17", "21 or 25"),
        "14": ("2020-09-15", "21 or 25"),
        "15": ("2021-03-16", "21 or 25"),
        "16": ("2021-09-14", "21 or 25"),
        "18": ("2022-09-20", "21 or 25"),
        "19": ("2023-03-21", "21 or 25"),
        "20": ("2023-09-19", "21 or 25"),
        "22": ("2024-09-17", "21 or 25"),
        "23": ("2025-03-18", "21 or 25"),
        "24": ("2025-09-16", "25"),
    },
}

_DOCKER_IMAGE_RUNTIME_MAP = {
    "node": "nodejs",
    "golang": "go",
    "python": "python",
    "php": "php",
    "ruby": "ruby",
    "openjdk": "java",
    "eclipse-temurin": "java",
    "amazoncorretto": "java",
    "zulu-openjdk": "java",
    "sapmachine": "java",
}


def _make_runtime_entry(runtime: str, raw_ver: str, source: str) -> Optional[Dict[str, Any]]:
    v = raw_ver.strip().lstrip("vV")
    m3 = re.match(r"^(\d+)\.(\d+)\.(\d+)(?:[-_+p].*)?$", v)
    if m3:
        maj, mino, pat = m3.group(1), m3.group(2), m3.group(3)
        cycle = maj if runtime in ("nodejs", "java") else f"{maj}.{mino}"
        return {
            "runtime": runtime,
            "version": f"{maj}.{mino}.{pat}",
            "cycle": cycle,
            "exact": True,
            "source": source,
        }
    m2 = re.match(r"^(\d+)\.(\d+)(?:[-_+].*)?$", v)
    if m2:
        maj, mino = m2.group(1), m2.group(2)
        cycle = maj if runtime in ("nodejs", "java") else f"{maj}.{mino}"
        return {
            "runtime": runtime,
            "version": f"{maj}.{mino}",
            "cycle": cycle,
            "exact": False,
            "source": source,
        }
    m1 = re.match(r"^(\d+)(?:[-_+].*)?$", v)
    if m1:
        maj = m1.group(1)
        return {
            "runtime": runtime,
            "version": maj,
            "cycle": maj,
            "exact": False,
            "source": source,
        }
    return None


def detect_runtimes(root: Path) -> List[Dict[str, Any]]:
    """Detect pinned or cycle-scoped language runtimes across Dockerfiles and version manifests."""
    runtimes: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str, str]] = set()

    def _add(rt: str, ver: str, src: str, force_exact: Optional[bool] = None) -> None:
        entry = _make_runtime_entry(rt, ver, src)
        if not entry:
            return
        if force_exact is not None:
            entry["exact"] = force_exact
        key = (entry["runtime"], entry["version"], entry["source"])
        if key not in seen:
            seen.add(key)
            runtimes.append(entry)

    # 1. Dockerfiles (depth <= 3)
    dockerfiles: List[Path] = []

    def _collect_dfs(directory: Path, depth: int = 0) -> None:
        if depth > 3:
            return
        try:
            for entry in sorted(directory.iterdir()):
                if entry.is_file() and (entry.name == "Dockerfile" or entry.name.startswith("Dockerfile.")):
                    dockerfiles.append(entry)
                elif entry.is_dir() and entry.name not in IGNORE_DIRS and not entry.name.startswith("."):
                    _collect_dfs(entry, depth + 1)
        except Exception:
            pass

    _collect_dfs(root)
    for df in dockerfiles:
        try:
            df_content = df.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        rel_df = str(df.relative_to(root)).replace("\\", "/")
        top_args: Dict[str, str] = {}
        for line in df_content.splitlines():
            st = line.strip()
            if st.upper().startswith("FROM "):
                break
            am = re.match(r"^ARG\s+([A-Za-z_][A-Za-z0-9_]*)=(.+)$", st, re.IGNORECASE)
            if am:
                top_args[am.group(1)] = am.group(2).strip().strip('"').strip("'")

        stages = _parse_dockerfile_stages(df_content)
        stage_names = {s["name"] for s in stages if s["name"]}
        for idx, st in enumerate(stages):
            img = st["from_image"]
            if img.lower() in stage_names:
                continue
            for k, val in top_args.items():
                img = img.replace(f"${{{k}}}", val).replace(f"${k}", val)
            img = img.split("@", 1)[0]
            if ":" not in img:
                continue
            repo_part, tag_part = img.rsplit(":", 1)
            repo_name = repo_part.split("/")[-1].lower()
            rt_name = _DOCKER_IMAGE_RUNTIME_MAP.get(repo_name)
            if rt_name:
                role = "runtime stage" if idx == len(stages) - 1 else "builder stage"
                _add(rt_name, tag_part, f"{rel_df} ({role})")

    # 2. Node.js: .nvmrc, .node-version, package.json
    for fname in (".nvmrc", ".node-version"):
        p = root / fname
        if p.exists():
            val = p.read_text(encoding="utf-8", errors="ignore").strip().splitlines()[0].strip() if p.read_text(encoding="utf-8", errors="ignore").strip() else ""
            if val and not val.lower().startswith(("lts", "node")):
                _add("nodejs", val, fname)

    pkg_json = root / "package.json"
    if pkg_json.exists():
        try:
            pj = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
            volta_node = (pj.get("volta") or {}).get("node")
            if isinstance(volta_node, str):
                _add("nodejs", volta_node, "package.json (volta.node)")
            eng_node = (pj.get("engines") or {}).get("node")
            if isinstance(eng_node, str):
                es = eng_node.strip()
                m_exact = re.match(r"^=?v?(\d+\.\d+\.\d+)$", es)
                m_cycle = re.match(r"^(?:\^|~|v)?(\d+)(?:\.(?:\d+|x|\*))?(?:\.(?:\d+|x|\*))?$", es)
                if m_exact:
                    _add("nodejs", m_exact.group(1), "package.json (engines.node)", force_exact=True)
                elif m_cycle:
                    _add("nodejs", m_cycle.group(1), "package.json (engines.node)", force_exact=False)
        except Exception:
            pass

    # 3. Go: go.mod, .go-version
    go_mod = root / "go.mod"
    if go_mod.exists():
        try:
            gm_text = go_mod.read_text(encoding="utf-8", errors="ignore")
            tc_m = re.search(r"(?m)^toolchain\s+go(\d+\.\d+(?:\.\d+)?)", gm_text)
            go_m = re.search(r"(?m)^go\s+(\d+\.\d+(?:\.\d+)?)", gm_text)
            if tc_m:
                _add("go", tc_m.group(1), "go.mod (toolchain)")
            elif go_m:
                _add("go", go_m.group(1), "go.mod")
        except Exception:
            pass
    if (root / ".go-version").exists():
        val = (root / ".go-version").read_text(encoding="utf-8", errors="ignore").strip()
        if val:
            _add("go", val.lstrip("go"), ".go-version")

    # 4. Python: .python-version, runtime.txt, Pipfile, pyproject.toml
    if (root / ".python-version").exists():
        val = (root / ".python-version").read_text(encoding="utf-8", errors="ignore").strip().splitlines()[0].strip() if (root / ".python-version").read_text(encoding="utf-8", errors="ignore").strip() else ""
        if val:
            _add("python", val, ".python-version")
    if (root / "runtime.txt").exists():
        rt_txt = (root / "runtime.txt").read_text(encoding="utf-8", errors="ignore")
        pm = re.search(r"python-(\d+\.\d+(?:\.\d+)?)", rt_txt)
        if pm:
            _add("python", pm.group(1), "runtime.txt")
    if (root / "Pipfile").exists():
        pf_txt = (root / "Pipfile").read_text(encoding="utf-8", errors="ignore")
        pf_full = re.search(r'python_full_version\s*=\s*["\'](\d+\.\d+\.\d+)["\']', pf_txt)
        pf_short = re.search(r'python_version\s*=\s*["\'](\d+\.\d+)["\']', pf_txt)
        if pf_full:
            _add("python", pf_full.group(1), "Pipfile")
        elif pf_short:
            _add("python", pf_short.group(1), "Pipfile")
    if (root / "pyproject.toml").exists():
        pp_txt = (root / "pyproject.toml").read_text(encoding="utf-8", errors="ignore")
        rm = re.search(r'requires-python\s*=\s*["\']([^"\']+)["\']', pp_txt)
        if rm:
            spec = rm.group(1).strip()
            me = re.match(r"^==\s*(\d+\.\d+\.\d+)$", spec)
            mc = re.match(r"^(?:==|~=|)\s*(\d+\.\d+)(?:\.\*|\.0)?$", spec)
            if me:
                _add("python", me.group(1), "pyproject.toml", force_exact=True)
            elif mc:
                _add("python", mc.group(1), "pyproject.toml", force_exact=False)

    # 5. PHP: .php-version, composer.json
    if (root / ".php-version").exists():
        val = (root / ".php-version").read_text(encoding="utf-8", errors="ignore").strip()
        if val:
            _add("php", val, ".php-version")
    if (root / "composer.json").exists():
        try:
            cj = json.loads((root / "composer.json").read_text(encoding="utf-8", errors="ignore"))
            plat_php = ((cj.get("config") or {}).get("platform") or {}).get("php")
            req_php = (cj.get("require") or {}).get("php")
            if isinstance(plat_php, str):
                _add("php", plat_php, "composer.json (platform.php)")
            elif isinstance(req_php, str):
                rs = req_php.strip()
                me = re.match(r"^=?v?(\d+\.\d+\.\d+)$", rs)
                mc = re.match(r"^~(\d+\.\d+)(?:\.\d+)?$|^(\d+\.\d+)\.\*$", rs)
                if me:
                    _add("php", me.group(1), "composer.json (require.php)", force_exact=True)
                elif mc:
                    _add("php", mc.group(1) or mc.group(2), "composer.json (require.php)", force_exact=False)
        except Exception:
            pass

    # 6. Ruby: Gemfile.lock, Gemfile, .ruby-version
    if (root / "Gemfile.lock").exists():
        gl_txt = (root / "Gemfile.lock").read_text(encoding="utf-8", errors="ignore")
        rm = re.search(r"RUBY VERSION\s*\n\s+ruby\s+(\d+\.\d+\.\d+)", gl_txt)
        if rm:
            _add("ruby", rm.group(1), "Gemfile.lock")
    if (root / ".ruby-version").exists():
        val = (root / ".ruby-version").read_text(encoding="utf-8", errors="ignore").strip()
        if val:
            _add("ruby", re.sub(r"^ruby-", "", val), ".ruby-version")
    if (root / "Gemfile").exists():
        gf_txt = (root / "Gemfile").read_text(encoding="utf-8", errors="ignore")
        gm = re.search(r"""(?m)^\s*ruby\s+["'](\d+\.\d+(?:\.\d+)?)["']""", gf_txt)
        if gm:
            _add("ruby", gm.group(1), "Gemfile")

    # 7. Java: .java-version, .sdkmanrc, pom.xml
    if (root / ".java-version").exists():
        val = (root / ".java-version").read_text(encoding="utf-8", errors="ignore").strip()
        if val:
            _add("java", val, ".java-version")
    if (root / ".sdkmanrc").exists():
        sd_txt = (root / ".sdkmanrc").read_text(encoding="utf-8", errors="ignore")
        sm = re.search(r"(?m)^java=(?:[a-zA-Z0-9_.\-]*?-)?(\d+(?:\.\d+\.\d+)?)", sd_txt)
        if sm:
            _add("java", sm.group(1), ".sdkmanrc")
    if (root / "pom.xml").exists():
        pom_txt = (root / "pom.xml").read_text(encoding="utf-8", errors="ignore")
        jm = re.search(r"<(?:java\.version|maven\.compiler\.release|maven\.compiler\.source)>\s*(\d+(?:\.\d+\.\d+)?)\s*</", pom_txt)
        if jm:
            jv = jm.group(1)
            if jv.startswith("1."):
                jv = jv[2:]
            _add("java", jv, "pom.xml")

    # 8. .tool-versions (asdf / mise)
    tv = root / ".tool-versions"
    if tv.exists():
        tv_map = {"nodejs": "nodejs", "node": "nodejs", "golang": "go", "go": "go", "python": "python", "php": "php", "ruby": "ruby", "java": "java"}
        for line in tv.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.strip().split()
            if len(parts) >= 2 and parts[0].lower() in tv_map:
                _add(tv_map[parts[0].lower()], parts[1], ".tool-versions")

    return runtimes


def _eval_semver_term(ver: Tuple[int, int, int], term: str) -> bool:
    t = term.strip()
    if not t:
        return True
    mx = re.match(r"^(\d+)\.(?:x|X|\*)(?:\.(?:x|X|\*))?$", t)
    if mx:
        return ver[0] == int(mx.group(1))
    mx2 = re.match(r"^(\d+)\.(\d+)\.(?:x|X|\*)$", t)
    if mx2:
        return ver[0] == int(mx2.group(1)) and ver[1] == int(mx2.group(2))
    mc = re.match(r"^\^(\d+)\.(\d+)\.(\d+)$", t)
    if mc:
        tgt = (int(mc.group(1)), int(mc.group(2)), int(mc.group(3)))
        return ver >= tgt and ver[0] == tgt[0]
    mt = re.match(r"^~(\d+)\.(\d+)\.(\d+)$", t)
    if mt:
        tgt = (int(mt.group(1)), int(mt.group(2)), int(mt.group(3)))
        return ver >= tgt and ver[0] == tgt[0] and ver[1] == tgt[1]
    mo = re.match(r"^(<=|>=|<|>|=)?v?(\d+)\.(\d+)(?:\.(\d+))?$", t)
    if mo:
        op = mo.group(1) or "="
        tgt = (int(mo.group(2)), int(mo.group(3)), int(mo.group(4) or 0))
        if op == "<":
            return ver < tgt
        if op == "<=":
            return ver <= tgt
        if op == ">":
            return ver > tgt
        if op == ">=":
            return ver >= tgt
        return ver == tgt
    return False


def _eval_semver_expr(ver: Tuple[int, int, int], expr: str) -> bool:
    if not expr or expr.strip().lower() in ("none", "n/a"):
        return False
    for clause in expr.split("||"):
        terms = [x for x in clause.strip().split() if x]
        if terms and all(_eval_semver_term(ver, t) for t in terms):
            return True
    return False


def _match_node_wg_advisory(
    ver_tuple: Tuple[int, int, int],
    vulnerable_expr: str,
    patched_expr: str,
) -> Optional[str]:
    """Return fixed version string if ver_tuple is vulnerable and not patched, else None."""
    if not _eval_semver_expr(ver_tuple, vulnerable_expr):
        return None
    if patched_expr and patched_expr.strip().lower() not in ("none", "<0.0.0"):
        if _eval_semver_expr(ver_tuple, patched_expr):
            return None
        # Pick matching major's patched version
        for clause in patched_expr.split("||"):
            m = re.search(r"(\d+\.\d+\.\d+)", clause)
            if m and int(m.group(1).split(".")[0]) == ver_tuple[0]:
                return m.group(1)
        m_any = re.search(r"(\d+\.\d+\.\d+)", patched_expr)
        return m_any.group(1) if m_any else ""
    return ""


def audit_runtimes(
    runtimes: List[Dict[str, Any]],
    use_live: bool = True,
) -> Tuple[List[Dict[str, Any]], List[str], List[str]]:
    """Audit detected runtimes against live security feeds + offline CVE/EOL floors."""
    vulns: List[Dict[str, Any]] = []
    notes: List[str] = []
    sources: List[str] = []
    if not runtimes:
        return vulns, notes, sources

    today_iso = date.today().isoformat()
    rt_types = {r["runtime"] for r in runtimes}

    # 1. Node.js Security-WG live feed (exact Node versions only)
    node_exact = [r for r in runtimes if r["runtime"] == "nodejs" and r["exact"]]
    if use_live and node_exact:
        try:
            req = urllib.request.Request(
                "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json",
                headers={"User-Agent": "security-remediation-scanner/1.0"},
            )
            with urllib.request.urlopen(req, timeout=8) as resp:
                wg_data = json.loads(resp.read().decode("utf-8"))
            sources.append("Node.js Security WG")
            for rt in node_exact:
                vt = parse_semver(rt["version"])
                if not vt:
                    continue
                matched: List[Dict[str, Any]] = []
                for adv in wg_data.values():
                    if not isinstance(adv, dict):
                        continue
                    fixed = _match_node_wg_advisory(vt, str(adv.get("vulnerable", "")), str(adv.get("patched", "")))
                    if fixed is None:
                        continue
                    cves = adv.get("cve") or []
                    cve_id = cves[0] if cves else "NODE-SEC"
                    sev = str(adv.get("severity") or "MEDIUM").upper()
                    if sev not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                        sev = "MEDIUM"
                    desc = str(adv.get("description") or adv.get("overview") or "Node.js core security advisory").splitlines()[0][:120]
                    fix_note = f" (Fix: >={fixed})" if fixed else ""
                    matched.append({
                        "package": "runtime:nodejs",
                        "severity": sev,
                        "range": rt["version"],
                        "dep_type": "Runtime",
                        "introduced_by": rt["source"],
                        "inBundle": False,
                        "fixAvailable": bool(fixed),
                        "fixedIn": fixed,
                        "via": f"[{cve_id}] {desc}{fix_note}",
                    })
                # Cap per runtime pin to 15 newest advisories
                vulns.extend(matched[-15:])
        except Exception as e:
            notes.append(f"Node.js Security WG feed unreachable ({e}); using offline Node.js runtime CVE floor.")

    # 2. Go stdlib live advisories via OSV.dev (exact Go versions only)
    go_exact = [r for r in runtimes if r["runtime"] == "go" and r["exact"]]
    if use_live and go_exact:
        go_deps = [("Go", "stdlib", r["version"]) for r in go_exact]
        go_meta = {
            ("Go", "stdlib", r["version"]): {"dep_type": "Runtime", "introduced_by": r["source"], "in_bundle": False}
            for r in go_exact
        }
        go_vulns, go_err = query_osv_api(go_deps, go_meta)
        if go_err:
            notes.append(f"Go stdlib OSV check fallback: {go_err}")
        else:
            sources.append("OSV.dev Go/stdlib")
            for gv in go_vulns:
                gv["package"] = "runtime:go"
                vulns.append(gv)

    # 3. EOL & Outdated Patch check via endoflife.date API (with offline fallback)
    eol_product_map = {
        "nodejs": "nodejs",
        "go": "go",
        "python": "python",
        "php": "php",
        "ruby": "ruby",
        "java": "eclipse-temurin",
    }
    eol_fetched: Dict[str, List[Dict[str, Any]]] = {}
    if use_live:
        for rt_name in sorted(rt_types):
            prod = eol_product_map.get(rt_name)
            if not prod:
                continue
            try:
                req = urllib.request.Request(
                    f"https://endoflife.date/api/{prod}.json",
                    headers={"User-Agent": "security-remediation-scanner/1.0"},
                )
                with urllib.request.urlopen(req, timeout=6) as resp:
                    eol_fetched[rt_name] = json.loads(resp.read().decode("utf-8"))
            except Exception:
                pass
        if eol_fetched:
            sources.append("endoflife.date")

    for rt in runtimes:
        rt_name = rt["runtime"]
        rt_pkg = f"runtime:{rt_name}"
        cycle = rt["cycle"]
        cycles_data = eol_fetched.get(rt_name)
        is_eol = False
        eol_date_str = ""
        cycle_latest = ""
        active_upgrade = ""

        if cycles_data:
            active_cycles = [
                c.get("cycle", "") for c in cycles_data
                if c.get("eol") is False or (isinstance(c.get("eol"), str) and c["eol"] >= today_iso)
            ]
            active_upgrade = active_cycles[0] if active_cycles else ""
            for c in cycles_data:
                if str(c.get("cycle", "")) == cycle:
                    eol_val = c.get("eol")
                    cycle_latest = str(c.get("latest", "")).split("+")[0]
                    if eol_val is True or (isinstance(eol_val, str) and eol_val < today_iso):
                        is_eol = True
                        eol_date_str = eol_val if isinstance(eol_val, str) else "EOL"
                    break
        else:
            off_eol = OFFLINE_RUNTIME_EOL.get(rt_name, {}).get(cycle)
            if off_eol and off_eol[0] < today_iso:
                is_eol = True
                eol_date_str, active_upgrade = off_eol

        if is_eol:
            fix_hint = f" (Fix: upgrade to {active_upgrade})" if active_upgrade else ""
            vulns.append({
                "package": rt_pkg,
                "severity": "HIGH",
                "range": rt["version"],
                "dep_type": "Runtime",
                "introduced_by": rt["source"],
                "inBundle": False,
                "fixAvailable": bool(active_upgrade),
                "fixedIn": active_upgrade,
                "via": f"[{rt_name.upper()}-EOL] {rt_name} {cycle}.x reached End-of-Life on {eol_date_str}{fix_hint}",
            })
        elif rt["exact"] and rt_name in ("python", "php", "ruby", "java") and cycle_latest:
            pv = parse_semver(rt["version"])
            pl = parse_semver(cycle_latest)
            has_specific_cve = any(v["package"] == rt_pkg and v["range"] == rt["version"] for v in vulns)
            if pv and pl and pv < pl and not has_specific_cve:
                vulns.append({
                    "package": rt_pkg,
                    "severity": "MEDIUM",
                    "range": rt["version"],
                    "dep_type": "Runtime",
                    "introduced_by": rt["source"],
                    "inBundle": False,
                    "fixAvailable": True,
                    "fixedIn": cycle_latest,
                    "via": f"[{rt_name.upper()}-OUTDATED] Pinned {rt_name} {rt['version']} is behind latest patch {cycle_latest} in {cycle}.x (Fix: >={cycle_latest})",
                })

    # 4. Offline runtime CVE floor (exact pins only, deduplicated against live findings)
    for rt in runtimes:
        if not rt["exact"]:
            continue
        vt = parse_semver(rt["version"])
        if not vt:
            continue
        rt_pkg = f"runtime:{rt['runtime']}"
        for r_name, r_cycle, max_ver, cve_id, sev, desc, fixed_ver in OFFLINE_RUNTIME_CVES:
            if r_name != rt["runtime"]:
                continue
            if r_cycle and rt["cycle"] != r_cycle:
                continue
            if vt < max_ver:
                already_reported = any(
                    v["package"] == rt_pkg and v["range"] == rt["version"] and cve_id in v["via"]
                    for v in vulns
                )
                if not already_reported:
                    vulns.append({
                        "package": rt_pkg,
                        "severity": sev,
                        "range": rt["version"],
                        "dep_type": "Runtime",
                        "introduced_by": rt["source"],
                        "inBundle": False,
                        "fixAvailable": True,
                        "fixedIn": fixed_ver,
                        "via": f"[{cve_id}] {desc} (Fix: >={fixed_ver})",
                    })

    if not use_live:
        sources.append("Offline Runtime CVE & EOL DB")

    return vulns, notes, sources


def run_dependency_audit(root: Path, use_osv: bool = True) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "source": "none",
        "vulnerabilities": [],
        "notes": [],
        "runtimes": [],
    }
    sources_used: List[str] = []

    # 0. Extract locked dependencies and lineage metadata upfront
    locked_deps, dep_metadata = extract_locked_dependencies(root)
    if locked_deps:
        result["total_locked_packages"] = len(locked_deps)

    detected_runtimes = detect_runtimes(root)
    result["runtimes"] = detected_runtimes

    # 1. Try native CLI tools if available (npm / pnpm / pip-audit / govulncheck / composer)
    if (root / "package-lock.json").exists():
        try:
            proc = subprocess.run(
                ["npm", "audit", "--json"],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=20,
            )
            if proc.stdout:
                data = json.loads(proc.stdout)
                if "vulnerabilities" in data and isinstance(data["vulnerabilities"], dict):
                    sources_used.append("npm audit")
                    for pkg_name, info in data["vulnerabilities"].items():
                        sev = str(info.get("severity", "info")).upper()
                        via = info.get("via", [])
                        via_titles = [
                            f"[{v.get('cve', v.get('source', 'ADVISORY'))}] {v.get('title', '')}".strip()
                            if isinstance(v, dict)
                            else str(v)
                            for v in via
                        ]
                        nodes = info.get("nodes", [])
                        is_direct = info.get("isDirect", False)
                        is_dev = bool(info.get("isDev"))
                        in_b = False
                        if nodes:
                            node = nodes[0]
                            parts = node.split("node_modules/")
                            if len(parts) > 2:
                                p_pkg = parts[-2].rstrip("/")
                                dep_type = "Bundled (inBundle)"
                                intro = f"{p_pkg} (via {node})"
                                in_b = True
                            elif len(parts) == 2 and not is_direct:
                                dep_type = "Transitive"
                                intro = node
                            else:
                                dep_type = "Direct (Dev)" if is_dev else "Direct (Prod)"
                                intro = "-"
                        else:
                            dep_type = "Direct (Dev)" if is_dev else ("Direct (Prod)" if is_direct else "Transitive")
                            intro = "-"

                        # Enrich from dep_metadata if available
                        meta = None
                        for k, v in dep_metadata.items():
                            if k[0] == "npm" and k[1] == pkg_name:
                                meta = v
                                break
                        if meta:
                            dep_type = meta.get("dep_type", dep_type)
                            intro = meta.get("introduced_by", intro)
                            in_b = meta.get("in_bundle", in_b)

                        result["vulnerabilities"].append({
                            "package": pkg_name,
                            "severity": sev,
                            "range": info.get("range", ""),
                            "dep_type": dep_type,
                            "introduced_by": intro,
                            "inBundle": in_b,
                            "fixAvailable": bool(info.get("fixAvailable")),
                            "via": ", ".join(via_titles[:3]),
                        })
        except Exception as e:
            result["notes"].append(f"Native CLI `npm audit` unavailable in environment ({e}); using direct lockfile + OSV/CVE engine.")

    if (root / "requirements.txt").exists() or (root / "pyproject.toml").exists():
        try:
            proc = subprocess.run(
                ["pip-audit", "--format", "json"],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=20,
            )
            if proc.returncode in (0, 1) and proc.stdout:
                data = json.loads(proc.stdout)
                sources_used.append("pip-audit")
                for dep in data.get("dependencies", []):
                    for v in dep.get("vulns", []):
                        aliases = v.get("aliases", [])
                        cve = next((a for a in aliases if a.startswith("CVE-")), v.get("id", "PYSEC"))
                        result["vulnerabilities"].append({
                            "package": dep.get("name", ""),
                            "severity": "HIGH",
                            "range": dep.get("version", ""),
                            "dep_type": "Direct (Prod)",
                            "introduced_by": "requirements.txt",
                            "inBundle": False,
                            "fixAvailable": bool(v.get("fix_versions")),
                            "via": f"[{cve}] {v.get('description', '')[:120]}",
                        })
        except Exception:
            pass

    if (root / "go.mod").exists():
        try:
            proc = subprocess.run(
                ["govulncheck", "-json", "./..."],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=25,
            )
            if proc.stdout and '"osv"' in proc.stdout:
                sources_used.append("govulncheck")
        except Exception:
            pass

    if (root / "composer.lock").exists():
        try:
            proc = subprocess.run(
                ["composer", "audit", "--format=json"],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=20,
            )
            if proc.stdout:
                data = json.loads(proc.stdout)
                advisories = data.get("advisories", {})
                if isinstance(advisories, dict):
                    sources_used.append("composer audit")
                    for pkg_name, adv_list in advisories.items():
                        for adv in adv_list:
                            result["vulnerabilities"].append({
                                "package": pkg_name,
                                "severity": str(adv.get("severity", "HIGH")).upper(),
                                "range": adv.get("affectedVersions", ""),
                                "dep_type": "Direct (Prod)",
                                "introduced_by": "composer.lock",
                                "inBundle": False,
                                "fixAvailable": True,
                                "via": f"[{adv.get('cve', adv.get('advisoryId', 'CVE'))}] {adv.get('title', '')}",
                            })
        except Exception:
            pass

    # 2. Query OSV.dev API + Offline Known CVE DB
    if locked_deps:
        if use_osv:
            osv_vulns, osv_err = query_osv_api(locked_deps, dep_metadata)
            if osv_err:
                result["notes"].append(f"OSV.dev live API fallback: {osv_err}; using built-in Offline CVE Database.")
            else:
                sources_used.append("OSV.dev CVE API")
                result["vulnerabilities"].extend(osv_vulns)

        offline_vulns = check_offline_cve_db(locked_deps, dep_metadata)
        sources_used.append("Offline CVE & Lockfile DB")
        # Deduplicate by (package, via)
        existing_keys = {(v["package"], v["via"]) for v in result["vulnerabilities"]}
        for ov in offline_vulns:
            if (ov["package"], ov["via"]) not in existing_keys:
                result["vulnerabilities"].append(ov)

    # 3. Runtime CVE & EOL Audit (Node.js, Go, Python, PHP, Ruby, Java)
    if detected_runtimes:
        rt_vulns, rt_notes, rt_sources = audit_runtimes(detected_runtimes, use_live=use_osv)
        result["notes"].extend(rt_notes)
        for s in rt_sources:
            if s not in sources_used:
                sources_used.append(s)
        existing_keys = {(v["package"], v["range"], v["via"]) for v in result["vulnerabilities"]}
        for rv in rt_vulns:
            k = (rv["package"], rv["range"], rv["via"])
            if k not in existing_keys:
                existing_keys.add(k)
                result["vulnerabilities"].append(rv)

    result["source"] = " + ".join(sources_used) if sources_used else "none"
    return result


def scan_route_auth_and_idor(root: Path, rel_path: str, content: str, lines: List[str]) -> List[Dict[str, Any]]:
    """Heuristic analyzer for Next.js App Router API routes & Server Actions."""
    findings = []
    is_api_route = (
        ("app/api/" in rel_path or "pages/api/" in rel_path)
        and os.path.basename(rel_path).startswith(("route.", "index."))
    )
    is_auth_handler = "api/auth/" in rel_path

    if is_api_route and not is_auth_handler:
        delegates_to_actions = "src/actions/" in content or "@/actions/" in content
        has_auth_check = any(
            token in content
            for token in ("getSession", "getServerSession", "auth(", "currentUser", "verifyToken", "requireAuth", "session")
        )
        if not has_auth_check and not delegates_to_actions:
            findings.append({
                "severity": "HIGH",
                "rule_id": "SAST-AUTH-001",
                "title": "API Route appears to lack session/authentication check",
                "file": rel_path,
                "line": 1,
                "snippet": "No session verification (`getSession`, `auth`, etc.) detected in API route.",
            })

    # Check Server Actions ("use server") for functions mutating by ID without workspace/org ownership check
    is_server_action = '"use server"' in content[:200] or "'use server'" in content[:200]
    if is_server_action:
        func_pattern = re.compile(r"export\s+async\s+function\s+([a-zA-Z0-9_]+)\s*\(")
        func_starts = []
        for idx, line in enumerate(lines):
            m = func_pattern.search(line)
            if m:
                func_starts.append((idx, m.group(1)))
        for i, (start_idx, func_name) in enumerate(func_starts):
            end_idx = func_starts[i + 1][0] if i + 1 < len(func_starts) else len(lines)
            func_body = "\n".join(lines[start_idx:end_idx])
            has_mut_by_id = (
                (".update(" in func_body or ".delete(" in func_body)
                and '.eq("id",' in func_body
            )
            has_ownership_check = any(
                chk in func_body
                for chk in (
                    "requireWorkspaceMember",
                    "requireOrganizationAdmin",
                    "requireOrganizationMember",
                    "getWorkspaceUserRole",
                    "SYSTEM_SUPER_ADMIN",
                    "isSuperAdmin",
                    '.eq("user_id",',
                    '.eq("userId",',
                    "inv.email",
                )
            )
            if has_mut_by_id and not has_ownership_check:
                findings.append({
                    "severity": "HIGH",
                    "rule_id": "SAST-IDOR-002",
                    "title": f"Server Action `{func_name}()` mutates record by ID without ownership/membership verification",
                    "file": rel_path,
                    "line": start_idx + 1,
                    "snippet": lines[start_idx].strip()[:140],
                })

    # Check Drizzle ORM `.update(...)` or `.delete(...)` with `.where(eq(...id...))` that doesn't check `userId`
    for idx, line in enumerate(lines, start=1):
        if re.search(r"\.(?:update|delete)\s*\(", line):
            window = "\n".join(lines[max(0, idx - 1): min(len(lines), idx + 8)])
            if ".where(" in window and "and(" not in window and "userId" not in window and "user_id" not in window:
                if "scripts/" not in rel_path and "auth" not in window.lower():
                    findings.append({
                        "severity": "HIGH",
                        "rule_id": "SAST-IDOR-001",
                        "title": "Potential IDOR: Database update/delete without `userId` ownership filter",
                        "file": rel_path,
                        "line": idx,
                        "snippet": line.strip()[:140],
                    })

    return findings


def check_nextjs_security_config(root: Path) -> List[Dict[str, Any]]:
    findings = []
    for cfg_name in ("next.config.ts", "next.config.mjs", "next.config.js"):
        cfg = root / cfg_name
        if cfg.exists():
            content = cfg.read_text(encoding="utf-8", errors="ignore")
            if "headers(" not in content and "headers:" not in content:
                findings.append({
                    "severity": "LOW",
                    "rule_id": "SEC-HEADER-001",
                    "title": "Missing HTTP Security Headers in Next.js config",
                    "file": cfg_name,
                    "line": 1,
                    "snippet": f"`{cfg_name}` does not configure `headers()` (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy).",
                })
            if "ignoreBuildErrors: true" in content:
                findings.append({
                    "severity": "LOW",
                    "rule_id": "SEC-CONFIG-004",
                    "title": "TypeScript build errors ignored in Next.js config",
                    "file": cfg_name,
                    "line": 1,
                    "snippet": "`ignoreBuildErrors: true` can mask type-safety bugs in production builds.",
                })
    return findings


def parse_trivy_json(
    trivy_data: Dict[str, Any],
    allowed_severities: Optional[Set[str]] = None,
) -> List[Dict[str, Any]]:
    """Convert Trivy JSON output into standard scanner findings."""
    findings = []
    for res in trivy_data.get("Results", []):
        target = res.get("Target", "container-filesystem")
        for vuln in res.get("Vulnerabilities", []):
            sev = str(vuln.get("Severity", "MEDIUM")).upper()
            if allowed_severities and sev not in allowed_severities:
                continue
            vid = vuln.get("VulnerabilityID", "CVE")
            pkg = vuln.get("PkgName", "package")
            ver = vuln.get("InstalledVersion", "")
            fix_ver = vuln.get("FixedVersion", "N/A")
            title = vuln.get("Title", vuln.get("Description", ""))[:120]
            findings.append({
                "severity": sev,
                "rule_id": f"TRIVY-{vid}",
                "title": f"Trivy: {pkg}@{ver} {vid} (Fixed: {fix_ver})",
                "file": target,
                "line": 1,
                "snippet": f"{title} | Location: {target}",
            })
        for mis in res.get("Misconfigurations", []):
            sev = str(mis.get("Severity", "MEDIUM")).upper()
            if allowed_severities and sev not in allowed_severities:
                continue
            mid = mis.get("ID", "MISCONFIG")
            title = mis.get("Title", "")[:120]
            findings.append({
                "severity": sev,
                "rule_id": f"TRIVY-{mid}",
                "title": f"Trivy Misconfig: {title}",
                "file": target,
                "line": 1,
                "snippet": mis.get("Resolution", mis.get("Message", ""))[:140],
            })
    return findings


def run_trivy_scan(
    root: Path,
    image_tag: Optional[str] = None,
    severity: str = "HIGH,CRITICAL",
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """
    Execute Trivy scanner locally (via native CLI binary or container engine fallback)
    on a local container image or project filesystem.
    """
    findings: List[Dict[str, Any]] = []
    notes: List[str] = []

    trivy_bin = shutil.which("trivy")
    container_engine = shutil.which("podman") or shutil.which("docker")

    if not trivy_bin and not container_engine:
        notes.append(
            "Trivy scan requested but neither `trivy` binary nor container engine (podman/docker) was found locally. "
            "Install trivy via: curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b ~/.local/bin"
        )
        return findings, notes

    sev_norm = (severity or "").strip().upper()
    sev_args: List[str] = []
    allowed_sevs: Optional[Set[str]] = None
    if sev_norm and sev_norm != "ALL":
        sev_args = ["--severity", sev_norm]
        allowed_sevs = {s.strip() for s in sev_norm.split(",") if s.strip()}

    tmp_dir: Optional[str] = None
    try:
        if trivy_bin:
            base_cmd = [trivy_bin]
            if image_tag:
                cmd = base_cmd + ["image", *sev_args, "--format", "json", "--quiet", image_tag]
            else:
                cmd = base_cmd + ["fs", "--scanners", "vuln,misconfig", *sev_args, "--format", "json", "--quiet", str(root)]
        else:
            engine_name = Path(container_engine).name
            notes.append(f"Using local {engine_name} to invoke aquasec/trivy container scanner.")
            if image_tag:
                # Detect local daemon socket for scanning local images without registry pull
                sock_candidates = []
                if engine_name == "podman":
                    try:
                        sock_candidates.append(Path(f"/run/user/{os.getuid()}/podman/podman.sock"))
                    except AttributeError:
                        pass
                    sock_candidates.append(Path("/run/podman/podman.sock"))
                else:
                    sock_candidates.append(Path("/var/run/docker.sock"))

                local_sock = next((s for s in sock_candidates if s.exists()), None)
                if local_sock:
                    cmd = [
                        container_engine, "run", "--rm",
                        "-v", f"{local_sock}:/var/run/docker.sock:ro",
                        "-e", "DOCKER_HOST=unix:///var/run/docker.sock",
                        "aquasec/trivy", "image", *sev_args, "--format", "json", "--quiet", image_tag,
                    ]
                else:
                    # Fallback for rootless podman without active socket: export local image to temp tar
                    tmp_dir = tempfile.mkdtemp(prefix="trivy-img-")
                    tar_path = Path(tmp_dir) / "image.tar"
                    save_proc = subprocess.run(
                        [container_engine, "save", "-o", str(tar_path), image_tag],
                        capture_output=True,
                        text=True,
                        timeout=60,
                    )
                    if save_proc.returncode == 0 and tar_path.exists():
                        cmd = [
                            container_engine, "run", "--rm",
                            "-v", f"{tmp_dir}:/scan:ro",
                            "aquasec/trivy", "image", "--input", "/scan/image.tar",
                            *sev_args, "--format", "json", "--quiet",
                        ]
                    else:
                        cmd = [
                            container_engine, "run", "--rm",
                            "aquasec/trivy", "image", *sev_args, "--format", "json", "--quiet", image_tag,
                        ]
            else:
                cmd = [
                    container_engine, "run", "--rm",
                    "-v", f"{root}:/target:ro",
                    "aquasec/trivy", "fs", "--scanners", "vuln,misconfig", *sev_args, "--format", "json", "--quiet", "/target",
                ]

        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if proc.stdout:
            data = json.loads(proc.stdout)
            findings.extend(parse_trivy_json(data, allowed_severities=allowed_sevs))
        if proc.returncode != 0 and proc.stderr:
            notes.append(f"Trivy notice: {proc.stderr.strip()[:200]}")
    except subprocess.TimeoutExpired:
        notes.append("Trivy scan timed out after 120s.")
    except Exception as e:
        notes.append(f"Trivy scan execution notice: {e}")
    finally:
        if tmp_dir:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    return findings, notes


def _parse_dockerfile_stages(df_content: str) -> List[Dict[str, Any]]:
    """Parse multi-stage Dockerfile into structured stage blocks with line numbers."""
    stages: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    for idx, raw_line in enumerate(df_content.splitlines(), start=1):
        m = re.match(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", raw_line, re.IGNORECASE)
        if m:
            if current is not None:
                stages.append(current)
            current = {
                "from_image": m.group(1),
                "name": (m.group(2) or "").lower(),
                "line": idx,
                "body_lines": [],
            }
        elif current is not None:
            current["body_lines"].append(raw_line)
    if current is not None:
        stages.append(current)
    for st in stages:
        st["body"] = "\n".join(st["body_lines"])
    return stages


def check_docker_and_ci(root: Path) -> List[Dict[str, Any]]:
    """Audit Dockerfile(s), .dockerignore, and GitHub Actions workflows locally."""
    findings = []

    # Discover root and sub-workspace Dockerfiles (including Dockerfile.* variants) up to depth 3
    dockerfiles: List[Path] = []

    def _collect_dockerfiles(directory: Path, depth: int = 0) -> None:
        if depth > 3:
            return
        try:
            for entry in sorted(directory.iterdir()):
                if entry.is_file() and (entry.name == "Dockerfile" or entry.name.startswith("Dockerfile.")):
                    dockerfiles.append(entry)
                elif entry.is_dir() and entry.name not in IGNORE_DIRS and not entry.name.startswith("."):
                    _collect_dockerfiles(entry, depth + 1)
        except Exception:
            pass

    _collect_dockerfiles(root)

    cache_tooling_re = re.compile(
        r"(?:corepack\s+(?:prepare|enable)|npm\s+i(?:nstall)?\s+-g|pnpm\s+(?:setup|install|add)|yarn\s+(?:global|install))",
        re.IGNORECASE,
    )
    build_tooling_re = re.compile(
        r"(?:(?:pnpm|npm|yarn)\s+(?:run\s+)?build|turbo\s+(?:run|prune)|tsc\b|go\s+build|cargo\s+build|pip\s+install|apk\s+add[^\n]*build-base)",
        re.IGNORECASE,
    )
    cache_cleanup_re = re.compile(
        r"rm\s+-(?:rf|fr)\s+[^\n]*(?:\.cache|\.npm|pnpm|yarn)",
        re.IGNORECASE,
    )

    for dockerfile in dockerfiles:
        rel_df = str(dockerfile.relative_to(root)).replace("\\", "/")
        dockerignore = dockerfile.parent / ".dockerignore"
        if not dockerignore.exists():
            dockerignore = root / ".dockerignore"

        df_content = dockerfile.read_text(encoding="utf-8", errors="ignore")

        if re.search(r"^\s*COPY\s+\.\s+", df_content, re.MULTILINE):
            if not dockerignore.exists():
                findings.append({
                    "severity": "HIGH",
                    "rule_id": "SEC-DOCKER-001",
                    "title": "Dockerfile copies context (`COPY . .`) without a `.dockerignore` file",
                    "file": rel_df,
                    "line": 1,
                    "snippet": "Local `.env` or `.git` secrets may be baked into the container image.",
                })
            else:
                di_content = dockerignore.read_text(encoding="utf-8", errors="ignore")
                if ".env" not in di_content:
                    findings.append({
                        "severity": "HIGH",
                        "rule_id": "SEC-DOCKER-002",
                        "title": "`.dockerignore` does not exclude `.env*` files",
                        "file": str(dockerignore.relative_to(root)).replace("\\", "/"),
                        "line": 1,
                        "snippet": "Add `.env*` to `.dockerignore` to prevent leaking local secrets into Docker images.",
                    })

        stages = _parse_dockerfile_stages(df_content)
        stage_by_name = {st["name"]: st for st in stages if st["name"]}

        # Check effective non-root USER in the final runtime stage (resolving ENV/ARG vars and stage inheritance)
        if stages:
            final_stage = stages[-1]
            chain_stages: List[Dict[str, Any]] = []
            visited_user: Set[str] = set()
            curr_st: Optional[Dict[str, Any]] = final_stage
            while curr_st is not None:
                chain_stages.append(curr_st)
                pkey = curr_st["from_image"].lower()
                if pkey in stage_by_name and pkey not in visited_user:
                    visited_user.add(pkey)
                    curr_st = stage_by_name[pkey]
                else:
                    curr_st = None
            chain_stages.reverse()  # ancestor -> final stage

            docker_vars: Dict[str, str] = {}
            effective_user: Optional[str] = None
            for st in chain_stages:
                for raw_line in st["body_lines"]:
                    line_s = raw_line.strip()
                    if not line_s or line_s.startswith("#"):
                        continue
                    arg_m = re.match(r"^ARG\s+([A-Za-z_][A-Za-z0-9_]*)(?:=(.*))?$", line_s, re.IGNORECASE)
                    if arg_m:
                        val = (arg_m.group(2) or "").strip().strip('"').strip("'")
                        if val:
                            docker_vars[arg_m.group(1)] = val
                        continue
                    env_m = re.match(r"^ENV\s+(.+)$", line_s, re.IGNORECASE)
                    if env_m:
                        for kv_m in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)=(\"[^\"]*\"|'[^']*'|[^\s\\]+)", env_m.group(1)):
                            docker_vars[kv_m.group(1)] = kv_m.group(2).strip('"').strip("'")
                        continue
                    usr_m = re.match(r"^USER\s+(\S+)", line_s, re.IGNORECASE)
                    if usr_m:
                        effective_user = usr_m.group(1).strip().strip('"').strip("'")

            is_non_root = False
            if effective_user:
                user_part = effective_user.split(":", 1)[0].strip()
                var_m = re.match(r"^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$", user_part)
                if var_m:
                    resolved = docker_vars.get(var_m.group(1), "")
                    if resolved:
                        is_non_root = resolved.lower() not in ("root", "0")
                    else:
                        is_non_root = True
                else:
                    is_non_root = user_part.lower() not in ("root", "0")

            if not is_non_root:
                findings.append({
                    "severity": "LOW",
                    "rule_id": "SEC-DOCKER-003",
                    "title": "Dockerfile does not specify a non-root `USER`",
                    "file": rel_df,
                    "line": final_stage["line"],
                    "snippet": "Container processes will run as `root` by default unless `USER` is set.",
                })
        else:
            if not re.search(r"^\s*USER\s+(?!(?:root|0)\b)\S+", df_content, re.MULTILINE):
                findings.append({
                    "severity": "LOW",
                    "rule_id": "SEC-DOCKER-003",
                    "title": "Dockerfile does not specify a non-root `USER`",
                    "file": rel_df,
                    "line": 1,
                    "snippet": "Container processes will run as `root` by default unless `USER` is set.",
                })

        # Multi-stage analysis: SEC-DOCKER-004 (tooling/corepack cache leak) & SEC-DOCKER-005 (build stage inheritance)
        if len(stages) > 1:
            final_stage = stages[-1]
            parent_key = final_stage["from_image"].lower()

            if parent_key in stage_by_name:
                # Walk ancestor stage chain to collect inherited commands
                ancestor_bodies: List[str] = []
                visited: Set[str] = set()
                curr_key = parent_key
                while curr_key in stage_by_name and curr_key not in visited:
                    visited.add(curr_key)
                    anc = stage_by_name[curr_key]
                    ancestor_bodies.append(anc["body"])
                    curr_key = anc["from_image"].lower()

                inherited_body = "\n".join(ancestor_bodies)
                has_cache_tooling = bool(cache_tooling_re.search(inherited_body))
                has_build_tooling = bool(build_tooling_re.search(inherited_body))
                has_cleanup = bool(
                    cache_cleanup_re.search(inherited_body)
                    or cache_cleanup_re.search(final_stage["body"])
                )
                runner_label = final_stage["name"] or "final"

                if has_cache_tooling and not has_cleanup:
                    findings.append({
                        "severity": "HIGH",
                        "rule_id": "SEC-DOCKER-004",
                        "title": f"Tooling/Corepack cache leaked to production stage via `FROM {final_stage['from_image']} AS {runner_label}`",
                        "file": rel_df,
                        "line": final_stage["line"],
                        "snippet": "Package manager tarballs in `/root/.cache/node/corepack` (e.g. vulnerable bundled `tar`) are inherited by the runtime image. Use a fresh runtime base (`FROM node:22-alpine AS runner`) or clean `/root/.cache`.",
                    })
                elif has_cache_tooling or has_build_tooling:
                    findings.append({
                        "severity": "MEDIUM",
                        "rule_id": "SEC-DOCKER-005",
                        "title": f"Production stage inherits build/tooling stage (`FROM {final_stage['from_image']}`) instead of a clean minimal base",
                        "file": rel_df,
                        "line": final_stage["line"],
                        "snippet": "Use a clean minimal runtime base (`FROM node:22-alpine AS runner`) with `COPY --from=builder` to prevent leaking build CLI tools into production.",
                    })

    workflows_dir = root / ".github" / "workflows"
    if workflows_dir.exists() and workflows_dir.is_dir():
        untrusted_gh_expr = re.compile(
            r"\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|pull_request\.head\.ref|comment\.body|commits\[[^\]]+\]\.message)"
        )
        for wf in workflows_dir.glob("*.y*ml"):
            rel_wf = str(wf.relative_to(root)).replace("\\", "/")
            for idx, line in enumerate(wf.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
                if untrusted_gh_expr.search(line):
                    findings.append({
                        "severity": "HIGH",
                        "rule_id": "SEC-CI-001",
                        "title": "Potential GitHub Actions Script Injection via untrusted event context",
                        "file": rel_wf,
                        "line": idx,
                        "snippet": line.strip()[:140],
                    })

    return findings


def _has_pem_key_material(lines: List[str], line_idx_0based: int) -> bool:
    """Verify a PEM PRIVATE KEY header is followed by actual key material, not just a header constant."""
    line = lines[line_idx_0based]
    if re.search(r"PRIVATE KEY-----(?:(?:\\r)?\\n|\s)+[A-Za-z0-9+/]{16,}", line):
        return True
    checked = 0
    for next_line in lines[line_idx_0based + 1 :]:
        cleaned = next_line.strip()
        # Strip leading diff/comment/quote wrappers
        cleaned = re.sub(r"^[+#/*|\s\"'`]+", "", cleaned)
        cleaned = re.sub(r"[\"'`,;]+$", "", cleaned).strip()
        if not cleaned:
            continue
        if "-----END" in cleaned:
            return False
        if cleaned.startswith(("Proc-Type:", "DEK-Info:")):
            return True
        if re.match(r"^[A-Za-z0-9+/]{20,}={0,2}$", cleaned):
            return True
        checked += 1
        if checked >= 5:
            break
    return False


def scan_git_history(root: Path, max_commits: int = 50) -> List[Dict[str, Any]]:
    """Scan recent git commit diffs for historically leaked secrets."""
    findings = []
    if not (root / ".git").exists():
        return findings
    try:
        proc = subprocess.run(
            ["git", "log", "-p", f"-n{max_commits}", "--no-color"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode != 0 or not proc.stdout:
            return findings

        current_commit = "unknown"
        current_file = "unknown"
        diff_lines = proc.stdout.splitlines()
        for idx, line in enumerate(diff_lines):
            if line.startswith("commit "):
                current_commit = line.split()[1][:10]
            elif line.startswith("+++ b/"):
                current_file = line[6:].strip()
            elif line.startswith("+") and not line.startswith("+++"):
                added = line[1:].strip()
                if current_file in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock"):
                    continue
                for sev, rule_id, title, pattern in SECRET_RULES:
                    if sev in ("CRITICAL", "HIGH") and pattern.search(added):
                        if rule_id == "SEC-SECRET-001":
                            window_added: List[str] = [added]
                            for follow in diff_lines[idx + 1 : idx + 10]:
                                if follow.startswith("+") and not follow.startswith("+++"):
                                    window_added.append(follow[1:].strip())
                                elif follow.startswith(("commit ", "diff ", "+++ ")):
                                    break
                            if not _has_pem_key_material(window_added, 0):
                                continue
                        findings.append({
                            "severity": sev,
                            "rule_id": f"{rule_id}-HIST",
                            "title": f"[Git History commit {current_commit}] {title}",
                            "file": current_file,
                            "line": 1,
                            "snippet": f"Found in commit {current_commit} history",
                        })
    except Exception:
        pass
    return findings


def get_staged_files(root: Path) -> Optional[List[str]]:
    if not (root / ".git").exists():
        return None
    try:
        proc = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0:
            return [f.strip() for f in proc.stdout.splitlines() if f.strip()]
    except Exception:
        pass
    return None


def apply_cve_overrides(root: Path, dep_audit: Dict[str, Any]) -> List[str]:
    """Auto-populate `overrides` in package.json for OSV.dev CVEs that have a known fixed version."""
    pkg_json_path = root / "package.json"
    if not pkg_json_path.exists():
        return []
    try:
        pkg_data = json.loads(pkg_json_path.read_text(encoding="utf-8"))
    except Exception:
        return []

    overrides = pkg_data.get("overrides", {})
    applied = []
    for v in dep_audit.get("vulnerabilities", []):
        if v.get("inBundle") or v.get("dep_type") == "Runtime" or str(v.get("package", "")).startswith("runtime:"):
            continue  # Bundled/runtime items cannot be overridden via package.json overrides
        pkg = v.get("package")
        fixed_in = v.get("fixedIn")
        if pkg and fixed_in and pkg not in pkg_data.get("dependencies", {}) and pkg not in pkg_data.get("devDependencies", {}):
            target_range = f"^{fixed_in}"
            if overrides.get(pkg) != target_range:
                overrides[pkg] = target_range
                applied.append(f"{pkg}: {target_range}")

    if applied:
        pkg_data["overrides"] = overrides
        pkg_json_path.write_text(json.dumps(pkg_data, indent=2) + "\n", encoding="utf-8")
    return applied


def emit_coverage_ledger(root: Path, ledger_path: Path) -> Dict[str, Any]:
    """
    Cloudflare-style Coverage Ledger generator:
    Inventories all security-relevant units (API Routes, Server Actions, Auth/Middleware, DB Adapters, Infra)
    so the agent or sub-agents can systematically audit 100% of the attack surface without skipping files.
    """
    units: List[Dict[str, Any]] = []
    func_export_re = re.compile(r"export\s+(?:async\s+)?function\s+([a-zA-Z0-9_]+)")

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            rel_path = str(fpath.relative_to(root)).replace("\\", "/")
            ext = fpath.suffix.lower()
            if ext not in CODE_EXTENSIONS and fname not in ("Dockerfile", "docker-compose.yml", "next.config.ts"):
                continue

            try:
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue

            category = None
            if ("app/api/" in rel_path or "pages/api/" in rel_path) and fname.startswith(("route.", "index.")):
                category = "API_ROUTE"
            elif '"use server"' in content[:200] or "'use server'" in content[:200]:
                category = "SERVER_ACTION"
            elif any(k in rel_path.lower() for k in ("auth", "middleware", "turnstile", "session")):
                category = "AUTH_BOUNDARY"
            elif any(k in rel_path.lower() for k in ("db", "schema", "adapter")):
                category = "DATA_LAYER"
            elif fname in ("Dockerfile", "docker-compose.yml", "next.config.ts"):
                category = "INFRA_CONFIG"

            if category:
                exported_funcs = func_export_re.findall(content)
                units.append({
                    "unit_id": f"{category}:{rel_path}",
                    "category": category,
                    "file": rel_path,
                    "lines": len(content.splitlines()),
                    "entrypoints": exported_funcs,
                    "coverage_status": "AUDITED_BY_SCANNER",
                })

    ledger = {
        "schema_version": "1.0-security-remediation-cf-hybrid",
        "project": str(root),
        "total_units": len(units),
        "units": units,
    }
    ledger_path.write_text(json.dumps(ledger, indent=2) + "\n", encoding="utf-8")
    return ledger


def validate_findings_file(findings_path: Path) -> Tuple[bool, List[str]]:
    """
    Cloudflare-style deterministic schema validator for `findings.json`.
    Ensures every reported vulnerability has complete trace & adversarial verification metadata.
    """
    errors: List[str] = []
    if not findings_path.exists():
        return False, [f"File not found: {findings_path}"]
    try:
        data = json.loads(findings_path.read_text(encoding="utf-8"))
    except Exception as e:
        return False, [f"Invalid JSON: {e}"]

    items = data.get("findings", data) if isinstance(data, dict) else data
    if not isinstance(items, list):
        return False, ["Root or `findings` key must be a JSON array"]

    required_fields = {"id", "title", "severity", "status", "file", "source_trace", "adversarial_review"}
    valid_statuses = {"CONFIRMED", "NEEDS_VALIDATION", "REJECTED", "FIXED"}
    valid_severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}

    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            errors.append(f"Item #{idx} is not an object")
            continue
        missing = required_fields - set(item.keys())
        if missing:
            errors.append(f"Finding `{item.get('id', idx)}` missing required fields: {sorted(missing)}")
        if item.get("status") not in valid_statuses:
            errors.append(f"Finding `{item.get('id', idx)}` has invalid status `{item.get('status')}` (must be one of {sorted(valid_statuses)})")
        if item.get("severity") not in valid_severities:
            errors.append(f"Finding `{item.get('id', idx)}` has invalid severity `{item.get('severity')}`")

    return len(errors) == 0, errors


TEST_DIR_NAMES = {
    "__tests__",
    "__mocks__",
    "testdata",
    "fixtures",
    "mocks",
    "test",
    "tests",
    "spec",
    "specs",
}


def is_test_file(rel_path: str) -> bool:
    """Return True if rel_path is a test, spec, mock, or fixture file."""
    norm = rel_path.replace("\\", "/")
    parts = [p.lower() for p in norm.split("/")]
    if any(p in TEST_DIR_NAMES for p in parts[:-1]):
        return True
    fname = parts[-1]
    if fname.endswith(("_test.go", "_mock.go")) or fname.startswith("mock_"):
        return True
    if re.search(r"\.(?:test|spec)\.(?:ts|tsx|js|jsx|mjs|cjs)$", fname):
        return True
    if fname == "conftest.py" or fname.startswith("test_") and fname.endswith(".py") or fname.endswith("_test.py"):
        return True
    orig_fname = norm.split("/")[-1]
    if re.search(r"(?:Test|Tests|IT)\.(?:java|php)$", orig_fname):
        return True
    if fname.endswith(("_spec.rb", "_test.rb")):
        return True
    return False


_SAFE_CONST_NAMESPACE_RE = re.compile(
    r"^(?:const|consts|constant|constants|cfg|config|schema|tbl|table|tables)\.[A-Za-z_][A-Za-z0-9_]*$",
    re.IGNORECASE,
)
_ALL_CAPS_CONST_RE = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*\.)?[A-Z][A-Z0-9_]{2,}$")
_PLACEHOLDER_VAR_RE = re.compile(r"^[a-z0-9_.]*(?:placeholder|ph|bind|param)[a-z0-9_]*$", re.IGNORECASE)
_ARGS_VAR_RE = re.compile(
    r"^(?:arg|args|param|params|val|vals|values|bind|binds|[a-z0-9_]+(?:Args|Values|Value|Params|Binds))$",
    re.IGNORECASE,
)
_LOG_OR_ERR_CALL_RE = re.compile(
    r"\b(?:log|Log|logger|Logger|console)\.[A-Za-z0-9_]+\s*\(|(?:fmt\.Errorf|errors\.New|throw\s+new\s+Error)\s*\("
)
_DB_SINK_RE = re.compile(r"\b(?:Query|Exec|Prepare|Raw|execute|query|raw|queryRawUnsafe|executeRawUnsafe)\b")

_SQL_CONCAT_LEAD_RE = re.compile(
    r"""(?i)(?P<q>["'`])\s*\(?\s*(?:"""
    r"""SELECT\s+(?:[^"'`]*?\bFROM\b|\*|COUNT\s*\(|DISTINCT\b|1\b|[^"'`]*?,|\s*$)"""
    r"""|INSERT\s+INTO\b"""
    r"""|DELETE\s+FROM\b"""
    r"""|UPDATE\s+[a-zA-Z0-9_."'`]+\s+SET\b"""
    r"""|UPDATE\s*$"""
    r"""|ON\s+CONFLICT\b[^"'`]*DO\s+UPDATE\s+SET\b"""
    r""")"""
)


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    while len(s) >= 2 and s[0] == "(" and s[-1] == ")":
        depth = 0
        in_q: Optional[str] = None
        balanced = True
        i = 0
        while i < len(s):
            ch = s[i]
            if in_q:
                if ch == "\\" and in_q != "`":
                    i += 2
                    continue
                if ch == in_q:
                    in_q = None
            else:
                if ch in ('"', "'", "`"):
                    in_q = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0 and i < len(s) - 1:
                        balanced = False
                        break
            i += 1
        if balanced and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _is_string_literal(expr: str) -> bool:
    s = expr.strip()
    if len(s) < 2:
        return False
    q = s[0]
    if q not in ('"', "'", "`") or s[-1] != q:
        return False
    i = 1
    while i < len(s) - 1:
        ch = s[i]
        if ch == "\\" and q != "`":
            i += 2
            continue
        if ch == q:
            return False
        i += 1
    return True


def _unquote_literal(expr: str) -> Optional[str]:
    s = expr.strip()
    if _is_string_literal(s):
        return s[1:-1]
    return None


def _split_top_level(text: str, sep: str) -> List[str]:
    parts: List[str] = []
    cur: List[str] = []
    depth = 0
    in_q: Optional[str] = None
    i = 0
    while i < len(text):
        ch = text[i]
        if in_q:
            cur.append(ch)
            if ch == "\\" and in_q != "`" and i + 1 < len(text):
                cur.append(text[i + 1])
                i += 2
                continue
            if ch == in_q:
                in_q = None
        else:
            if ch in ('"', "'", "`"):
                in_q = ch
                cur.append(ch)
            elif ch in ("(", "[", "{"):
                depth += 1
                cur.append(ch)
            elif ch in (")", "]", "}"):
                depth = max(0, depth - 1)
                cur.append(ch)
            elif depth == 0 and ch == sep:
                parts.append("".join(cur).strip())
                cur = []
                i += 1
                continue
            else:
                cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail or parts:
        parts.append(tail)
    return parts


def _extract_concat_operands(text: str, start_idx: int) -> List[str]:
    """Extract `+`-separated operands of a SQL expression starting at start_idx."""
    operands: List[str] = []
    cur: List[str] = []
    depth = 0
    in_q: Optional[str] = None
    i = start_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if in_q:
            cur.append(ch)
            if ch == "\\" and in_q != "`" and i + 1 < n:
                cur.append(text[i + 1])
                i += 2
                continue
            if ch == in_q:
                in_q = None
        else:
            if ch in ('"', "'", "`"):
                in_q = ch
                cur.append(ch)
            elif ch in ("(", "["):
                depth += 1
                cur.append(ch)
            elif ch in (")", "]"):
                if depth == 0:
                    break
                depth -= 1
                cur.append(ch)
            elif depth == 0 and ch in (",", ";", "{", "}", "\n"):
                break
            elif depth == 0 and ch == "+":
                tok = "".join(cur).strip()
                if tok:
                    operands.append(tok)
                cur = []
                i += 1
                continue
            else:
                cur.append(ch)
        i += 1
    tok = "".join(cur).strip()
    if tok:
        operands.append(tok)
    return operands


def _extract_balanced_call_args(text: str, open_paren_idx: int) -> Tuple[Optional[str], int]:
    """Given text[open_paren_idx] == '(', return (inner_args_str, close_paren_idx)."""
    depth = 0
    in_q: Optional[str] = None
    i = open_paren_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if in_q:
            if ch == "\\" and in_q != "`" and i + 1 < n:
                i += 2
                continue
            if ch == in_q:
                in_q = None
        else:
            if ch in ('"', "'", "`"):
                in_q = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return text[open_paren_idx + 1 : i], i
        i += 1
    return None, -1


def _has_open_backtick(text: str) -> bool:
    """Return True if text has an unclosed Go/JS backtick raw string literal."""
    in_q: Optional[str] = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_q:
            if ch == "\\" and in_q != "`":
                i += 2
                continue
            if ch == in_q:
                in_q = None
        else:
            if ch in ('"', "'", "`"):
                in_q = ch
        i += 1
    return in_q == "`"


def _extract_file_sql_symbols(content: str, ext: str) -> Tuple[Dict[str, str], Set[str], Set[str]]:
    """Collect file-local compile-time string constants, static string slices, and static-return Go functions."""
    const_strings: Dict[str, str] = {}
    static_slices: Set[str] = set()
    static_return_funcs: Set[str] = set()

    if ext == ".go":
        lines = content.splitlines()
        in_const_block = False
        raw_const_name: Optional[str] = None
        raw_const_buf: List[str] = []

        for line in lines:
            s = line.strip()
            if raw_const_name is not None:
                if "`" in line:
                    before_tick = line.split("`", 1)[0]
                    raw_const_buf.append(before_tick)
                    const_strings[raw_const_name] = "\n".join(raw_const_buf)
                    raw_const_name = None
                    raw_const_buf = []
                else:
                    raw_const_buf.append(line)
                continue

            if not s or s.startswith("//"):
                continue
            if re.match(r"^const\s*\($", s):
                in_const_block = True
                continue
            if in_const_block:
                if s == ")":
                    in_const_block = False
                    continue
                m = re.match(r'^([A-Za-z_][A-Za-z0-9_]*)(?:\s+string)?\s*=\s*("[^"\n]*"|`[^`\n]*`)', s)
                if m:
                    const_strings[m.group(1)] = m.group(2)[1:-1]
                else:
                    mr = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(?:\s+string)?\s*=\s*`(.*)$", s)
                    if mr:
                        raw_const_name = mr.group(1)
                        raw_const_buf = [mr.group(2)]
                continue

            m = re.match(r'^const\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+string)?\s*=\s*("[^"\n]*"|`[^`\n]*`)', s)
            if m:
                const_strings[m.group(1)] = m.group(2)[1:-1]
            else:
                mr = re.match(r"^const\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+string)?\s*=\s*`(.*)$", s)
                if mr:
                    raw_const_name = mr.group(1)
                    raw_const_buf = [mr.group(2)]

        # Static string slices: var X = []string{ "a", "b" } or X := []string{ ... }
        for m in re.finditer(
            r"(?:var\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[\s*\]string\s*)?=\s*\[\s*\]string|([A-Za-z_][A-Za-z0-9_]*)\s*:=\s*\[\s*\]string)\s*\{([^}]*)\}",
            content,
            re.DOTALL,
        ):
            name = m.group(1) or m.group(2)
            body = m.group(3)
            cleaned = re.sub(r"//[^\n]*", "", body)
            cleaned = re.sub(r'"(?:\\.|[^"\\])*"|`[^`]*`', "", cleaned)
            if not re.sub(r"[\s,]", "", cleaned):
                static_slices.add(name)

        # Functions whose every return statement returns a literal, const, or safe builder clause
        func_re = re.compile(r"^func\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s+string\s*\{", re.MULTILINE)
        for fm in func_re.finditer(content):
            fname = fm.group(1)
            fparams = fm.group(2)
            brace_idx = fm.end() - 1
            depth = 0
            in_q: Optional[str] = None
            i = brace_idx
            body_end = -1
            while i < len(content):
                ch = content[i]
                if in_q:
                    if ch == "\\" and in_q != "`" and i + 1 < len(content):
                        i += 2
                        continue
                    if ch == in_q:
                        in_q = None
                else:
                    if ch in ('"', "'", "`"):
                        in_q = ch
                    elif ch == "{":
                        depth += 1
                    elif ch == "}":
                        depth -= 1
                        if depth == 0:
                            body_end = i
                            break
                i += 1
            if body_end != -1:
                body = content[brace_idx + 1 : body_end]
                returns = re.findall(r"^\s*return\s+(.+)$", body, re.MULTILINE)
                if returns and all(
                    _is_string_literal(r.strip())
                    or r.strip() in const_strings
                    or ("whereBuilder" in fparams and re.search(r"\.(?:clause|joined|where)\s*\(\s*\)", r))
                    for r in returns
                ):
                    static_return_funcs.add(fname)
                elif fparams.strip() == "" and len(returns) == 1 and body.strip().startswith("return "):
                    ret_expr = body.strip()[len("return "):].strip()
                    ops = _extract_concat_operands(ret_expr.replace("\n", " "), 0)
                    if ops and all(
                        _is_string_literal(_strip_outer_parens(op))
                        or _SAFE_CONST_NAMESPACE_RE.match(_strip_outer_parens(op))
                        or _ALL_CAPS_CONST_RE.match(_strip_outer_parens(op))
                        or _strip_outer_parens(op) in const_strings
                        for op in ops
                    ):
                        static_return_funcs.add(fname)

        # Package/file vars initialized directly from zero-arg static-return functions: `var x = staticFn()` or inside `var (...)`
        if static_return_funcs:
            for vm in re.finditer(r"^\s*(?:var\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)", content, re.MULTILINE):
                if vm.group(2) in static_return_funcs:
                    const_strings[vm.group(1)] = ""

    elif ext in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}:
        for m in re.finditer(r"^\s*(?:export\s+)?const\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([\"'])([^\"'\n]*)\2\s*;?", content, re.MULTILINE):
            const_strings[m.group(1)] = m.group(3)
    elif ext == ".py":
        for m in re.finditer(r"^([A-Z][A-Z0-9_]{2,})\s*=\s*([\"'])([^\"'\n]*)\2", content, re.MULTILINE):
            const_strings[m.group(1)] = m.group(3)
    elif ext in {".java", ".php"}:
        for m in re.finditer(r"(?:final\s+String|const)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\"([^\"\n]*)\"", content):
            const_strings[m.group(1)] = m.group(2)

    return const_strings, static_slices, static_return_funcs


def _find_enclosing_func_lines(lines: List[str], line_idx_0based: int, ext: str) -> Tuple[int, int, str]:
    """Return (start_idx, end_idx_exclusive, header_line) of the enclosing function."""
    func_start = max(0, line_idx_0based - 150)
    header = ""
    if ext == ".go":
        pat = re.compile(r"^func\b")
    elif ext == ".py":
        pat = re.compile(r"^(?:async\s+)?def\b")
    else:
        pat = re.compile(r"^(?:export\s+)?(?:async\s+)?function\b|^[A-Za-z0-9_]+\s*\([^)]*\)\s*\{")

    for i in range(line_idx_0based, max(-1, line_idx_0based - 250), -1):
        if pat.match(lines[i]):
            func_start = i
            # Gather multi-line Go/TS signatures up to opening brace or colon
            hdr_parts = [lines[i].strip()]
            for j in range(i + 1, min(len(lines), i + 8)):
                if "{" in hdr_parts[-1] or (ext == ".py" and hdr_parts[-1].endswith(":")):
                    break
                hdr_parts.append(lines[j].strip())
            header = " ".join(hdr_parts)
            break

    func_end = min(len(lines), line_idx_0based + 120)
    for i in range(line_idx_0based + 1, min(len(lines), func_start + 350)):
        if pat.match(lines[i]):
            func_end = i
            break
    return func_start, func_end, header


def _is_safe_builder_usage(
    builder_var: str,
    func_lines_before: List[str],
    func_lines_all: List[str],
    func_header: str,
    const_strings: Dict[str, str],
    static_slices: Set[str],
    static_return_funcs: Set[str],
) -> bool:
    """Verify query-builder calls (b.add/b.in/b.where/b.and) only pass static literals or safe fragments."""
    call_pat = re.compile(
        rf"\b{re.escape(builder_var)}\.(?:add|in|where|and|or|eq)\s*\(",
        re.IGNORECASE,
    )
    joined_before = "\n".join(func_lines_before)
    saw_call = False
    for m in call_pat.finditer(joined_before):
        saw_call = True
        inner, _ = _extract_balanced_call_args(joined_before, m.end() - 1)
        if inner is None:
            return False
        args = _split_top_level(inner, ",")
        if not args:
            continue
        cond_arg = args[0].strip()
        # Allow string literals, safe static concats like `f.col + " = ?"`, or static placeholders
        parts = _extract_concat_operands(cond_arg, 0) if "+" in cond_arg else [cond_arg]
        for part in parts:
            p = _strip_outer_parens(part)
            if _is_string_literal(p) or p in const_strings or _SAFE_CONST_NAMESPACE_RE.match(p) or _ALL_CAPS_CONST_RE.match(p):
                continue
            # Loop-local column/field identifier in `for _, f := range []struct{ col, val string }{...}`
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\.(?:col|column|field|table)$", p, re.IGNORECASE):
                continue
            if p.startswith("fmt.Sprintf("):
                return False
            return False
    if saw_call:
        return True
    # If builder was created by a helper (`b := fooWhere(...)`) or passed as a `whereBuilder` parameter,
    # treat as parameterized when `<builder_var>.args` is referenced in the function or `whereBuilder` is in header.
    joined_all = "\n".join(func_lines_all)
    if re.search(rf"\b{re.escape(builder_var)}\.args\b", joined_all) or re.search(
        rf"\b{re.escape(builder_var)}\s+\*?whereBuilder\b", func_header
    ):
        return True
    return False


def _is_safe_slice_for_join(
    slice_expr: str,
    func_lines_before: List[str],
    static_slices: Set[str],
) -> bool:
    """Check if slice_expr is a static column slice or populated exclusively with placeholders / static column names."""
    base_var = re.sub(r"\s*\[[^\]]*\]\s*$", "", slice_expr.strip())
    if base_var in static_slices or _PLACEHOLDER_VAR_RE.match(base_var):
        return True
    joined = "\n".join(func_lines_before)
    # Check local slice alias: `cols := staticSlice[1:]`
    alias_m = re.search(rf"^\s*{re.escape(base_var)}\s*:=\s*([A-Za-z_][A-Za-z0-9_]*)\s*\[[^\]]*\]", joined, re.MULTILINE)
    if alias_m and alias_m.group(1) in static_slices:
        return True

    saw_append = False
    # Check `slice_var = append(slice_var, ...)` and `slice_var[i] = ...`
    for m in re.finditer(rf"\b{re.escape(base_var)}\s*=\s*append\s*\(\s*{re.escape(base_var)}\s*,", joined):
        saw_append = True
        open_idx = joined.find("(", m.start())
        inner, _ = _extract_balanced_call_args(joined, open_idx)
        if inner is None:
            return False
        args = _split_top_level(inner, ",")
        if len(args) < 2:
            return False
        val_expr = args[1].strip()
        if re.search(r'fmt\.Sprintf\s*\(\s*["\'](?:\$|:\w*)%d["\']', val_expr):
            continue
        if "EXCLUDED." in val_expr or _is_string_literal(val_expr):
            continue
        return False
    for m in re.finditer(rf"\b{re.escape(base_var)}\s*\[[^\]]+\]\s*=\s*([^\n;]+)", joined):
        saw_append = True
        rhs = m.group(1).strip()
        if (
            re.search(r'fmt\.Sprintf\s*\(\s*["\'](?:\$|:\w*)%d["\']', rhs)
            or re.search(r"\bplaceholders\s*\(", rhs)
            or _is_string_literal(rhs)
        ):
            continue
        return False
    return saw_append


def _is_safe_sql_operand(
    expr: str,
    func_lines_before: List[str],
    func_lines_all: List[str],
    func_header: str,
    const_strings: Dict[str, str],
    static_slices: Set[str],
    static_return_funcs: Set[str],
    _depth: int = 0,
) -> bool:
    """Return True iff expr is provably static, a compile-time constant, or a parameterized placeholder."""
    if _depth > 3:
        return False

    s = _strip_outer_parens(expr)
    if not s:
        return False

    # a. Pure string or numeric literal
    if _is_string_literal(s) or re.match(r"^\d+(?:\.\d+)?$", s):
        return True

    # b. Constant namespace (constant.TABLE_*, constant.Coll*, cfg.*, etc.)
    if _SAFE_CONST_NAMESPACE_RE.match(s):
        return True

    # c. ALL_CAPS constant
    if _ALL_CAPS_CONST_RE.match(s):
        return True

    # d. File-local compile-time const
    if s in const_strings:
        return True

    # e. File-local static-return helper call or helper receiving `&builder` whose `.args` is used
    fn_m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)$", s)
    if fn_m:
        if fn_m.group(1) in static_return_funcs:
            return True
        b_arg_m = re.match(r"^&\s*([A-Za-z_][A-Za-z0-9_]*)$", fn_m.group(2).strip())
        if b_arg_m:
            bvar = b_arg_m.group(1)
            if _is_safe_builder_usage(
                bvar, func_lines_before, func_lines_all, func_header,
                const_strings, static_slices, static_return_funcs,
            ):
                return True

    # f. Parameterized placeholder expressions
    join_m = re.match(
        r"^(?:strings\.Join\s*\(\s*([A-Za-z_][A-Za-z0-9_.\[\]:]*)\s*,|([A-Za-z_][A-Za-z0-9_.\[\]:]*)\.join\s*\()",
        s,
    )
    if join_m:
        slice_expr = join_m.group(1) or join_m.group(2)
        if _is_safe_slice_for_join(slice_expr, func_lines_before, static_slices):
            return True
    if re.match(r"^strings\.Repeat\s*\(\s*[\"'][?$,\s]+[\"']", s):
        return True
    if re.match(r"^(?:[A-Za-z_][A-Za-z0-9_]*\.)?(?:bind|placeholders)\s*\(", s, re.IGNORECASE):
        return True

    # g. Query builder clause call directly on line (e.g. b.clause(), b.joined())
    qb_m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\.(?:clause|joined|where|build|sql|string)\s*\(\s*\)$", s, re.IGNORECASE)
    if qb_m:
        return _is_safe_builder_usage(
            qb_m.group(1), func_lines_before, func_lines_all, func_header,
            const_strings, static_slices, static_return_funcs,
        )

    # g2. Safe fmt.Sprintf(...) expression (e.g. `limitClause := fmt.Sprintf(" OFFSET %d", 10)`)
    if s.startswith("fmt.Sprintf("):
        return not _check_fmt_sprintf_sqli(
            s, func_lines_before, func_lines_all, func_header,
            const_strings, static_slices, static_return_funcs,
        )

    # h. Safe COUNT(*) rewrite: strings.Split(query, "FROM")[1]
    split_m = re.match(r'^strings\.Split\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*["\']FROM["\']\s*\)\s*\[\s*1\s*\]$', s, re.IGNORECASE)
    if split_m:
        q_var = split_m.group(1)
        if re.search(rf"\b{re.escape(q_var)}\s+string\b", func_header) and any(
            tok in func_header for tok in ("queryValues", "args", "params", "values")
        ):
            return True
        return _is_safe_sql_operand(
            q_var, func_lines_before, func_lines_all, func_header,
            const_strings, static_slices, static_return_funcs, _depth + 1,
        )

    # i. Locally-verified identifier
    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", s):
        if s.startswith(("constant.", "const.")):
            return True
        if _PLACEHOLDER_VAR_RE.match(s):
            return True

        # Check if `s` is a function parameter paired with `args []any` / `args ...any` / `args []interface{}`
        if re.search(rf"\b{re.escape(s)}\s+string\b", func_header) and re.search(
            r"\b(?:args|queryValues|params|values)\s+(?:\[\s*\]|\.\.\.)\s*(?:any|interface\s*\{\s*\})", func_header
        ):
            return True

        # Inspect all assignments to `s` inside func_lines_before
        joined_before = "\n".join(func_lines_before)
        joined_all = "\n".join(func_lines_all)
        assigns: List[Tuple[str, str]] = []
        tuple_safe = False

        # Check if `s` was guarded by an SQL identifier validator (e.g. isSQLIdentifier / *IsSQLIdentifier) in func_lines_before
        if (
            re.search(rf"\b[A-Za-z0-9_]*[Ii]sSQLIdentifier\s*\([^)]+\)\s*\{{[^}}]*\b{re.escape(s)}\s*=", joined_before, re.DOTALL)
            or re.search(rf"!\s*[A-Za-z0-9_]*[Ii]sSQLIdentifier\s*\(\s*{re.escape(s)}\s*\)\s*\{{[^}}]*\b(?:break|return|continue)\b", joined_before, re.DOTALL)
        ):
            return True

        single_assign_re = re.compile(rf"^\s*{re.escape(s)}\s*(:=|=|\+=)\s*(.+)$")
        multi_assign_re = re.compile(
            rf"^\s*([A-Za-z_][A-Za-z0-9_]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)+)\s*(:=|=)\s*(.+)$"
        )
        for line in func_lines_before:
            st = line.strip()
            if not st or st.startswith("//"):
                continue
            am = single_assign_re.match(st)
            if am:
                assigns.append((am.group(1), am.group(2).rstrip(";").strip()))
                continue
            mm = multi_assign_re.match(st)
            if mm:
                lhs_vars = [v.strip() for v in mm.group(1).split(",")]
                if s in lhs_vars:
                    arg_vars = [v for v in lhs_vars if v != s and _ARGS_VAR_RE.match(v)]
                    if arg_vars and any(re.search(rf"\b{re.escape(av)}\b", joined_all) for av in arg_vars):
                        tuple_safe = True
                    else:
                        # Non-args tuple assignment: treat conservatively unless rhs is safe
                        assigns.append((mm.group(2), mm.group(3).rstrip(";").strip()))

        if not assigns and not tuple_safe:
            return False

        # Check every non-tuple assignment RHS for safety
        for op, rhs in assigns:
            if re.match(rf"^{re.escape(s)}\s*\[", rhs) or re.match(rf"^strings\.Trim\w*\s*\(\s*{re.escape(s)}\b", rhs):
                continue
            parts = _extract_concat_operands(rhs, 0) if "+" in rhs else [rhs]
            for part in parts:
                p = _strip_outer_parens(part)
                if p == s:
                    continue
                if not _is_safe_sql_operand(
                    p, func_lines_before, func_lines_all, func_header,
                    const_strings, static_slices, static_return_funcs, _depth + 1,
                ):
                    return False

        return True

    return False


_FMT_SPEC_RE = re.compile(r"%(?:%|\[[0-9]+\])?[+#\- 0]*(?:\*|\d+)?(?:\.(?:\*|\d+))?[a-zA-Z]")


def _check_fmt_sprintf_sqli(
    call_text: str,
    func_lines_before: List[str],
    func_lines_all: List[str],
    func_header: str,
    const_strings: Dict[str, str],
    static_slices: Set[str],
    static_return_funcs: Set[str],
) -> bool:
    """Return True if a fmt.Sprintf(...) call interpolates unsafe operands into SQL."""
    open_idx = call_text.find("(")
    if open_idx == -1:
        return False
    inner, _ = _extract_balanced_call_args(call_text, open_idx)
    if inner is None:
        return False
    args = _split_top_level(inner, ",")
    if len(args) < 2:
        return False

    fmt_arg = args[0].strip()
    fmt_str = _unquote_literal(fmt_arg)
    if fmt_str is None and fmt_arg in const_strings:
        fmt_str = const_strings[fmt_arg]
    if not fmt_str:
        return False

    # Require SQL context with %s/%v/%q string formatting
    has_sql_ctx = bool(
        re.search(
            r"(?is)(?:\b(?:SELECT\b.*\bFROM|INSERT\s+INTO|DELETE\s+FROM|UPDATE\s+\S+\s+SET)\b"
            r"|\bIN\s*\(\s*'%[svq]'"
            r"|(?:^|\b(?:WHERE|AND|OR|SET)\b)\s*[a-zA-Z0-9_.]+\s*(?:=|!=|<>|LIKE)\s*'?%[svq]'?"
            r"|\b(?:ORDER\s+BY|GROUP\s+BY|LIMIT|OFFSET)\s+[^,\n]*%[svq])",
            fmt_str,
        )
    )
    if not has_sql_ctx:
        return False

    specs = [m.group(0) for m in _FMT_SPEC_RE.finditer(fmt_str) if m.group(0) != "%%"]
    if not specs:
        return False

    call_args = args[1:]
    for spec, arg_expr in zip(specs, call_args):
        verb = spec[-1]
        if verb not in ("s", "v", "q"):
            continue
        if not _is_safe_sql_operand(
            arg_expr, func_lines_before, func_lines_all, func_header,
            const_strings, static_slices, static_return_funcs,
        ):
            return True
    return False


def scan_sql_injection(
    rel_path: str,
    ext: str,
    content: str,
    lines: List[str],
    pkg_consts: Optional[Dict[str, str]] = None,
    pkg_slices: Optional[Set[str]] = None,
) -> List[Dict[str, Any]]:
    """Context-aware SQL injection analyzer for string concatenation (SAST-SQLI-002) and format/interpolation (SAST-SQLI-003)."""
    findings: List[Dict[str, Any]] = []
    file_consts, file_slices, static_return_funcs = _extract_file_sql_symbols(content, ext)
    const_strings = {**(pkg_consts or {}), **file_consts}
    static_slices = set(pkg_slices or set()) | file_slices

    n_lines = len(lines)
    in_go_const_block = False
    in_go_raw_const = False
    skip_until_idx = -1

    for idx0, raw_line in enumerate(lines):
        stripped = raw_line.strip()
        if ext == ".go" and in_go_raw_const:
            if "`" in raw_line:
                in_go_raw_const = False
            continue
        if not stripped or stripped.startswith(("//", "#", "/*", "*")):
            continue

        if ext == ".go":
            if re.match(r"^const\s*\($", stripped):
                in_go_const_block = True
                continue
            if in_go_const_block:
                if stripped == ")":
                    in_go_const_block = False
                elif _has_open_backtick(raw_line):
                    in_go_raw_const = True
                continue
            if stripped.startswith("const "):
                if _has_open_backtick(raw_line):
                    in_go_raw_const = True
                continue

        if idx0 <= skip_until_idx:
            continue

        # 1. Check SAST-SQLI-002: SQL string concatenation (`+`)
        lead_m = _SQL_CONCAT_LEAD_RE.search(raw_line)
        if lead_m and "+" in raw_line:
            if not (_LOG_OR_ERR_CALL_RE.search(raw_line) and not _DB_SINK_RE.search(raw_line)):
                # Gather continuation lines while trailing `+` OR an unclosed Go/JS backtick raw string spans lines
                expr_buf = raw_line
                end_idx0 = idx0
                while end_idx0 + 1 < n_lines and (
                    expr_buf.rstrip().endswith("+") or _has_open_backtick(expr_buf[lead_m.start():])
                ) and (end_idx0 - idx0) < 25:
                    end_idx0 += 1
                    expr_buf += "\n" + lines[end_idx0]

                operands = _extract_concat_operands(expr_buf, lead_m.start())
                dyn_operands = [op for op in operands if not _is_string_literal(_strip_outer_parens(op))]
                if dyn_operands:
                    f_start, f_end, f_hdr = _find_enclosing_func_lines(lines, idx0, ext)
                    f_before = lines[f_start:idx0]
                    f_all = lines[f_start:f_end]
                    unsafe_ops = [
                        op for op in dyn_operands
                        if not _is_safe_sql_operand(
                            op, f_before, f_all, f_hdr,
                            const_strings, static_slices, static_return_funcs,
                        )
                    ]
                    if unsafe_ops:
                        findings.append({
                            "severity": "HIGH",
                            "rule_id": "SAST-SQLI-002",
                            "title": "Potential SQL Injection via String Concatenation",
                            "file": rel_path,
                            "line": idx0 + 1,
                            "snippet": stripped[:140],
                        })
                        skip_until_idx = max(skip_until_idx, end_idx0)
                        continue

        # 2. Check SAST-SQLI-003: Go fmt.Sprintf SQL interpolation
        if ext == ".go" and "fmt.Sprintf(" in raw_line:
            sp_idx = raw_line.find("fmt.Sprintf(")
            call_buf = raw_line[sp_idx:]
            end_idx0 = idx0
            inner, _ = _extract_balanced_call_args(call_buf, call_buf.find("("))
            while inner is None and end_idx0 + 1 < n_lines and (end_idx0 - idx0) < 35:
                end_idx0 += 1
                call_buf += "\n" + lines[end_idx0]
                inner, _ = _extract_balanced_call_args(call_buf, call_buf.find("("))
            if inner is not None:
                f_start, f_end, f_hdr = _find_enclosing_func_lines(lines, idx0, ext)
                if _check_fmt_sprintf_sqli(
                    call_buf, lines[f_start:idx0], lines[f_start:f_end], f_hdr,
                    const_strings, static_slices, static_return_funcs,
                ):
                    findings.append({
                        "severity": "HIGH",
                        "rule_id": "SAST-SQLI-003",
                        "title": "Potential SQL Injection via Format String / Interpolation",
                        "file": rel_path,
                        "line": idx0 + 1,
                        "snippet": stripped[:140],
                    })
                    skip_until_idx = max(skip_until_idx, end_idx0)

        # 3. Check SAST-SQLI-003: Python f-string / .format() / % interpolation
        elif ext == ".py":
            fstr_m = re.search(
                r"""f(["'])\s*(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b.*?\1""",
                raw_line,
                re.IGNORECASE,
            )
            if fstr_m:
                braces = re.findall(r"\{([^}]+)\}", fstr_m.group(0))
                if any(
                    not (_ALL_CAPS_CONST_RE.match(b.strip()) or b.strip() in const_strings or _PLACEHOLDER_VAR_RE.match(b.strip()))
                    for b in braces
                ):
                    findings.append({
                        "severity": "HIGH",
                        "rule_id": "SAST-SQLI-003",
                        "title": "Potential SQL Injection via Format String / Interpolation",
                        "file": rel_path,
                        "line": idx0 + 1,
                        "snippet": stripped[:140],
                    })
            elif re.search(
                r"""(["'])\s*(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b.*?\1\s*(?:\.format\s*\(|%\s*(?:\(|[a-zA-Z_]))""",
                raw_line,
                re.IGNORECASE,
            ):
                findings.append({
                    "severity": "HIGH",
                    "rule_id": "SAST-SQLI-003",
                    "title": "Potential SQL Injection via Format String / Interpolation",
                    "file": rel_path,
                    "line": idx0 + 1,
                    "snippet": stripped[:140],
                })

    return findings


def scan_files(root: Path, only_files: Optional[List[str]] = None, include_tests: bool = False) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    only_set = set(only_files) if only_files is not None else None

    if only_set is None:
        findings.extend(check_git_env_hygiene(root))
        findings.extend(check_nextjs_security_config(root))
        findings.extend(check_docker_and_ci(root))

    go_pkg_cache: Dict[str, Tuple[Dict[str, str], Set[str]]] = {}

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]

        # Pre-collect Go package-level constants and static string slices per directory
        pkg_consts: Dict[str, str] = {}
        pkg_slices: Set[str] = set()
        if any(fn.endswith(".go") and not fn.endswith("_test.go") for fn in filenames):
            if dirpath not in go_pkg_cache:
                dc: Dict[str, str] = {}
                ds: Set[str] = set()
                for fn in filenames:
                    if fn.endswith(".go") and not fn.endswith("_test.go"):
                        try:
                            fc = (Path(dirpath) / fn).read_text(encoding="utf-8", errors="ignore")
                            c_map, s_set, _ = _extract_file_sql_symbols(fc, ".go")
                            dc.update(c_map)
                            ds.update(s_set)
                        except Exception:
                            pass
                go_pkg_cache[dirpath] = (dc, ds)
            pkg_consts, pkg_slices = go_pkg_cache[dirpath]

        for fname in filenames:
            fpath = Path(dirpath) / fname
            rel_path = str(fpath.relative_to(root)).replace("\\", "/")
            if only_set is not None and rel_path not in only_set:
                continue

            # Skip lockfiles and generated files
            if fname in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "composer.lock"):
                continue
            # Skip local .env files from secret regex dumping (checked by git hygiene instead)
            if fname.startswith(".env") and not fname.endswith((".example", ".sample", ".template")):
                continue

            ext = fpath.suffix.lower()
            if ext not in CODE_EXTENSIONS and ext not in CONFIG_EXTENSIONS:
                continue

            try:
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue

            lines = content.splitlines()
            skip_sast_for_test = (not include_tests) and is_test_file(rel_path)

            for idx, line in enumerate(lines, start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith(("//", "#", "/*", "*")):
                    continue

                # Check secret & config rules
                for sev, rule_id, title, pattern in SECRET_RULES:
                    match = pattern.search(line)
                    if match:
                        if rule_id == "SEC-SECRET-001" and not _has_pem_key_material(lines, idx - 1):
                            continue
                        # Redact potential secret in snippet
                        snippet = stripped[:140]
                        if match.groups():
                            secret_val = match.group(1)
                            if len(secret_val) > 4:
                                redacted = secret_val[:2] + "***REDACTED***" + secret_val[-2:]
                                snippet = snippet.replace(secret_val, redacted)
                        findings.append({
                            "severity": sev,
                            "rule_id": rule_id,
                            "title": title,
                            "file": rel_path,
                            "line": idx,
                            "snippet": snippet,
                        })

                # Check SAST rules on non-test code files (or all if --include-tests)
                if ext in CODE_EXTENSIONS and not skip_sast_for_test:
                    for sev, rule_id, title, pattern in SAST_RULES:
                        if pattern.search(line):
                            findings.append({
                                "severity": sev,
                                "rule_id": rule_id,
                                "title": title,
                                "file": rel_path,
                                "line": idx,
                                "snippet": stripped[:140],
                            })

            if ext in CODE_EXTENSIONS and not skip_sast_for_test:
                findings.extend(
                    scan_sql_injection(
                        rel_path,
                        ext,
                        content,
                        lines,
                        pkg_consts=pkg_consts if ext == ".go" else None,
                        pkg_slices=pkg_slices if ext == ".go" else None,
                    )
                )

            if ext in {".ts", ".tsx", ".js", ".jsx"} and not skip_sast_for_test:
                findings.extend(scan_route_auth_and_idor(root, rel_path, content, lines))

    # Sort by severity
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings.sort(key=lambda x: (sev_order.get(x["severity"], 9), x["file"], x["line"]))
    return findings


def format_markdown(root: Path, stack: Dict[str, Any], dep_audit: Dict[str, Any], findings: List[Dict[str, Any]]) -> str:
    out = []
    out.append(f"# Security Remediation Report (`security-remediation`)")
    out.append(f"**Target Project**: `{root}`\n")

    out.append("## 1. Detected Tech Stack")
    out.append(f"- **Languages**: {', '.join(stack['languages']) or 'Unknown'}")
    out.append(f"- **Frameworks**: {', '.join(stack['frameworks']) or 'None detected'}")
    out.append(f"- **Database / ORM**: {', '.join(stack['orm']) or 'None detected'}")
    out.append(f"- **Auth**: {', '.join(stack['auth']) or 'None detected'}")
    out.append(f"- **Package Managers**: {', '.join(stack['package_managers']) or 'None detected'}")
    if stack.get("runtimes"):
        out.append(f"- **Runtimes**: {', '.join(stack['runtimes'])}\n")
    else:
        out.append("")

    out.append("## 2. Dependency & CVE Audit")
    out.append(f"- **Audit Source**: `{dep_audit.get('source', 'none')}`")
    if "total_locked_packages" in dep_audit:
        out.append(f"- **Locked Packages Inspected**: {dep_audit['total_locked_packages']}")
    for note in dep_audit.get("notes", []):
        out.append(f"- **Note**: {note}")
    vulns = dep_audit.get("vulnerabilities", [])
    if not vulns:
        out.append("- **Findings**: No known dependency advisories flagged.\n")
    else:
        out.append("\n| Severity | Package | Version / Range | Dependency Type | Introduced By / Parent | Details |")
        out.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for v in vulns:
            dt = v.get("dep_type") or ("Bundled (inBundle)" if v.get("inBundle") else "Transitive")
            intro = v.get("introduced_by") or "-"
            out.append(f"| **{v['severity']}** | `{v['package']}` | `{v['range']}` | `{dt}` | {intro} | {v['via']} |")
        out.append("")

    out.append("## 3. Static Code & Configuration Findings (SAST & Secrets)")
    if not findings:
        out.append("No static vulnerabilities or hardcoded secrets detected.\n")
    else:
        counts: Dict[str, int] = {}
        for f in findings:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        summary = ", ".join(f"**{k}**: {v}" for k, v in counts.items())
        out.append(f"Summary: {summary}\n")
        out.append("| Severity | Rule ID | File:Line | Issue & Snippet |")
        out.append("| :--- | :--- | :--- | :--- |")
        for f in findings:
            loc = f"`{f['file']}:{f['line']}`"
            snip = f["snippet"].replace("|", "\\|").replace("`", "'")
            out.append(f"| **{f['severity']}** | `{f['rule_id']}` | {loc} | **{f['title']}**<br>`{snip}` |")
        out.append("")

    return "\n".join(out)


def main() -> None:
    parser = argparse.ArgumentParser(description="security-remediation: Hybrid DevSecOps & Cloudflare-style Adversarial Security Scanner")
    parser.add_argument("path", nargs="?", default=".", help="Path to project root")
    parser.add_argument("--format", choices=["markdown", "json"], default="markdown", help="Output format")
    parser.add_argument("-o", "--output", metavar="FILE", help="Save report output directly to FILE (.md or .json)")
    parser.add_argument("--staged", action="store_true", help="Fast pre-commit mode: only scan git staged files")
    parser.add_argument("--git-history", action="store_true", help="Scan recent git commit history for leaked secrets")
    parser.add_argument("--fix-cve", action="store_true", help="Auto-populate package.json overrides for OSV.dev CVEs")
    parser.add_argument("--no-osv", action="store_true", help="Skip live OSV.dev API calls and use only offline CVE database")
    parser.add_argument("--include-tests", action="store_true", help="Also run SAST rules on test/mock/fixture files (skipped by default to avoid noise)")
    parser.add_argument("--image", metavar="IMAGE_TAG", help="Scan local Docker/Podman container image using Trivy (e.g. specva-admin:sec-verify)")
    parser.add_argument("--trivy", action="store_true", help="Force deep local Trivy vulnerability & misconfig scan on project filesystem")
    parser.add_argument("--trivy-severity", default="HIGH,CRITICAL", metavar="LEVELS", help="Comma-separated Trivy severity filter (default: HIGH,CRITICAL; use ALL for unfiltered)")
    parser.add_argument("--emit-ledger", metavar="FILE", help="Write Cloudflare-style coverage-ledger.json to FILE")
    parser.add_argument("--validate-findings", metavar="FILE", help="Validate structured findings.json schema")
    args = parser.parse_args()

    root = Path(args.path).resolve()
    if not root.exists():
        print(f"Error: path {root} does not exist", file=sys.stderr)
        sys.exit(1)

    if args.validate_findings:
        ok, errs = validate_findings_file(Path(args.validate_findings))
        if ok:
            print(f"[security-remediation] findings schema valid: {args.validate_findings}")
            sys.exit(0)
        else:
            for e in errs:
                print(f"[security-remediation] schema error: {e}", file=sys.stderr)
            sys.exit(1)

    if args.emit_ledger:
        ledger = emit_coverage_ledger(root, Path(args.emit_ledger))
        print(f"[security-remediation] Emitted coverage ledger with {ledger['total_units']} security units to {args.emit_ledger}")
        if not args.staged and not args.git_history and not args.fix_cve:
            return

    stack = detect_stack(root)
    staged_files = get_staged_files(root) if args.staged else None

    if args.staged and staged_files is not None and "package-lock.json" not in staged_files:
        dep_audit = {"source": "skipped (--staged fast mode)", "vulnerabilities": [], "notes": []}
    else:
        dep_audit = run_dependency_audit(root, use_osv=not args.no_osv)

    if args.fix_cve:
        applied = apply_cve_overrides(root, dep_audit)
        if applied:
            dep_audit.setdefault("notes", []).append(f"Auto-applied package.json overrides: {', '.join(applied)}")

    findings = scan_files(root, only_files=staged_files, include_tests=args.include_tests)
    if args.git_history:
        findings.extend(scan_git_history(root))

    if args.image or args.trivy:
        trivy_findings, trivy_notes = run_trivy_scan(root, image_tag=args.image, severity=args.trivy_severity)
        findings.extend(trivy_findings)
        if trivy_notes:
            dep_audit.setdefault("notes", []).extend(trivy_notes)

    if args.format == "json":
        report_str = json.dumps({
            "project": str(root),
            "stack": stack,
            "dependency_audit": dep_audit,
            "findings": findings,
        }, indent=2)
    else:
        report_str = format_markdown(root, stack, dep_audit, findings)

    if args.output:
        out_path = Path(args.output)
        out_path.write_text(report_str + "\n", encoding="utf-8")
        print(f"[security-remediation] Report saved to: {out_path}")
    else:
        print(report_str)


if __name__ == "__main__":
    main()
