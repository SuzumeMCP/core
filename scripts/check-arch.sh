#!/usr/bin/env bash
# check-arch.sh — enforce the SuzumeMCP/server architecture dependency rules.
#
# Usage:
#   scripts/check-arch.sh [repo-dir]
#
# Exits 0 when every rule holds, non-zero otherwise. repo-dir defaults to the
# directory above scripts/ (the repository root); internal/arch/arch_test.go
# passes temporary fixture directories to prove that violations are caught.
#
# Rules (docs/suzumemcp-server-implementation-plan.md §1.3, §1.4):
#
#  1. Layers are one-directional: L5 cmd -> L4 -> L3 -> L2 -> L1 -> L0.
#     An internal package may only import packages in its own or a lower layer.
#       L0: platform, config, errors, crypto, snp, ratelimit
#       L1: store
#       L2: authz, principals, oauth, consoleauth, guardrails, nodes, jobs,
#           files, board, events, audit, guides
#       L3: core
#       L4: httpapi, consoleipc, entry/*
#       L5: cmd/*
#     - internal/errors may import only internal/platform among internal packages.
#     - Same-layer imports inside L2 are allowed only for the edges listed in
#       SAME_LAYER_L2 below (plan §1.3 rule 6: explicit allow-list).
#     - L4 packages have explicit internal allow-lists:
#         httpapi      : L0 only
#         consoleipc   : L0 + core, consoleauth, oauth
#         entry/<name> : L0 + core, httpapi + the domain packages of §1.4:
#             discovery: (none)      oauth: oauth       console: consoleauth
#             api: (none)            board: board       nodev0: snp, nodes, jobs
#             share: files           dav: files, authz mcp: (none)
#       so entry packages never reach internal/store or another domain directly.
#     - Any internal package that is not classified here is a violation, so a
#       new package must be placed in a layer deliberately.
#  2. database/sql and SQLite drivers may be imported only by internal/store
#     (and its sub-packages). SQL lives in internal/store and nowhere else.
#  3. internal/core must stay transport independent: it must not import net/http.
#  4. SQL statements live in internal/store only: a non-test Go file outside
#     internal/store must not contain SQL keyword string literals
#     (SELECT ... FROM / INSERT INTO / UPDATE ... SET / DELETE FROM /
#     REPLACE INTO). Only Go string literals are inspected (comments and
#     prose error messages do not match).
#
# The package graph is read with:
#   go list -f '{{.ImportPath}} {{join .Imports " "}}' ./...
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd -- "${1:-$SCRIPT_DIR/..}" && pwd)
cd "$ROOT"

if ! MOD=$(go list -m 2>/dev/null); then
  echo "check-arch: FAIL: cannot determine the module path in $ROOT" >&2
  exit 1
fi

if ! LIST=$(go list -f '{{.ImportPath}} {{join .Imports " "}}' ./...); then
  echo "check-arch: FAIL: go list ./... failed in $ROOT" >&2
  exit 1
fi

printf '%s\n' "$LIST" | awk -v mod="$MOD" '
function violation(pkg, msg) {
  printf "check-arch: VIOLATION: %s: %s\n", pkg, msg > "/dev/stderr"
  violations++
}

function layer_of(rel) {
  if (rel in LAYER) return LAYER[rel]
  if (index(rel, "internal/store/") == 1) return 1
  if (index(rel, "internal/arch/") == 1) return 99
  if (index(rel, "cmd/") == 1) return 5
  return -1
}

function allowed_l4(rel, impRel) {
  if (impRel in L0) return 1
  if (rel == "internal/httpapi") return 0
  if (rel == "internal/consoleipc")
    return impRel == "internal/core" || impRel == "internal/consoleauth" || impRel == "internal/oauth"
  if (index(rel, "internal/entry/") != 1) return 0
  if (impRel == "internal/core" || impRel == "internal/httpapi") return 1
  if (rel == "internal/entry/oauth") return impRel == "internal/oauth"
  # PR-08: entry/console calls the oauth and principals domain services and the
  # append-only audit recorder for the Console OAuth administration API.
  if (rel == "internal/entry/console")
    return impRel == "internal/consoleauth" || impRel == "internal/oauth" || impRel == "internal/principals" || impRel == "internal/audit"
  if (rel == "internal/entry/board") return impRel == "internal/board"
  if (rel == "internal/entry/nodev0")
    return impRel == "internal/snp" || impRel == "internal/nodes" || impRel == "internal/jobs"
  if (rel == "internal/entry/share") return impRel == "internal/files"
  if (rel == "internal/entry/dav") return impRel == "internal/files" || impRel == "internal/authz"
  return 0
}

BEGIN {
  split("platform config errors crypto snp ratelimit", a, " ")
  for (i = 1; i <= 6; i++) {
    LAYER["internal/" a[i]] = 0
    L0["internal/" a[i]] = 1
  }
  LAYER["internal/store"] = 1
  split("authz principals oauth consoleauth guardrails nodes jobs files board events audit guides", a, " ")
  for (i = 1; i <= 12; i++) LAYER["internal/" a[i]] = 2
  LAYER["internal/core"] = 3
  LAYER["internal/httpapi"] = 4
  LAYER["internal/consoleipc"] = 4
  split("discovery oauth console api board nodev0 share dav mcp", a, " ")
  for (i = 1; i <= 9; i++) LAYER["internal/entry/" a[i]] = 4
  split("internal/nodes>internal/authz internal/jobs>internal/authz internal/jobs>internal/events internal/files>internal/authz internal/board>internal/events internal/board>internal/authz internal/consoleauth>internal/audit", a, " ")
  for (i in a) SAME_L2[a[i]] = 1
  violations = 0
  checked = 0
}

{
  pkg = $1
  if (index(pkg, mod "/") != 1) next
  rel = substr(pkg, length(mod) + 2)
  if (rel == "internal/arch" || index(rel, "internal/arch/") == 1) next
  checked++
  la = layer_of(rel)
  if (la < 0 || la == 99) {
    violation(rel, "package is not classified in scripts/check-arch.sh")
    next
  }
  in_store = (rel == "internal/store" || index(rel, "internal/store/") == 1)
  for (i = 2; i <= NF; i++) {
    imp = $i

    # Rule 2: SQL and SQLite drivers only in internal/store.
    if (!in_store && (imp == "database/sql" || index(tolower(imp), "sqlite") > 0)) {
      violation(rel, "imports " imp " outside internal/store (SQL and SQLite drivers live only in internal/store)")
    }

    # Rule 3: internal/core is transport independent.
    if (rel == "internal/core" && (imp == "net/http" || index(imp, "net/http/") == 1)) {
      violation(rel, "imports " imp ": internal/core must stay transport independent (no net/http)")
    }

    if (index(imp, mod "/") != 1) continue
    impRel = substr(imp, length(mod) + 2)
    if (impRel == rel) continue

    lb = layer_of(impRel)
    if (lb < 0 || lb == 99) {
      violation(rel, "imports " impRel ": target is not a classified internal package")
      continue
    }

    # Rule 1: only same or lower layer.
    if (lb > la) {
      violation(rel, "imports " impRel " (L" lb "): layer violation, an L" la " package may only import L" la " or lower")
      continue
    }

    # internal/errors may depend only on internal/platform (plan §1.3 rule 5).
    if (rel == "internal/errors") {
      if (impRel != "internal/platform")
        violation(rel, "imports " impRel ": internal/errors may only depend on internal/platform")
      continue
    }

    # L4 packages use explicit allow-lists (covers same-layer entry -> httpapi).
    if (la == 4) {
      if (!allowed_l4(rel, impRel))
        violation(rel, "imports " impRel ": not in the dependency allow-list for " rel)
      continue
    }

    if (lb < la) continue

    # Same layer (lb == la) below L4.
    if (la == 0 || la == 1 || la == 5) continue
    if (la == 2) {
      if (!((rel ">" impRel) in SAME_L2))
        violation(rel, "imports " impRel ": same-layer L2 import is not in the allow-list")
      continue
    }
    if (la == 3) {
      violation(rel, "imports " impRel ": unexpected same-layer L3 import")
      continue
    }
  }
}

END {
  if (violations == 0) {
    printf "check-arch: PASS (%d packages checked)\n", checked
  } else {
    printf "check-arch: FAIL (%d violation(s), %d packages checked)\n", violations, checked > "/dev/stderr"
    exit 1
  }
}
'

# Rule 4: SQL string literals live in internal/store only.
if ! command -v python3 >/dev/null 2>&1; then
  echo "check-arch: FAIL: python3 is required for the SQL string literal check" >&2
  exit 1
fi
if ! python3 - "$ROOT" <<'PY'
import os, re, sys

PATTERNS = [
    ("SELECT ... FROM", re.compile(r'\bSELECT\b[\s\S]{0,600}?\bFROM\s+[A-Za-z_][\w"]*(?:\s+(?:WHERE|ORDER\s+BY|LIMIT|LEFT|INNER|JOIN|GROUP\s+BY|HAVING|UNION|OFFSET|AS)\b|\s*;?\s*$|\s*\))', re.I)),
    ("INSERT INTO", re.compile(r'\bINSERT\s+(?:OR\s+\w+\s+)?INTO\s+[A-Za-z_][\w"]*\s*\(', re.I)),
    ("UPDATE ... SET", re.compile(r'\bUPDATE\s+[A-Za-z_][\w.]*\s+SET\s+[\w"]+\s*=', re.I)),
    ("DELETE FROM", re.compile(r'\bDELETE\s+FROM\s+[A-Za-z_][\w"]*(?:\s+WHERE\b|\s*;?\s*$)', re.I)),
    ("REPLACE INTO", re.compile(r'\bREPLACE\s+INTO\s+[A-Za-z_][\w"]*\s*\(', re.I)),
]

def literals(src):
    """Yield (line_no, content) for each Go string literal and '+' chain."""
    i, n, line = 0, len(src), 1
    chain, chain_line, last = [], 0, None
    def flush():
        if chain:
            yield chain_line, " ".join(chain)
    while i < n:
        c = src[i]
        if c == '\n':
            line += 1; i += 1
            if last == 'string':
                last = 'other'
                yield from flush(); chain = []
            continue
        if c in ' \t\r':
            i += 1; continue
        if c == '/' and i + 1 < n and src[i+1] == '/':
            j = src.find('\n', i)
            if j < 0: j = n
            i = j; continue
        if c == '/' and i + 1 < n and src[i+1] == '*':
            j = src.find('*/', i + 2)
            if j < 0: j = n
            line += src.count('\n', i, j + 2)
            i = j + 2
            if last == 'string':
                last = 'other'
                yield from flush(); chain = []
            continue
        if c == '"':
            start_line = line
            i += 1; buf = []
            while i < n:
                ch = src[i]
                if ch == '\\' and i + 1 < n:
                    nx = src[i+1]
                    buf.append({'n': '\n', 't': '\t', 'r': '\r', '"': '"', '\\': '\\'}.get(nx, nx))
                    i += 2; continue
                if ch == '"':
                    i += 1; break
                if ch == '\n': line += 1
                buf.append(ch); i += 1
            content = ''.join(buf)
            if last in ('string', 'plus') and chain:
                chain.append(content)
            else:
                chain = [content]; chain_line = start_line
            last = 'string'
            continue
        if c == '`':
            start_line = line
            j = src.find('`', i + 1)
            if j < 0: j = n
            content = src[i+1:j]
            line += content.count('\n')
            i = j + 1
            if last in ('string', 'plus') and chain:
                chain.append(content)
            else:
                chain = [content]; chain_line = start_line
            last = 'string'
            continue
        if c == "'":
            i += 1
            while i < n:
                ch = src[i]
                if ch == '\\' and i + 1 < n:
                    i += 2; continue
                if ch == "'":
                    i += 1; break
                if ch == '\n': line += 1
                i += 1
            if last == 'string':
                last = 'other'
                yield from flush(); chain = []
            last = 'other'
            continue
        if c == '+':
            if last == 'string':
                last = 'plus'
            else:
                if chain:
                    yield from flush(); chain = []
                last = 'other'
            i += 1; continue
        if last == 'string':
            yield from flush(); chain = []
        last = 'other'
        i += 1
    if chain:
        yield from flush()

def main(root):
    violations = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ('.git', 'vendor', 'node_modules')]
        for fn in filenames:
            if not fn.endswith('.go') or fn.endswith('_test.go'):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, '/')
            if rel == 'internal/store' or rel.startswith('internal/store/'):
                continue
            try:
                with open(full, encoding='utf-8') as f:
                    src = f.read()
            except Exception as e:
                print("check-arch: FAIL: cannot read %s: %s" % (rel, e), file=sys.stderr)
                return 2
            for ln, lit in literals(src):
                for name, pat in PATTERNS:
                    m = pat.search(lit)
                    if m:
                        snippet = ' '.join(m.group(0).split())[:80]
                        print("check-arch: VIOLATION: %s:%d: SQL string literal (%s): %s" % (rel, ln, name, snippet), file=sys.stderr)
                        violations += 1
                        break
    return 1 if violations else 0

sys.exit(main(sys.argv[1]))
PY
then
  echo "check-arch: FAIL (SQL string literal outside internal/store)" >&2
  exit 1
fi
