#!/usr/bin/env python3
"""Compute the file set a case's snapshots are restricted to.

  scope = C1's changed code files  ∪  files that reference the functions C1 changed (found with `git grep`)

Writes the resulting file list into case.json as "snapshot_paths"; slice_prepare.py / static_scan.py then
`git archive` only those files (plus each commit's own changed files).

Usage: python3 tools/scope_files.py --case <case_dir> [--max-files 150]
Env  : none; reads case.json (c1, repo_path, language).
"""
import json, os, re, subprocess, sys
from collections import Counter
from pathlib import Path

C_FAMILY = [".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hpp", ".hh", ".hxx", ".h++"]
LANG_EXT = {"python": [".py"], "java": [".java"], "c": C_FAMILY, "cpp": C_FAMILY, "c++": C_FAMILY,
            "go": [".go"], "php": [".php"], "javascript": [".js", ".jsx", ".ts", ".tsx"], "typescript": [".ts", ".tsx"],
            "ruby": [".rb"], "csharp": [".cs"], "rust": [".rs"], "kotlin": [".kt"], "scala": [".scala"]}
# tokens that appear in hunk-header context but are not the function name
STOP = {"if", "for", "while", "switch", "return", "static", "public", "private", "protected", "final",
        "void", "int", "char", "const", "def", "func", "function", "class", "struct", "else", "case",
        "unsigned", "signed", "long", "short", "double", "float", "bool", "async", "await", "new", "get",
        "set", "self", "this", "typedef", "enum", "namespace", "template", "inline", "extern"}
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@\s*(.*)$")
IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")
DEF = re.compile(r"(?:def|function|func)\s+([A-Za-z_][A-Za-z0-9_]*)|"          # py/js/go
                 r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{]*\)\s*\{|"              # c/java definition
                 r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:function|\([^)]*\)\s*=>)")  # js assigned fn

def git(repo, *a, timeout=180):
    return subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True,
                          errors="replace", timeout=timeout)

def changed_code_files(repo, c1, exts):
    out = git(repo, "diff-tree", "--no-commit-id", "--name-only", "-r", c1).stdout
    return [f for f in out.split("\n") if f and any(f.endswith(e) for e in exts) and "test" not in f.lower()]

def function_symbols(repo, c1, files):
    """Enclosing-function names from hunk headers + names of functions defined in added lines."""
    syms = set()
    diff = git(repo, "show", "--format=", "-U0", c1, "--", *files).stdout if files else ""
    for line in diff.splitlines():
        m = HUNK.match(line)
        if m and m.group(1):
            ctx = m.group(1)
            toks = [t for t in IDENT.findall(ctx.split("(")[0])] if "(" in ctx else IDENT.findall(ctx)
            if toks:
                syms.add(toks[-1])                      # token just before '(' is the function name
        elif line.startswith("+") and not line.startswith("+++"):
            for g in DEF.findall(line):
                for name in g:
                    if name: syms.add(name)
    return {s for s in syms if s.lower() not in STOP and len(s) >= 3}

def caller_files(repo, c1, symbols, exts, cap):
    """git grep the C1 tree for each symbol; returns file -> hit count."""
    hits = Counter(); prefix = f"{c1}:"
    pathspec = [f"*{e}" for e in exts]
    for s in symbols:
        try: r = git(repo, "grep", "-l", "-w", "--fixed-strings", s, c1, "--", *pathspec, timeout=90)
        except Exception: continue
        for f in r.stdout.split("\n"):
            if f.startswith(prefix): f = f[len(prefix):]
            if f: hits[f] += 1
        if len(hits) > cap * 4:
            break
    return hits

def main():
    argv = sys.argv[1:]
    case_dir = Path(argv[argv.index("--case") + 1]) if "--case" in argv else Path.cwd()
    max_files = int(argv[argv.index("--max-files") + 1]) if "--max-files" in argv else 150
    case = json.loads((case_dir / "case.json").read_text())
    repo, c1, lang = case["repo_path"], case["c1"], case.get("language", "python")
    exts = LANG_EXT.get((lang or "").strip().lower())
    if not exts:                       # unknown language: fall back to every code extension we know
        exts = sorted({e for v in LANG_EXT.values() for e in v})
        print(f"scope_files: unknown language {lang!r} — scoping over all known code extensions", flush=True)
    changed = changed_code_files(repo, c1, exts)
    syms = function_symbols(repo, c1, changed)
    hits = caller_files(repo, c1, syms, exts, max_files) if syms else Counter()
    if not hits:
        # fallback: no resolvable caller symbols -> include sibling files in the changed files' directories
        import posixpath
        dirs = {posixpath.dirname(f) for f in changed}
        tree = git(repo, "ls-tree", "-r", "--name-only", c1).stdout.split("\n")
        for f in tree:
            if f and any(f.endswith(e) for e in exts) and "test" not in f.lower() and posixpath.dirname(f) in dirs:
                hits[f] += 1
    # scope = changed files (always) + top caller/sibling files by hit count, capped
    scope = list(dict.fromkeys(changed))
    for f, _ in hits.most_common():
        if f not in scope: scope.append(f)
        if len(scope) >= max_files: break
    case["snapshot_paths"] = scope
    case["scope"] = {"symbols": sorted(syms), "changed_files": changed, "caller_files": len(hits),
                     "scoped_to": len(scope), "mode": "callers"}
    (case_dir / "case.json").write_text(json.dumps(case, indent=2))
    print(f"symbols({len(syms)}): {sorted(syms)[:12]}{'...' if len(syms) > 12 else ''}")
    print(f"changed files: {len(changed)} | caller files (grep): {len(hits)} | scope -> {len(scope)} files")

if __name__ == "__main__":
    main()
