#!/usr/bin/env python3
"""AiohttpCodeCert Trust-Boundary, Dual-TCB, Isolated TempDir CVE-Reintro & Hard-Negative Self-Test CLI.

Subcommands:
  - `boundary`: Anti-Goodhart Dual-TCB 4-strata project-owned + 5-strata full-repo audit
                (strictly excludes vendored `lean/Vendor/ConstellationCoreSingle.lean` 2,466 LOC
                from the Tier-1 `<= 5.0%` denominator; 0-LOC delta vs `rc trust-audit boundary`).
  - `cve-reintro`: Runs unpatched clean baseline + 12/12 surgical reverse patches inside
                   disposable `TemporaryDirectory()` copies (`git apply --check`, `git apply`,
                   isolated `PYTHONPATH=<tmp>/third_party/aiohttp`, `AIOHTTP_NO_EXTENSIONS=1`,
                   `live_repo_unchanged == True`).
  - `self-test`: Executes 5 hard-negative checks (`reject_silent_pass_mirage`, `reject_corrupt_patch`,
                 `anti_goodhart_vendor_excluded`, `reject_syntax_error_mirage`, and
                 `reject_lean_sorry_after_dash_string_literal`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

os.environ.setdefault("CUDA_VISIBLE_DEVICES", "-1")
os.environ.setdefault("HIPPO_TELEMETRY", "0")
os.environ.setdefault("CONNECTOME_DISABLE_LEDGER", "1")
os.environ.setdefault("PYTHONUTF8", "1")
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
os.environ.setdefault("ELAN_NO_UPDATE", "1")
os.environ.setdefault("AIOHTTP_NO_EXTENSIONS", "1")

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".lake",
        ".venv",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".ty_cache",
        "__pycache__",
        "third_party",
        "neg",
    }
)

LEAN_FORBIDDEN_RE = re.compile(
    r"(?:\b(?:sorry|sorryAx|native_decide|unsafe|partial)\b|Lean\.ofReduceBool|@\[[^\]]*\b(?:implemented_by|extern)\b)"
)
PY_FORBIDDEN_RE = re.compile(r"\b(?:ctypes\.|cffi\b)")


def strip_lean_comments_and_strings(text: str) -> list[str]:
    """Strip Lean `--` and nested `/- ... -/` comments while preserving code outside string literals."""
    out: list[str] = []
    block_depth = 0
    in_str = False
    for raw in text.splitlines():
        buf: list[str] = []
        i = 0
        n = len(raw)
        while i < n:
            ch = raw[i]
            nxt = raw[i + 1] if i + 1 < n else ""
            if block_depth > 0:
                if ch == "/" and nxt == "-":
                    block_depth += 1
                    i += 2
                    continue
                if ch == "-" and nxt == "/":
                    block_depth -= 1
                    i += 2
                    continue
                i += 1
                continue
            if in_str:
                if ch == "\\" and i + 1 < n:
                    buf.append("  ")
                    i += 2
                    continue
                if ch == '"':
                    in_str = False
                    buf.append('"')
                else:
                    buf.append(" ")
                i += 1
                continue
            if ch == "-" and nxt == "-":
                break
            if ch == "/" and nxt == "-":
                block_depth += 1
                i += 2
                continue
            if ch == '"':
                in_str = True
                buf.append('"')
                i += 1
                continue
            buf.append(ch)
            i += 1
        out.append("".join(buf))
    return out


def strip_python_comments(text: str) -> list[str]:
    """Count non-empty, non-comment Python lines (matching `rc trust-audit boundary` Python lexer)."""
    out: list[str] = []
    in_triple: str | None = None
    for raw in text.splitlines():
        s = raw.strip()
        if not s:
            continue
        if in_triple is not None:
            if in_triple in s:
                in_triple = None
            continue
        if s.startswith("#"):
            continue
        if s.startswith('"""') or s.startswith("'''"):
            quote = s[:3]
            if s.count(quote) >= 2 and len(s) >= 6:
                continue
            in_triple = quote
            continue
        out.append(raw)
    return out


def count_lean_code_lines(text: str) -> tuple[int, list[str]]:
    stripped = strip_lean_comments_and_strings(text)
    loc = 0
    hits: list[str] = []
    for line_no, code in enumerate(stripped, start=1):
        if code.strip():
            loc += 1
            m = LEAN_FORBIDDEN_RE.search(code)
            if m:
                hits.append(f"L{line_no}:{m.group(0)}")
    return loc, hits


def compute_boundary(repo_root: Path, max_tier1_ratio: float = 0.05) -> dict[str, Any]:
    root = repo_root.resolve()
    tier1_loc = 0
    tier2_loc = 0
    verified_lean_loc = 0
    safe_host_py_loc = 0
    vendored_canon_loc = 0
    violations: list[str] = []
    per_file: dict[str, dict[str, Any]] = {}

    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        rel = p.relative_to(root).as_posix()
        ext = p.suffix.lower()

        if ext == ".lean":
            txt = p.read_text(encoding="utf-8", errors="replace")
            loc, hits = count_lean_code_lines(txt)
            if rel.startswith("lean/Vendor/"):
                stratum = "stratum5_vendored_canon"
                vendored_canon_loc += loc
            elif rel.endswith("Spec/SecuritySpec.lean"):
                stratum = "stratum1_tier1_spec"
                tier1_loc += loc
            elif "/Spec/" in rel:
                stratum = "stratum2_tier2_model"
                tier2_loc += loc
                verified_lean_loc += loc
            else:
                stratum = "stratum3_disjoint_proofs"
                verified_lean_loc += loc
            if hits:
                violations.append(f"{rel}: forbidden Lean token(s) {hits}")
            per_file[rel] = {"stratum": stratum, "loc": loc}
        elif ext == ".py":
            txt = p.read_text(encoding="utf-8", errors="replace")
            lines = strip_python_comments(txt)
            loc = len(lines)
            safe_host_py_loc += loc
            for idx, ln in enumerate(lines, start=1):
                if PY_FORBIDDEN_RE.search(ln) and not rel.endswith("scripts/trust_audit.py"):
                    violations.append(f"{rel}:L{idx}: forbidden FFI/ctypes call")
            per_file[rel] = {"stratum": "stratum4_safe_host_python", "loc": loc}

    disjoint_proof_lean_loc = verified_lean_loc - tier2_loc
    project_owned_4strata_loc = tier1_loc + tier2_loc + disjoint_proof_lean_loc + safe_host_py_loc
    full_5strata_loc = project_owned_4strata_loc + vendored_canon_loc

    if tier1_loc <= 0:
        violations.append("tier1_spec_loc == 0 (empty Tier-1 SecuritySpec)")
    tier1_ratio = (tier1_loc / project_owned_4strata_loc) if project_owned_4strata_loc > 0 else 1.0
    if tier1_ratio > max_tier1_ratio:
        violations.append(
            f"anti_goodhart_tier1_breach: {tier1_loc}/{project_owned_4strata_loc} = {tier1_ratio:.4f} > {max_tier1_ratio:.4f}"
        )

    passed = len(violations) == 0
    return {
        "schema": "aiohttp_codecert_trust_boundary/v1",
        "ok": passed,
        "passed": passed,
        "verdict": "PASS_TRUST_BOUNDARY" if passed else "FAIL_TRUST_BOUNDARY",
        "repo_root": ".",
        "files_scanned": len(per_file),
        "anti_goodhart_vendor_excluded": True,
        "max_tier1_ratio": max_tier1_ratio,
        "tier1_spec_loc": tier1_loc,
        "tier2_model_loc": tier2_loc,
        "disjoint_proof_lean_loc": disjoint_proof_lean_loc,
        "verified_lean_loc": verified_lean_loc,
        "safe_host_python_loc": safe_host_py_loc,
        "project_owned_4strata_loc": project_owned_4strata_loc,
        "tier1_project_owned_ratio": round(tier1_ratio, 6),
        "tier1_project_owned_pct": round(tier1_ratio * 100.0, 2),
        "vendored_canon_loc": vendored_canon_loc,
        "full_5strata_repo_loc": full_5strata_loc,
        "full_5strata_tier1_pct": round(
            (tier1_loc / full_5strata_loc) * 100.0 if full_5strata_loc > 0 else 0.0, 2
        ),
        "violations": violations,
        "per_file": per_file,
    }


def _snapshot_tree(root: Path, skip_names: frozenset[str]) -> dict[str, tuple[int, int]]:
    snap: dict[str, tuple[int, int]] = {}
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(root).parts
        if any(part in skip_names for part in rel_parts):
            continue
        st = p.stat()
        snap[p.relative_to(root).as_posix()] = (st.st_mtime_ns, st.st_size)
    return snap


def _pearson(xs: list[float], ys: list[float]) -> float:
    n = len(xs)
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True))
    dx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    dy = math.sqrt(sum((y - my) ** 2 for y in ys))
    if dx == 0.0 or dy == 0.0:
        return 0.0
    return num / (dx * dy)


def _run_single_reintro_case(
    repo_root: Path,
    case: dict[str, Any],
    copy_ignore: frozenset[str],
    default_patch_cwd: str,
    timeout_sec: int,
) -> dict[str, Any]:
    case_id = str(case["case_id"])
    patch_rel = str(case["patch"])
    expected_sha = str(case.get("patch_sha256", "")).strip().lower()
    expected_token = str(case["expected_witness_token"])
    patch_cwd_rel = str(case.get("patch_cwd", default_patch_cwd))
    t0 = time.monotonic()

    patch_path = (repo_root / patch_rel).resolve()
    if not patch_path.is_file():
        return {
            "case_id": case_id,
            "passed": False,
            "verdict": "FAIL_PATCH_APPLY",
            "detail": f"missing patch file: {patch_rel}",
            "duration_sec": round(time.monotonic() - t0, 3),
        }
    actual_sha = hashlib.sha256(patch_path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    if expected_sha and actual_sha != expected_sha:
        return {
            "case_id": case_id,
            "passed": False,
            "verdict": "FAIL_PATCH_HASH_MISMATCH",
            "detail": f"expected {expected_sha}, got {actual_sha}",
            "duration_sec": round(time.monotonic() - t0, 3),
        }

    def _ignore(_src: str, names: list[str]) -> set[str]:
        return {n for n in names if n in copy_ignore}

    with tempfile.TemporaryDirectory(prefix="aiohttp_reintro_") as td:
        tmp_repo = Path(td) / "aiohttp-codecert"
        shutil.copytree(repo_root, tmp_repo, ignore=_ignore)
        target_dir = (tmp_repo / patch_cwd_rel).resolve()
        tmp_patch = (tmp_repo / patch_rel).resolve()

        chk = subprocess.run(
            ["git", "apply", "--check", str(tmp_patch)],
            cwd=str(target_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if chk.returncode != 0:
            return {
                "case_id": case_id,
                "passed": False,
                "verdict": "FAIL_PATCH_APPLY",
                "detail": f"git apply --check failed (rc={chk.returncode})",
                "duration_sec": round(time.monotonic() - t0, 3),
            }

        ap = subprocess.run(
            ["git", "apply", str(tmp_patch)],
            cwd=str(target_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if ap.returncode != 0:
            return {
                "case_id": case_id,
                "passed": False,
                "verdict": "FAIL_PATCH_APPLY",
                "detail": f"git apply failed (rc={ap.returncode})",
                "duration_sec": round(time.monotonic() - t0, 3),
            }

        short_id = case_id.split("_", 1)[0]
        cmd = [sys.executable, "-B", "scripts/run_py_witness.py", "--case", short_id]
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONUTF8"] = "1"
        env["AIOHTTP_NO_EXTENSIONS"] = "1"
        proc = subprocess.run(
            cmd,
            cwd=str(tmp_repo),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
        combined = f"{proc.stdout}\n{proc.stderr}"
        dur = round(time.monotonic() - t0, 3)
        if proc.returncode == 0:
            return {
                "case_id": case_id,
                "passed": False,
                "verdict": "FAIL_SILENT_PASS_MIRAGE",
                "exit_code": 0,
                "matched_tokens": [],
                "missing_tokens": [expected_token],
                "duration_sec": dur,
            }
        if expected_token not in combined:
            return {
                "case_id": case_id,
                "passed": False,
                "verdict": "FAIL_MISSING_WITNESS_TOKEN",
                "exit_code": proc.returncode,
                "matched_tokens": [],
                "missing_tokens": [expected_token],
                "duration_sec": dur,
            }
        return {
            "case_id": case_id,
            "passed": True,
            "verdict": "PASS_BUG_CAUGHT",
            "exit_code": proc.returncode,
            "matched_tokens": [expected_token],
            "missing_tokens": [],
            "duration_sec": dur,
        }


def run_cve_reintro(repo_root: Path, spec_path: Path) -> dict[str, Any]:
    root = repo_root.resolve()
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    copy_ignore = frozenset(
        {".git", ".lake", ".venv", ".pytest_cache", ".ruff_cache", "__pycache__"}
        | set(spec.get("copy_ignore", []))
    )
    default_patch_cwd = str(spec.get("patch_cwd", "third_party/aiohttp"))
    timeout_sec = int(spec.get("timeout_sec", 60))

    before = _snapshot_tree(
        root, frozenset({".git", ".lake", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache"})
    )

    def _ignore(_src: str, names: list[str]) -> set[str]:
        return {n for n in names if n in copy_ignore}

    with tempfile.TemporaryDirectory(prefix="aiohttp_clean_") as td:
        tmp_clean = Path(td) / "aiohttp-codecert"
        shutil.copytree(root, tmp_clean, ignore=_ignore)
        clean_proc = subprocess.run(
            [sys.executable, "-B", "scripts/run_py_witness.py", "--case", "ALL"],
            cwd=str(tmp_clean),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
        clean_baseline_passed = clean_proc.returncode == 0

    results: list[dict[str, Any]] = []
    lean_surrogate = [0.0]
    py_anchor = [0.0 if clean_baseline_passed else 1.0]

    for case in spec["cases"]:
        res = _run_single_reintro_case(root, case, copy_ignore, default_patch_cwd, timeout_sec)
        results.append(res)
        short_id = str(case["case_id"]).split("_", 1)[0]
        olean = (
            root
            / "lean"
            / ".lake"
            / "build"
            / "lib"
            / "lean"
            / "AiohttpCodeCert"
            / "BugInjection"
            / "Historical"
            / short_id
            / "Disproof.olean"
        )
        lean_surrogate.append(1.0 if olean.is_file() else 0.0)
        py_anchor.append(1.0 if res["verdict"] == "PASS_BUG_CAUGHT" else 0.0)

    after = _snapshot_tree(
        root, frozenset({".git", ".lake", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache"})
    )
    live_unchanged = before == after
    passed_cases = sum(1 for r in results if r["passed"])
    failed_cases = len(results) - passed_cases
    corr = round(_pearson(lean_surrogate, py_anchor), 6)
    overall_ok = clean_baseline_passed and failed_cases == 0 and live_unchanged and corr >= 0.85

    return {
        "schema": "aiohttp_codecert_cve_reintro/v1",
        "ok": overall_ok,
        "passed": overall_ok,
        "verdict": "PASS_ALL_BUGS_CAUGHT" if overall_ok else "FAIL_CVE_REINTRO_INCOMPLETE",
        "repo_root": ".",
        "clean_baseline_passed": clean_baseline_passed,
        "total_cases": len(results),
        "passed_cases": passed_cases,
        "failed_cases": failed_cases,
        "live_repo_unchanged": live_unchanged,
        "surrogate_anchor_pearson_r": corr,
        "cases": results,
    }


def run_self_test(repo_root: Path) -> dict[str, Any]:
    root = repo_root.resolve()
    checks: list[dict[str, Any]] = []
    copy_ignore = frozenset(
        {".git", ".lake", ".venv", ".pytest_cache", ".ruff_cache", "__pycache__"}
    )

    # Check 1: FAIL_SILENT_PASS_MIRAGE (benign no-op comment patch on cookiejar.py)
    with tempfile.TemporaryDirectory(prefix="aiohttp_st1_") as td:
        mini_repo = Path(td) / "aiohttp-codecert"
        shutil.copytree(root, mini_repo, ignore=lambda _s, ns: {n for n in ns if n in copy_ignore})
        noop_file = mini_repo / "patches" / "_selftest_noop.diff"
        noop_file.write_text(
            "--- a/aiohttp/cookiejar.py\n"
            "+++ b/aiohttp/cookiejar.py\n"
            "@@ -1,3 +1,4 @@\n"
            "+# benign noop comment for hard-negative mirage self-test\n"
            " import asyncio\n"
            " import calendar\n"
            " import contextlib\n",
            encoding="utf-8",
            newline="\n",
        )
        res1 = _run_single_reintro_case(
            mini_repo,
            {
                "case_id": "H12_noop_mirage",
                "patch": "patches/_selftest_noop.diff",
                "expected_witness_token": "WITNESS_H12_COOKIEJAR_UNRESTRICTED_PICKLE",
            },
            copy_ignore,
            "third_party/aiohttp",
            30,
        )
        checks.append(
            {
                "name": "reject_silent_pass_mirage",
                "passed": (not res1["passed"]) and res1["verdict"] == "FAIL_SILENT_PASS_MIRAGE",
                "observed_verdict": res1["verdict"],
            }
        )

    # Check 2: Corrupt / unapplicable patch rejection
    with tempfile.TemporaryDirectory(prefix="aiohttp_st2_") as td:
        mini_repo = Path(td) / "aiohttp-codecert"
        shutil.copytree(root, mini_repo, ignore=lambda _s, ns: {n for n in ns if n in copy_ignore})
        bad_patch = mini_repo / "patches" / "_selftest_corrupt.diff"
        bad_patch.write_text(
            "--- a/aiohttp/cookiejar.py\n"
            "+++ b/aiohttp/cookiejar.py\n"
            "@@ -1,2 +1,2 @@\n"
            "-NONEXISTENT_LINE_XYZ\n"
            "+BROKEN\n",
            encoding="utf-8",
            newline="\n",
        )
        res2 = _run_single_reintro_case(
            mini_repo,
            {
                "case_id": "H12_corrupt_patch",
                "patch": "patches/_selftest_corrupt.diff",
                "expected_witness_token": "WITNESS_H12_COOKIEJAR_UNRESTRICTED_PICKLE",
            },
            copy_ignore,
            "third_party/aiohttp",
            30,
        )
        checks.append(
            {
                "name": "reject_corrupt_patch",
                "passed": (not res2["passed"]) and res2["verdict"] == "FAIL_PATCH_APPLY",
                "observed_verdict": res2["verdict"],
            }
        )

    # Check 3: anti_goodhart_vendor_excluded (2,466-LOC vendored canon cannot rescue 6.0% Tier-1 breach)
    with tempfile.TemporaryDirectory(prefix="aiohttp_st3_") as td:
        syn = Path(td) / "syn_repo"
        (syn / "lean" / "AiohttpCodeCert" / "Spec").mkdir(parents=True)
        (syn / "lean" / "AiohttpCodeCert" / "Proofs").mkdir(parents=True)
        (syn / "lean" / "Vendor").mkdir(parents=True)
        (syn / "lean" / "AiohttpCodeCert" / "Spec" / "SecuritySpec.lean").write_text(
            "\n".join(f"def p{i} : Prop := True" for i in range(60)) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        (syn / "lean" / "AiohttpCodeCert" / "Proofs" / "P.lean").write_text(
            "\n".join(f"theorem t{i} : True := trivial" for i in range(940)) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        (syn / "lean" / "Vendor" / "ConstellationCoreSingle.lean").write_text(
            "\n".join(f"def v{i} : Nat := {i}" for i in range(2466)) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        b_rep = compute_boundary(syn, max_tier1_ratio=0.05)
        checks.append(
            {
                "name": "anti_goodhart_vendor_excluded",
                "passed": (not b_rep["passed"])
                and b_rep["tier1_project_owned_pct"] == 6.0
                and b_rep["full_5strata_tier1_pct"] < 5.0
                and any("anti_goodhart_tier1_breach" in v for v in b_rep["violations"]),
                "tier1_project_owned_pct": b_rep["tier1_project_owned_pct"],
                "full_5strata_tier1_pct": b_rep["full_5strata_tier1_pct"],
            }
        )

    # Check 4: SYNTAX_OR_IMPORT_ERROR_NOT_WITNESS (SyntaxError in patched cookiejar.py must NOT spoof PASS_BUG_CAUGHT)
    with tempfile.TemporaryDirectory(prefix="aiohttp_st4_") as td:
        mini_repo = Path(td) / "aiohttp-codecert"
        shutil.copytree(root, mini_repo, ignore=lambda _s, ns: {n for n in ns if n in copy_ignore})
        syn_patch = mini_repo / "patches" / "_selftest_syntax.diff"
        syn_patch.write_text(
            "--- a/aiohttp/cookiejar.py\n"
            "+++ b/aiohttp/cookiejar.py\n"
            "@@ -1,3 +1,4 @@\n"
            "+def broken_syntax(:\n"
            " import asyncio\n"
            " import calendar\n"
            " import contextlib\n",
            encoding="utf-8",
            newline="\n",
        )
        res4 = _run_single_reintro_case(
            mini_repo,
            {
                "case_id": "H12_syntax_mirage",
                "patch": "patches/_selftest_syntax.diff",
                "expected_witness_token": "WITNESS_H12_COOKIEJAR_UNRESTRICTED_PICKLE",
            },
            copy_ignore,
            "third_party/aiohttp",
            30,
        )
        checks.append(
            {
                "name": "reject_syntax_error_mirage",
                "passed": (not res4["passed"]) and res4["verdict"] == "FAIL_MISSING_WITNESS_TOKEN",
                "observed_verdict": res4["verdict"],
            }
        )

    # Check 5: String-literal-aware Lean comment scanner catches same-line `sorry` after `"--"` string
    _, hits5 = count_lean_code_lines(
        'def bad : String := "https://example.com -- not a comment" ++ sorry\n'
    )
    checks.append(
        {
            "name": "reject_lean_sorry_after_dash_string_literal",
            "passed": len(hits5) == 1 and "sorry" in hits5[0],
            "hits": hits5,
        }
    )

    all_passed = all(c["passed"] for c in checks)
    return {
        "schema": "aiohttp_codecert_selftest/v1",
        "ok": all_passed,
        "passed": all_passed,
        "verdict": "PASS_SELFTEST" if all_passed else "FAIL_SELFTEST",
        "checks_passed": sum(1 for c in checks if c["passed"]),
        "checks_total": len(checks),
        "checks": checks,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="AiohttpCodeCert trust-audit CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_b = sub.add_parser("boundary", help="Compute Anti-Goodhart Dual-TCB boundary report")
    p_b.add_argument("repo_root", nargs="?", default=".")
    p_b.add_argument("--max-tier1-ratio", type=float, default=0.05)
    p_b.add_argument("--write", type=str, default="")
    p_b.add_argument("--pretty", action="store_true")

    p_c = sub.add_parser("cve-reintro", help="Execute 12/12 isolated TempDir CVE reintroduction")
    p_c.add_argument("repo_root", nargs="?", default=".")
    p_c.add_argument("--spec", default="artifacts/cve_reintro_spec.json")
    p_c.add_argument("--write", type=str, default="")
    p_c.add_argument("--pretty", action="store_true")

    p_s = sub.add_parser("self-test", help="Run 5 hard-negative anti-mirage self-tests")
    p_s.add_argument("repo_root", nargs="?", default=".")
    p_s.add_argument("--write", type=str, default="")
    p_s.add_argument("--pretty", action="store_true")

    args = parser.parse_args()
    repo_root = Path(args.repo_root).resolve()

    if args.cmd == "boundary":
        rep = compute_boundary(repo_root, max_tier1_ratio=args.max_tier1_ratio)
    elif args.cmd == "cve-reintro":
        rep = run_cve_reintro(repo_root, (repo_root / args.spec).resolve())
    else:
        rep = run_self_test(repo_root)

    out_str = json.dumps(rep, indent=2 if args.pretty else None) + "\n"
    if args.write:
        Path(args.write).write_text(out_str, encoding="utf-8", newline="\n")
    sys.stdout.write(out_str)
    return 0 if rep["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
