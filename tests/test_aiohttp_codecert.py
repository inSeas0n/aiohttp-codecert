#!/usr/bin/env python3
"""End-to-End Archival Verification Suite for AiohttpCodeCert (`tests/test_aiohttp_codecert.py`).

Locks:
  1. Upstream aio-libs/aiohttp v3.14.5 pin (SHA + 13 LF target file digests) & verbatim
     ConstellationCoreSingle.lean v1.1.0 (2,466 LOC, ByteSec) pin.
  2. Pure-Init Lean 4.37.0 axiom pins (`<= {propext}`, 0 Classical.choice / Quot.sound / sorryAx),
     12 lowercase `lean/neg/neg_*.lean` controls, and exact 22 zero-axiom + 3 `[propext]` pins.
  3. Live Layer 1A 144/144 golden-vector parity (`pearson_r == 1.0`, `1.3.1.zlib-ng` on Windows,
     `aiohttp.__file__` origin-locked, U-curve divergence == False).
  4. Layer 1B clean baseline (12/12), surgical patch hashes + `git apply --check`,
     `rc_cve_reintro_receipt.json`, and 5/5 hard-negative `scripts/trust_audit.py self-test` checks.
  5. Anti-Goodhart Dual-TCB boundary (`<= 5.0%` project-owned excluding 2,466-LOC `Vendor/`),
     defensive live audit (`CLEAR_PUBLIC_PATCHED_UPSTREAM`, `0` unpatched defects),
     Quad-HF v1.4 12-row export parity, 4 disjoint Harbor 1.3 seeds (S1-S4), and zero-leak/UX hygiene.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from pathlib import Path

from harness.test_parity import run_all_golden_vectors
from scripts.trust_audit import compute_boundary, run_self_test, strip_lean_comments_and_strings

REPO_ROOT = Path(__file__).resolve().parent.parent
UPSTREAM_DIR = REPO_ROOT / "third_party" / "aiohttp"

SKIP_SCAN_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".lake",
        ".venv",
        "third_party",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".ty_cache",
    }
)

ALLOWED_PUBLIC_CODECERT_SLUGS: frozenset[str] = frozenset({"aiohttp-codecert"})

# Built from split literals so this test file never self-matches leak regexes.
MACHINE_PATH_RE = re.compile(
    r"(?:[A-Za-z]:[/\\](?:"
    + "Use"
    + "rs|"
    + "Antigra"
    + "vity)|"
    + "AppDa"
    + r"ta[/\\]Local[/\\]Temp|/ho"
    + r"me/[A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)
CODECERT_SLUG_RE = re.compile(r"\b[a-z0-9_-]+-codecert\b")
SECRET_RE = re.compile(
    r"(?:hf_[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|"
    r"AKIA[0-9A-Z]{16}|BEGIN [A-Z ]*PRIVATE KEY)"
)


def _read_lf(path: Path) -> bytes:
    return path.read_bytes().replace(b"\r\n", b"\n")


def _tracked_text_files() -> list[Path]:
    files: list[Path] = []
    for p in sorted(REPO_ROOT.rglob("*")):
        if not p.is_file():
            continue
        rel_parts = p.relative_to(REPO_ROOT).parts
        if any(part in SKIP_SCAN_DIRS for part in rel_parts):
            continue
        if p.suffix.lower() in (
            ".py",
            ".lean",
            ".json",
            ".md",
            ".toml",
            ".yaml",
            ".yml",
            ".cff",
            ".diff",
            ".txt",
            ".svg",
        ):
            files.append(p)
    return files


def test_upstream_pin_and_constellation_core_pin() -> None:
    pin = json.loads((REPO_ROOT / "artifacts" / "upstream_pin.json").read_text(encoding="utf-8"))
    assert pin["tag"] == "v3.14.5"
    assert pin["version"] == "3.14.5"
    assert pin["commit_sha"] == "f17c631bddcfd4ec712342db28f1d3381a3fec71"
    assert pin["license"] == "Apache-2.0"
    assert pin["pinned_files_count"] == 13
    assert len(pin["file_sha256"]) == 13

    head = subprocess.run(
        ["git", "-C", str(UPSTREAM_DIR), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert head == pin["commit_sha"]

    for rel, expected_sha in pin["file_sha256"].items():
        actual_sha = hashlib.sha256(_read_lf(UPSTREAM_DIR / rel)).hexdigest()
        assert actual_sha == expected_sha, f"LF SHA-256 mismatch for {rel}"

    cc_pin = json.loads(
        (REPO_ROOT / "artifacts" / "constellation_core_pin.json").read_text(encoding="utf-8")
    )
    cc_path = REPO_ROOT / cc_pin["vendor_path"]
    raw_cc = cc_path.read_bytes()
    assert len(raw_cc) == 121482
    assert len(raw_cc.splitlines()) == 2466
    assert hashlib.sha256(raw_cc).hexdigest() == cc_pin["sha256"]
    assert cc_pin["sha256"] == "b0d56d27bb430b7f0c67a993888b2a38a86057e965a201764f13cbce04540623"
    assert cc_pin["excluded_from_tier1_denominator"] is True


def test_lean_axiom_pins_and_negative_controls() -> None:
    for rel in ("lean/VerifyAxioms.lean", "lean/Challenge.lean"):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        info_lines = [ln.strip() for ln in text.splitlines() if ln.strip().startswith("info:")]
        assert len(info_lines) == 25, (
            f"Expected 25 #guard_msgs pins in {rel}, got {len(info_lines)}"
        )
        zero_ax = 0
        propext_only = 0
        for ln in info_lines:
            assert "Classical.choice" not in ln
            assert "Quot.sound" not in ln
            assert "sorryAx" not in ln
            assert "Lean.ofReduceBool" not in ln
            if "does not depend on any axioms" in ln:
                zero_ax += 1
            elif "depends on axioms: [propext]" in ln:
                propext_only += 1
            else:
                raise AssertionError(f"Unexpected axiom pin line in {rel}: {ln}")
        assert zero_ax == 22 and propext_only == 3

    neg_dir = REPO_ROOT / "lean" / "neg"
    names = sorted(p.name for p in neg_dir.glob("*.lean"))
    assert len(names) == 12
    assert all(name.startswith("neg_") for name in names)
    assert [name for name in names if name.startswith("Neg")] == []


def test_live_144_golden_vectors_and_cross_doc_lock() -> None:
    gv_path = REPO_ROOT / "artifacts" / "golden_vectors.json"
    raw = gv_path.read_bytes()
    assert b"\r\n" not in raw
    gv = json.loads(raw.decode("utf-8"))
    total = int(gv["total_vectors"])
    assert total == 144 and len(gv["vectors"]) == 144

    parity = run_all_golden_vectors()
    assert parity["checked_vectors"] == total
    assert parity["exact_matches"] == total
    assert parity["ratio_floor_ok"] is True
    assert parity["u_curve_diverged"] is False
    assert parity["pearson_r"] == 1.0

    for doc_rel in ("README.md", "llms.txt", "docs/REPORT.md", "formalization.yaml"):
        doc_path = REPO_ROOT / doc_rel
        assert doc_path.is_file(), f"Missing locked documentation file: {doc_rel}"
        assert str(total) in doc_path.read_text(encoding="utf-8"), (
            f"{doc_rel} missing locked total_vectors={total}"
        )


def test_cve_reintro_spec_receipt_and_selftest() -> None:
    spec = json.loads(
        (REPO_ROOT / "artifacts" / "cve_reintro_spec.json").read_text(encoding="utf-8")
    )
    receipt = json.loads(
        (REPO_ROOT / "artifacts" / "rc_cve_reintro_receipt.json").read_text(encoding="utf-8")
    )
    assert receipt["verdict"] == "PASS_ALL_BUGS_CAUGHT"
    assert receipt["live_repo_unchanged"] is True
    assert receipt["passed_cases"] == 12 and receipt["total_cases"] == 12

    spec_ids = [c["case_id"] for c in spec["cases"]]
    rec_ids = [c["case_id"] for c in receipt["cases"]]
    assert spec_ids == rec_ids and len(spec_ids) == 12

    for case in spec["cases"]:
        p = REPO_ROOT / case["patch"]
        assert p.is_file()
        sha = hashlib.sha256(_read_lf(p)).hexdigest()
        assert sha == case["patch_sha256"]
        chk = subprocess.run(
            ["git", "-C", str(UPSTREAM_DIR), "apply", "--check", str(p)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert chk.returncode == 0, f"git apply --check failed for {case['patch']}: {chk.stderr}"

    st = run_self_test(REPO_ROOT)
    assert st["passed"] is True and st["checks_passed"] == 5


def test_dual_tcb_boundary_and_live_audit() -> None:
    b = compute_boundary(REPO_ROOT, max_tier1_ratio=0.05)
    assert b["passed"] is True, f"Trust boundary violations: {b['violations']}"
    assert b["anti_goodhart_vendor_excluded"] is True
    assert b["tier1_spec_loc"] > 0
    assert b["tier1_project_owned_ratio"] <= 0.05
    assert (
        b["tier1_spec_loc"]
        + b["tier2_model_loc"]
        + b["disjoint_proof_lean_loc"]
        + b["safe_host_python_loc"]
        == b["project_owned_4strata_loc"]
    )
    assert b["project_owned_4strata_loc"] + b["vendored_canon_loc"] == b["full_5strata_repo_loc"]

    audit = json.loads(
        (REPO_ROOT / "artifacts" / "live_audit_report.json").read_text(encoding="utf-8")
    )
    assert audit["ok"] is True
    assert audit["status"] == "CLEAR_PUBLIC_PATCHED_UPSTREAM"
    assert audit["auto_embargo_latched"] is False
    assert audit["unpatched_live_vulns"] == 0
    assert audit["ghsa_patched_verified"] is True
    assert audit["historical_guards_present"] == 12


def test_v14_hf_export_and_isolated_harbor_seeds() -> None:
    hf = json.loads(
        (REPO_ROOT / "artifacts" / "hf_bug_injection_export.json").read_text(encoding="utf-8")
    )
    seeds = json.loads(
        (REPO_ROOT / "artifacts" / "codecert_bench_seeds.json").read_text(encoding="utf-8")
    )
    assert hf["schema"] == "real_code_bugs_export/v1.4"
    assert hf["auto_embargo_latched"] is False
    assert hf["row_count"] == 12 and len(hf["rows"]) == 12

    required_cols = {
        "bug_id",
        "case_id",
        "repo",
        "language",
        "domain",
        "category",
        "advisory_id",
        "ghsa_id",
        "upstream_repo",
        "upstream_commit",
        "companion_commit",
        "target_files",
        "patch",
        "patch_sha256",
        "patch_diff",
        "lean_disproof_theorem",
        "lean_file",
        "github_permalink",
        "witness_token",
        "cve_reintro_status",
        "version_doi",
        "license",
        "embargo_status",
    }
    export_advisories: set[str] = set()
    export_commits: set[str] = set()
    export_ids: set[str] = set()
    first_keys: set[str] | None = None
    for row in hf["rows"]:
        row_keys = set(row.keys())
        assert required_cols.issubset(row_keys)
        if first_keys is None:
            first_keys = row_keys
        else:
            assert row_keys == first_keys, "Non-homogeneous keys across HF export rows"
        assert row["repo"] == "aiohttp-codecert"
        assert row["language"] == "python"
        assert row["domain"] == "python_async_http_ws"
        assert row["category"] == "historical_cve"
        assert row["cve_reintro_status"] == "PASS_BUG_CAUGHT"
        assert row["license"] == "MIT"
        assert row["embargo_status"] == "clear_public_patched_upstream"
        assert isinstance(row["target_files"], str) and row["target_files"].strip()
        export_advisories.add(row["advisory_id"])
        export_commits.add(row["upstream_commit"])
        if row["companion_commit"] is not None:
            export_commits.add(row["companion_commit"])
        export_ids.add(row["bug_id"])

        patch_bytes = _read_lf(REPO_ROOT / row["patch"])
        assert hashlib.sha256(patch_bytes).hexdigest() == row["patch_sha256"]
        assert patch_bytes.decode("utf-8") == row["patch_diff"]

        lean_path = REPO_ROOT / row["lean_file"]
        assert lean_path.is_file()
        code_lines = strip_lean_comments_and_strings(lean_path.read_text(encoding="utf-8"))
        assert not any(re.search(r"\b(?:sorry|sorryAx)\b", ln) for ln in code_lines)

    assert seeds["harbor_schema_version"] == "1.3"
    assert seeds["disjoint_from_hf_export"] is True
    assert seeds["seed_count"] == 4 and len(seeds["seeds"]) == 4
    seed_advisories = {s["advisory_id"] for s in seeds["seeds"]}
    seed_commits = {s["upstream_commit"] for s in seeds["seeds"]}
    seed_ids = {s["seed_id"] for s in seeds["seeds"]}
    assert seed_advisories == {
        "CVE-2026-128126",
        "CVE-2026-111066",
        "CVE-2026-111750",
        "CVE-2026-34518",
    }
    assert export_advisories.isdisjoint(seed_advisories)
    assert export_commits.isdisjoint(seed_commits)
    assert export_ids.isdisjoint(seed_ids)


def test_zero_path_leaks_allowlist_and_ux_budgets() -> None:
    for p in _tracked_text_files():
        text = p.read_text(encoding="utf-8", errors="replace")
        rel = p.relative_to(REPO_ROOT).as_posix()
        assert not MACHINE_PATH_RE.search(text), f"Machine path leak in {rel}"
        assert not SECRET_RE.search(text), f"Secret token leak in {rel}"
        for slug in CODECERT_SLUG_RE.findall(text):
            assert slug in ALLOWED_PUBLIC_CODECERT_SLUGS, (
                f"Disallowed codecert slug {slug!r} in {rel}"
            )

    readme = REPO_ROOT / "README.md"
    llms = REPO_ROOT / "llms.txt"
    agents = REPO_ROOT / "AGENTS.md"
    security = REPO_ROOT / "SECURITY.md"
    assert readme.is_file() and llms.is_file() and agents.is_file() and security.is_file()
    assert len(readme.read_bytes()) <= 8192
    rtxt = readme.read_text(encoding="utf-8")
    assert "Jordan D. Endres" in rtxt
    assert "0009-0007-1081-324X" in rtxt
    assert "Google DeepMind" in rtxt and "Springer Nature" in rtxt
    assert len(llms.read_bytes()) <= 2560
    assert len(agents.read_bytes()) <= 2048
