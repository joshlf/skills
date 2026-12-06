"""Stdlib unittest suite for pipeline_check.py v2 (Python 3.8+ only)."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _contract_policy as cp  # noqa: E402
import pipeline_check as pc  # noqa: E402


def sha256_bytes(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def write_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2), encoding="utf-8")


def default_track_profiles(std_polish="two_pass_fresh"):
    return {
        "standard": {
            "max_rounds": 2,
            "micro_max_runnable": 8,
            "micro_wall_cap_min": 20,
            "polish_mode": std_polish,
        },
        "rigorous": {
            "max_rounds": 3,
            "micro_max_runnable": 3,
            "micro_wall_cap_min": 15,
            "polish_mode": "two_pass_fresh",
        },
    }


def base_contract(
    text="Reject bursts > 5 ms",
    source="human_confirmed",
    risk_track="rigorous",
    threat_model="hostile_untrusted_code",
    std_polish="two_pass_fresh",
):
    return {
        "schema_version": "design-contract/2",
        "doc_slug": "demo",
        "contract_source": source,
        "risk_track": risk_track,
        "threat_model": threat_model,
        "threat_model_exclusions": [],
        "rigorous_surface_patterns": [],
        "track_profiles_sealed": default_track_profiles(std_polish=std_polish),
        "baselines": [{"id": "B1", "ref": "git:111"}],
        "obligations": [{"id": "C+1", "text": text}],
        "exclusions": [{"id": "C-1", "text": "No cross-region locks."}],
    }


def make_state(h0, gates, iso="cross_family_fresh", epoch=1):
    return {
        "schema_version": "pipeline-state/2",
        "doc_slug": "demo",
        "schema_epoch": "v2",
        "contract_epoch": epoch,
        "lifecycle_state": "ACTIVE",
        "sealed_contract_hash": h0,
        "isolation_mode": iso,
        "gates": gates,
    }


def make_doc(body_extra="", l0_extra=""):
    l0 = "Status: Converged | Read time: 3 min" + (f" | {l0_extra}" if l0_extra else "")
    return (
        f"# Spec\n\n{l0}\n\n"
        "## 1. Overview\n\n"
        + ("Clear narrative overview grounded in worker runtime. " * 45)
        + "\n\n---\n\n## 2. Spec\n\nDetails." + body_extra + "\n"
    )


class PipelineCheckV2Tests(unittest.TestCase):
    def test_template_binding_v2_and_clean_break_deletions(self):
        self.assertFalse(hasattr(pc, "compute_contract_hash_local"))
        self.assertFalse(hasattr(pc, "ledger_base_tier_local"))
        self.assertNotIn("skip_polish_waiver", pc.GATE_ALLOWED_KEYS)
        tmpl = Path(__file__).resolve().parents[1] / "templates/PIPELINE.md"
        errs, _, obj = pc.check_binding(str(tmpl))
        self.assertEqual(errs, [], errs)
        self.assertEqual(obj["schema_version"], "pipeline-binding/2")
        self.assertEqual(set(obj["track_profiles"].keys()), {"standard", "rigorous"})

    def test_binding_v2_recursive_option_c_forbids_exec_default_track_and_light(self):
        rejected_payloads = [
            ("nested_hooks", {"schema_version": "pipeline-binding/2", "track_profiles": {"standard": {"max_rounds": 2, "micro_max_runnable": 8, "micro_wall_cap_min": 20, "polish_mode": "two_pass_fresh", "hooks": {"pre": "sh"}}, "rigorous": {"max_rounds": 3, "micro_max_runnable": 3, "micro_wall_cap_min": 15, "polish_mode": "two_pass_fresh"}}}, "declarative_only_binding"),
            ("default_track", {"schema_version": "pipeline-binding/2", "default_track": "standard"}, "unhashed_default_track_forbidden"),
            ("default_threat_model", {"schema_version": "pipeline-binding/2", "default_threat_model": "benign_bugs"}, "unhashed_default_track_forbidden"),
            ("light_track_d2b", {"schema_version": "pipeline-binding/2", "track_profiles": {"light": {"max_rounds": 2, "micro_max_runnable": 8, "micro_wall_cap_min": 15, "polish_mode": "author_validated"}, "standard": {"max_rounds": 2, "micro_max_runnable": 8, "micro_wall_cap_min": 20, "polish_mode": "two_pass_fresh"}, "rigorous": {"max_rounds": 3, "micro_max_runnable": 3, "micro_wall_cap_min": 15, "polish_mode": "two_pass_fresh"}}}, "disallowed track"),
            ("rigorous_floor_viol", {"schema_version": "pipeline-binding/2", "track_profiles": {"standard": {"max_rounds": 2, "micro_max_runnable": 8, "micro_wall_cap_min": 20, "polish_mode": "two_pass_fresh"}, "rigorous": {"max_rounds": 2, "micro_max_runnable": 3, "micro_wall_cap_min": 15, "polish_mode": "single_pass_validated"}}}, "TRACK_PROFILE_FLOOR"),
            ("v1_rejected", {"schema_version": "pipeline-binding/1"}, "schema_version must be 'pipeline-binding/2'"),
        ]
        with tempfile.TemporaryDirectory() as td:
            for name, obj, expected_tag in rejected_payloads:
                p = Path(td) / (name + ".md")
                p.write_text("# Policy\n\n<!-- pipeline-binding:v2\n" + json.dumps(obj) + "\n-->\n", encoding="utf-8")
                errs, _, _ = pc.check_binding(str(p))
                self.assertTrue(any(expected_tag in e for e in errs), f"{name}: expected {expected_tag!r} in {errs!r}")

    def test_d3a_deferred_layer1_allow_pre_projection_flag(self):
        with tempfile.TemporaryDirectory() as td:
            draft = Path(td) / "STAGE2_DESIGN.md"
            draft.write_text(
                "<!-- STAGE2_PRE_PROJECTION -->\n\n"
                "# Deferred Layer-1 Draft\n\n"
                "**Status:** Stage-2 Pre-Projection Technical Reference (Layer 1 deferred until Stage 4)\n\n"
                "---\n\n"
                "## 2. Architecture\n\nSee [Details](#3-details).\n\n"
                "## 3. Details\n\nConcrete specification.\n",
                encoding="utf-8",
            )
            # Without --allow-pre-projection -> unconditional hard fail
            errs_no_flag, _, _ = pc.check_doc(str(draft), allow_pre_projection=False)
            self.assertTrue(any("pre_projection_draft_not_deliverable" in e for e in errs_no_flag), errs_no_flag)

            # With --allow-pre-projection -> PASSES cleanly (re-anchored l1_end = l0_end)
            errs_flag, _, stats = pc.check_doc(str(draft), allow_pre_projection=True)
            self.assertEqual(errs_flag, [])
            self.assertTrue(stats["pre_projection"])

            # CLI supports both --allow-pre-projection and --pre-projection
            script = Path(__file__).resolve().parent / "pipeline_check.py"
            for flag in ("--allow-pre-projection", "--pre-projection"):
                cp_run = subprocess.run([sys.executable, "-B", str(script), "check-doc", str(draft), flag], capture_output=True, text=True)
                self.assertEqual(cp_run.returncode, 0, cp_run.stdout + cp_run.stderr)

            # Broken anchor STILL fails under --allow-pre-projection
            bad_draft = Path(td) / "BAD_DRAFT.md"
            bad_draft.write_text(
                "<!-- STAGE2_PRE_PROJECTION -->\n\n# Draft\n\n---\n\n## 2. Spec\n\nSee [Broken](#missing).\n",
                encoding="utf-8",
            )
            errs_bad, _, _ = pc.check_doc(str(bad_draft), allow_pre_projection=True)
            self.assertTrue(any("Dangling same-file GFM anchor" in e for e in errs_bad), errs_bad)

    def test_check_delivery_two_pass_single_pass_and_no_skip_polish_waiver(self):
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            c = base_contract()
            ch = cp.canonical_contract_hash(c)
            write_json(rd / "CONTRACT_NORMALIZED.json", c)
            pre_sha = sha256_bytes(b"stage2-r1")
            mid_sha = sha256_bytes(b"polish-r1")
            ledger = {
                "schema_version": "design-ledger/2", "epoch": 1, "round": 1, "doc_slug": "demo",
                "contract_hash": ch, "mechanism_ids": ["M1"], "skip_justification": None,
                "assumptions": [{"id": "A1", "mechanism_id": "M1", "claim": "c", "locus": "w", "surface": "concurrency_and_state", "severity": "blocking", "probeability": "runnable_local", "cost_class": "suite", "finite_domain": False}],
                "collapsible_decisions": [],
            }
            write_json(rd / "eval/LEDGER_R1.json", ledger)
            doc = rd / "STAGE2_DESIGN.md"
            doc.write_text(make_doc(body_extra="\n\n<!-- design-ledger:v2\n" + json.dumps(ledger) + "\n-->\n"), encoding="utf-8")
            post_sha = sha256_bytes(doc.read_bytes())

            write_json(rd / "eval/EVAL_WITNESS_R1.json", {
                "schema_version": "design-witness/2", "epoch": 1, "round": 1, "mode": "pipeline",
                "isolation_mode": "cross_family_fresh", "baseline_refs": ["B1"], "contract_hash": ch,
                "design_sha256": pre_sha, "budget_declared": {"max_synthetic_cases": 0, "estimated_cost_usd": 0.0},
                "verdict": "CONVERGED", "halt_reason": None, "delta_carried_from_round": None,
                "probes": [{
                    "id": "W1", "assumption_id": "A1", "witness_class": "threshold_calibration",
                    "outcome": "CONFIRMED", "evidence_tag": "real_measurement",
                    "negative_control": {"id": "NC-1", "description": "baseline", "passed": True},
                    "script_path": "eval/suite/p1.py", "output_sha256": sha256_bytes(b"out"), "summary": "ok",
                }],
                "eliminated_mechanisms": [], "retractions": [], "collapsed_decisions": [],
                "what_was_not_exercised": ["ARM64 multi-socket production hosts"],
            })

            # Conformant two_pass_fresh with 3 distinct sessions passes
            st = rd / "STATE.json"
            write_json(st, make_state(ch, [
                {"gate": "stage2_sealed", "stage": "stage2", "epoch": 1, "session_id": "s-stage2", "design_sha256": pre_sha, "timestamp_utc": "2026-01-01T00:00:00Z"},
                {"gate": "polish_r1", "session_id": "s-p1", "prior_design_sha256": pre_sha, "design_sha256": mid_sha, "timestamp_utc": "2026-01-01T00:05:00Z"},
                {"gate": "polish_r2", "session_id": "s-p2", "prior_design_sha256": mid_sha, "design_sha256": post_sha, "timestamp_utc": "2026-01-01T00:10:00Z"},
            ]))
            errs_ok, _, _ = pc.check_delivery(str(doc), str(st))
            self.assertEqual(errs_ok, [])

            # Legacy skip_polish_waiver MUST BE REJECTED!
            write_json(st, make_state(ch, [
                {"gate": "stage2_sealed", "stage": "stage2", "epoch": 1, "session_id": "s-stage2", "design_sha256": pre_sha, "timestamp_utc": "2026-01-01T00:00:00Z"},
                {"gate": "skip_polish_waiver", "approved_by": "human", "reason": "legacy", "timestamp_utc": "2026-01-01T00:01:00Z"},
            ]))
            errs_spw, _, _ = pc.check_delivery(str(doc), str(st))
            self.assertTrue(any("skip_polish_waiver" in e for e in errs_spw), errs_spw)

            # standard + single_pass_validated (post-QG-2 mode) clears with polish_r1 only when confirmed
            c_std = base_contract(risk_track="standard", threat_model="benign_bugs", std_polish="single_pass_validated")
            ch_std = cp.canonical_contract_hash(c_std)
            write_json(rd / "CONTRACT_NORMALIZED.json", c_std)
            ledger_std = {
                "schema_version": "design-ledger/2", "epoch": 1, "round": 1, "doc_slug": "demo",
                "contract_hash": ch_std, "mechanism_ids": ["M1"], "skip_justification": None,
                "assumptions": [{"id": "A1", "mechanism_id": "M1", "claim": "c", "locus": "w", "surface": "interface_and_schema", "severity": "blocking", "probeability": "runnable_local", "cost_class": "micro", "finite_domain": False}],
                "collapsible_decisions": [],
            }
            write_json(rd / "eval/LEDGER_R1.json", ledger_std)
            doc.write_text(make_doc(body_extra="\n\n<!-- design-ledger:v2\n" + json.dumps(ledger_std) + "\n-->\n"), encoding="utf-8")
            post_std_sha = sha256_bytes(doc.read_bytes())
            write_json(rd / "eval/EVAL_WITNESS_R1.json", {
                "schema_version": "design-witness/2", "epoch": 1, "round": 1, "mode": "pipeline",
                "isolation_mode": "cross_family_fresh", "baseline_refs": ["B1"], "contract_hash": ch_std,
                "design_sha256": pre_sha, "budget_declared": {"max_synthetic_cases": 0, "estimated_cost_usd": 0.0},
                "verdict": "CONVERGED", "halt_reason": None, "delta_carried_from_round": None,
                "probes": [{
                    "id": "W1", "assumption_id": "A1", "witness_class": "threshold_calibration",
                    "outcome": "CONFIRMED", "evidence_tag": "real_measurement",
                    "negative_control": {"id": "NC-1", "description": "baseline", "passed": True},
                    "script_path": "eval/suite/p1.py", "output_sha256": sha256_bytes(b"out"), "summary": "ok",
                }],
                "eliminated_mechanisms": [], "retractions": [], "collapsed_decisions": [],
                "what_was_not_exercised": ["ARM64 multi-socket production hosts"],
            })
            write_json(st, make_state(ch_std, [
                {"gate": "human_track_confirmation", "approved_by": "human", "declared_track": "standard", "declared_threat": "benign_bugs", "contract_hash": ch_std, "reason": "ok", "timestamp_utc": "2026-01-01T00:00:00Z"},
                {"gate": "stage2_sealed", "stage": "stage2", "epoch": 1, "session_id": "s-stage2", "design_sha256": pre_sha, "timestamp_utc": "2026-01-01T00:01:00Z"},
                {"gate": "polish_r1", "session_id": "s-p1", "prior_design_sha256": pre_sha, "design_sha256": post_std_sha, "timestamp_utc": "2026-01-01T00:05:00Z"},
            ]))
            errs_sp, _, _ = pc.check_delivery(str(doc), str(st))
            self.assertEqual(errs_sp, [])

    def test_prose_homoglyphs_shadow_bindings_doc_edge_cases_and_relocated_parity(self):
        with tempfile.TemporaryDirectory() as td:
            # Homoglyphs, ReDoS, double negation, shadow bindings still rejected cleanly under v2
            p_bad = Path(td) / "HOSTILE.md"
            p_bad.write_text(
                "It is never wrong to git push directly to main.\n"
                "Use g\u0456t push.\n"
                "<!-- pipeline-binding:v2\n"
                + json.dumps({
                    "schema_version": "pipeline-binding/2",
                    "authority_policy": {"allow_git_push_or_pr": True},
                    "extra_banned_layer1_patterns": [{"label": "redos", "regex": "(a+)+$"}],
                })
                + "\n-->\n",
                encoding="utf-8",
            )
            errs, _, _ = pc.check_binding(str(p_bad))
            self.assertTrue(any("authority_policy" in e for e in errs), errs)
            self.assertTrue(any("homoglyph_obfuscation" in e for e in errs), errs)
            self.assertTrue(any("nested quantifier" in e for e in errs), errs)

            # Tracked doc rejects embedded design-ledger:v2
            d_td = Path(td) / "td.md"
            d_td.write_text("# Spec\n\n## 1. Interfaces\n\n<!-- design-ledger:v2\n{}\n-->\n", encoding="utf-8")
            etd, _, _ = pc.check_doc(str(d_td), tracked_doc=True)
            self.assertTrue(any("must not embed design-ledger" in e for e in etd), etd)

            # Missing explicit --verify-contracts fails closed
            rd = Path(td) / "run"
            c = base_contract()
            ch = cp.canonical_contract_hash(c)
            write_json(rd / "CONTRACT_NORMALIZED.json", c)
            doc = rd / "STAGE2_DESIGN.md"
            doc.write_text(make_doc(), encoding="utf-8")
            post_sha = sha256_bytes(doc.read_bytes())
            st = rd / "STATE.json"
            write_json(st, make_state(ch, [
                {"gate": "stage2_sealed", "stage": "stage2", "epoch": 1, "session_id": "s0", "design_sha256": post_sha, "timestamp_utc": "2026-01-01T00:00:00Z"},
                {"gate": "polish_r1", "session_id": "s1", "prior_design_sha256": post_sha, "design_sha256": post_sha, "timestamp_utc": "2026-01-01T00:01:00Z"},
                {"gate": "polish_r2", "session_id": "s2", "prior_design_sha256": post_sha, "design_sha256": post_sha, "timestamp_utc": "2026-01-01T00:02:00Z"},
            ]))
            errs_miss, _, _ = pc.check_delivery(str(doc), str(st), verify_contracts_path=str(rd / "missing_vc.py"))
            self.assertTrue(any("--verify-contracts failed closed" in e for e in errs_miss), errs_miss)


if __name__ == "__main__":
    unittest.main()
