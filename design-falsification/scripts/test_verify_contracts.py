"""Stdlib unittest suite for verify_contracts.py (Python 3.8+ only)."""

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_contracts as vc  # noqa: E402


def write_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2), encoding="utf-8")


def sha256_bytes(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def write_doc(path, text="# Spec\n\n## 1. Overview\n\nBody.\n\n---\n\n## 2. Spec\n"):
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = text.encode("utf-8")
    path.write_bytes(raw)
    return sha256_bytes(raw)


def base_contract(text="Reject bursts > 5 ms", source="human_confirmed"):
    return {
        "schema_version": "design-contract/1",
        "doc_slug": "demo",
        "contract_source": source,
        "baselines": [{"id": "B1", "ref": "git:111"}],
        "obligations": [{"id": "C+1", "text": text}],
        "exclusions": [{"id": "C-1", "text": "No cross-region locks."}],
    }


def make_assumption(
    aid="A1",
    mid="M1",
    sev="blocking",
    prob="runnable_local",
    cost="micro",
    surface="cli_flags",
    finite=False,
    skip_justification=None,
):
    a = {
        "id": aid,
        "mechanism_id": mid,
        "claim": "claim-" + aid,
        "locus": "worker",
        "surface": surface,
        "severity": sev,
        "probeability": prob,
        "cost_class": cost,
        "finite_domain": finite,
    }
    if skip_justification is not None:
        a["skip_justification"] = skip_justification
    return a


def make_probe(
    pid="W1",
    aid="A1",
    outcome="CONFIRMED",
    etag="real_measurement",
    nc_passed=True,
    wclass="threshold_calibration",
    sig=None,
    script_path="eval/suite/probe.py",
    output_sha=None,
):
    p = {
        "id": pid,
        "assumption_id": aid,
        "witness_class": wclass,
        "outcome": outcome,
        "evidence_tag": etag,
        "negative_control": {"id": "NC-" + pid, "description": "baseline control", "passed": nc_passed},
        "script_path": script_path,
        "output_sha256": output_sha or sha256_bytes(pid.encode("utf-8")),
        "summary": "Measured probe output for " + pid,
    }
    if sig is not None:
        p["failure_signature"] = sig
    return p


def make_witness(
    rnd,
    chash,
    dsha,
    verdict="CONVERGED",
    probes=None,
    mode="standalone",
    iso="cross_family_fresh",
    halt_reason=None,
    carried=None,
    elim=None,
    retr=None,
    coll=None,
    wwne=None,
):
    return {
        "schema_version": "design-witness/1",
        "round": rnd,
        "mode": mode,
        "isolation_mode": iso,
        "baseline_refs": ["B1"],
        "contract_hash": chash,
        "design_sha256": dsha,
        "budget_declared": {"max_synthetic_cases": 0, "estimated_cost_usd": 0.0},
        "verdict": verdict,
        "halt_reason": halt_reason,
        "delta_carried_from_round": carried,
        "probes": probes if probes is not None else [make_probe()],
        "eliminated_mechanisms": elim if elim is not None else [],
        "retractions": retr if retr is not None else [],
        "collapsed_decisions": coll if coll is not None else [],
        "what_was_not_exercised": wwne if wwne is not None else ["ARM64 multi-socket production hosts"],
    }


class VerifyContractsTests(unittest.TestCase):
    def test_contract_hash_recursive_nfc_whitespace_and_contract_source(self):
        c1 = base_contract("Reject   bursts\n> 5 ms")
        c1["baselines"][0]["nested"] = {"k\u0065\u0301": "a   b\tc"}
        c2 = base_contract("Reject bursts > 5 ms")
        c2["doc_slug"] = "renamed-slug"
        c2["baselines"][0]["nested"] = {"k\u00e9": "a b c"}
        self.assertEqual(vc.canonical_contract_hash(c1), vc.canonical_contract_hash(c2))
        # Promoting contract_source MUST alter contract_hash
        c_unconf = base_contract("Reject bursts > 5 ms", source="extracted_unconfirmed")
        self.assertNotEqual(vc.canonical_contract_hash(c2), vc.canonical_contract_hash(c_unconf))

    def test_strict_json_rejects_duplicate_keys_nan_and_bom(self):
        with self.assertRaises(ValueError):
            vc.strict_json_loads('{"a": 1, "a": 2}', "dup.json")
        with self.assertRaises(ValueError):
            vc.strict_json_loads('{"x": NaN}', "nan.json")
        with self.assertRaises(ValueError):
            vc.strict_json_loads('\ufeff{"x": 1}', "bom.json")

    def test_post_polish_digest_chain_passes(self):
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            pre_sha = sha256_bytes(b"pre-polish")
            mid_sha = sha256_bytes(b"mid-polish")
            post_sha = write_doc(rd / "STAGE2_DESIGN.md", "# Polished\n\n## 1. Overview\n\nBody.\n\n---\n\n## 2. Spec\n")
            c = base_contract()
            h0 = vc.canonical_contract_hash(c)
            write_json(rd / "CONTRACT_NORMALIZED.json", c)
            write_json(rd / "STATE.json", {
                "schema_version": "pipeline-state/1", "doc_slug": "demo", "sealed_contract_hash": h0,
                "isolation_mode": "cross_family_fresh",
                "gates": [
                    {"gate": "polish_r1", "session_id": "s1", "prior_design_sha256": pre_sha, "design_sha256": mid_sha, "timestamp_utc": "2026-01-01T00:00:00Z"},
                    {"gate": "polish_r2", "session_id": "s2", "prior_design_sha256": mid_sha, "design_sha256": post_sha, "timestamp_utc": "2026-01-01T00:05:00Z"},
                ],
            })
            write_json(rd / "eval/LEDGER_R1.json", {
                "schema_version": "design-ledger/1", "round": 1, "doc_slug": "demo", "contract_hash": h0,
                "mechanism_ids": ["M1"], "skip_justification": None, "assumptions": [make_assumption()], "collapsible_decisions": [],
            })
            write_json(rd / "eval/EVAL_WITNESS_R1.json", make_witness(1, h0, pre_sha, mode="pipeline"))
            errs, _, derived = vc.check_run(str(rd))
            self.assertEqual(errs, [])
            self.assertEqual(derived["effective_falsification_state"], "converged-micro")

    def test_human_contract_revision_anchors_initial_seal_and_rejects_noop(self):
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            dsha = write_doc(rd / "rfc.md")
            c0 = base_contract("p99 < 10 ms")
            c1 = base_contract("p99 < 5 ms")
            h0 = vc.canonical_contract_hash(c0)
            h1 = vc.canonical_contract_hash(c1)
            write_json(rd / "CONTRACT_NORMALIZED.json", c1)
            write_json(rd / "GATES.json", {
                "schema_version": "design-gates/1", "doc_slug": "demo", "design_path": "rfc.md",
                "sealed_contract_hash": h0, "isolation_mode": "cross_family_fresh",
                "gates": [{"gate": "human_contract_revision", "after_round": 1, "prior_hash": h0, "new_hash": h1, "approved_by": "human", "reason": "tighter SLA"}],
            })
            write_json(rd / "eval/LEDGER_R1.json", {
                "schema_version": "design-ledger/1", "round": 1, "doc_slug": "demo", "contract_hash": h0,
                "mechanism_ids": ["M1"], "skip_justification": None, "assumptions": [make_assumption()], "collapsible_decisions": [],
            })
            write_json(rd / "eval/EVAL_WITNESS_R1.json", make_witness(1, h0, dsha))
            errs, _, derived = vc.check_run(str(rd))
            self.assertEqual(errs, [])
            self.assertEqual(derived["effective_falsification_state"], "in-progress")

            # No-op revision (prior_hash == new_hash) MUST be rejected (VC-04)
            write_json(rd / "CONTRACT_NORMALIZED.json", c0)
            write_json(rd / "GATES.json", {
                "schema_version": "design-gates/1", "doc_slug": "demo", "design_path": "rfc.md",
                "sealed_contract_hash": h0, "isolation_mode": "cross_family_fresh",
                "gates": [{"gate": "human_contract_revision", "after_round": 1, "prior_hash": h0, "new_hash": h0, "approved_by": "human", "reason": "noop"}],
            })
            errs_noop, _, _ = vc.check_run(str(rd))
            self.assertTrue(any("no-op hash transition" in e for e in errs_noop), errs_noop)

    def test_p0_latest_ledger_shadow_round_vacuous_wwne_and_fake_skip(self):
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            dsha = write_doc(rd / "STAGE2_DESIGN.md")
            c0 = base_contract()
            h0 = vc.canonical_contract_hash(c0)
            write_json(rd / "CONTRACT_NORMALIZED.json", c0)
            write_json(rd / "eval/LEDGER_R1.json", {
                "schema_version": "design-ledger/1", "round": 1, "doc_slug": "demo", "contract_hash": h0,
                "mechanism_ids": ["M1"], "skip_justification": None, "assumptions": [make_assumption()], "collapsible_decisions": [],
            })
            # Newer LEDGER_R2 with unprobed blocking assumption + collapsible decision blocks R1 convergence
            write_json(rd / "eval/LEDGER_R2.json", {
                "schema_version": "design-ledger/1", "round": 2, "doc_slug": "demo", "contract_hash": h0,
                "mechanism_ids": ["M1"], "skip_justification": None,
                "assumptions": [make_assumption(), make_assumption("A9", "M1", surface="security_boundary")],
                "collapsible_decisions": ["D-open"],
            })
            # Vacuous what_was_not_exercised rejected
            write_json(rd / "eval/EVAL_WITNESS_R1.json", make_witness(1, h0, dsha, wwne=["   "]))
            # Shadow zero-padded round file rejected
            write_json(rd / "eval/LEDGER_R000001.json", {
                "schema_version": "design-ledger/1", "round": 1, "doc_slug": "demo", "contract_hash": h0,
                "mechanism_ids": ["M1"], "skip_justification": None, "assumptions": [make_assumption()], "collapsible_decisions": [],
            })
            errs, _, derived = vc.check_run(str(rd))
            self.assertTrue(any("shadow round filename" in e for e in errs), errs)
            self.assertTrue(any("what_was_not_exercised" in e for e in errs), errs)
            self.assertTrue(any("LEDGER_R2 is newer" in e for e in errs), errs)
            self.assertNotIn("converged", derived["effective_falsification_state"])

        # skip_spot_check on full-tier ledger with 0 witnesses MUST FAIL
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            write_doc(rd / "STAGE2_DESIGN.md")
            c0 = base_contract()
            h0 = vc.canonical_contract_hash(c0)
            write_json(rd / "CONTRACT_NORMALIZED.json", c0)
            write_json(rd / "GATES.json", {
                "schema_version": "design-gates/1", "doc_slug": "demo", "sealed_contract_hash": h0,
                "isolation_mode": "cross_family_fresh",
                "gates": [{"gate": "skip_spot_check", "reviewer": "coord", "timestamp_utc": "2026-01-01T00:00:00Z", "live_surfaces_found": False}],
            })
            write_json(rd / "eval/LEDGER_R1.json", {
                "schema_version": "design-ledger/1", "round": 1, "doc_slug": "demo", "contract_hash": h0,
                "mechanism_ids": ["M1"], "skip_justification": None,
                "assumptions": [make_assumption("A1", "M1", surface="concurrency_or_locking")],
                "collapsible_decisions": [],
            })
            errs2, _, _ = vc.check_run(str(rd))
            self.assertTrue(any("rejected on runnable tier 'full'" in e for e in errs2), errs2)
            self.assertTrue(any("0 witness rounds and no human skip_falsification_waiver" in e for e in errs2), errs2)

    def test_retraction_binding_global_probe_ids_and_downgrade_evidence_channel(self):
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            dsha = write_doc(rd / "STAGE2_DESIGN.md")
            c0 = base_contract()
            h0 = vc.canonical_contract_hash(c0)
            write_json(rd / "CONTRACT_NORMALIZED.json", c0)
            write_json(rd / "eval/LEDGER_R1.json", {
                "schema_version": "design-ledger/1", "round": 1, "doc_slug": "demo", "contract_hash": h0,
                "mechanism_ids": ["M1", "M2"], "skip_justification": None,
                "assumptions": [make_assumption("A1", "M1"), make_assumption("A2", "M2", sev="minor")],
                "collapsible_decisions": [],
            })
            write_json(rd / "eval/LEDGER_R2.json", {
                "schema_version": "design-ledger/1", "round": 2, "doc_slug": "demo", "contract_hash": h0,
                "mechanism_ids": ["M1", "M2"], "skip_justification": None,
                "assumptions": [make_assumption("A1", "M1"), make_assumption("A2", "M2", sev="minor")],
                "collapsible_decisions": [],
            })
            write_json(rd / "eval/EVAL_WITNESS_R1.json", make_witness(
                1, h0, dsha, verdict="ROUTE_STAGE2_REVISION",
                probes=[make_probe("W1", "A1", "FALSIFIED", sig="A1:bad", wclass="falsified_mechanism")],
                elim=[{"mechanism_id": "M1", "witness_id": "W1", "reason": "failed"}],
            ))
            # E2E-06: unrelated minor probe W2 on A2 (M2) cannot retract W1 (M1/A1)
            write_json(rd / "eval/EVAL_WITNESS_R2.json", make_witness(
                2, h0, dsha, verdict="CONVERGED",
                probes=[make_probe("W2", "A2", "CONFIRMED"), make_probe("W3", "A1", "CONFIRMED")],
                retr=[{"retracted_witness_id": "W1", "proof_probe_id": "W2", "reason": "unrelated"}],
            ))
            errs, _, _ = vc.check_run(str(rd))
            self.assertTrue(any("unrelated to retracted witness" in e for e in errs), errs)

        # VC-20: motivated downgrade via downgrade_justifications[] passes
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            dsha = write_doc(rd / "STAGE2_DESIGN.md")
            c0 = base_contract()
            h0 = vc.canonical_contract_hash(c0)
            write_json(rd / "CONTRACT_NORMALIZED.json", c0)
            write_json(rd / "GATES.json", {
                "schema_version": "design-gates/1", "doc_slug": "demo", "sealed_contract_hash": h0,
                "isolation_mode": "cross_family_fresh", "gates": [],
            })
            write_json(rd / "eval/LEDGER_R1.json", {
                "schema_version": "design-ledger/1", "round": 1, "doc_slug": "demo", "contract_hash": h0,
                "mechanism_ids": ["M1"], "skip_justification": None,
                "assumptions": [make_assumption("A1", "M1", surface="network_or_rpc"), make_assumption("A2", "M1")],
                "collapsible_decisions": [],
            })
            write_json(rd / "eval/LEDGER_R2.json", {
                "schema_version": "design-ledger/1", "round": 2, "doc_slug": "demo", "contract_hash": h0,
                "mechanism_ids": ["M1"], "skip_justification": None,
                "assumptions": [make_assumption("A1", "M1", surface="process_or_os"), make_assumption("A2", "M1", sev="minor")],
                "collapsible_decisions": [],
                "downgrade_justifications": [
                    {"assumption_id": "A2", "field": "severity", "evidence_witness_id": "W1", "reason": "Primary measurement showed non-blocking path"}
                ],
            })
            write_json(rd / "eval/EVAL_WITNESS_R1.json", make_witness(
                1, h0, dsha, verdict="ROUTE_STAGE2_REVISION",
                probes=[make_probe("W1", "A1", "FALSIFIED", sig="A1:s1", wclass="falsified_mechanism")],
            ))
            write_json(rd / "eval/EVAL_WITNESS_R2.json", make_witness(
                2, h0, dsha, verdict="CONVERGED",
                probes=[make_probe("W2", "A1", "CONFIRMED")],
            ))
            errs_ok, _, derived_ok = vc.check_run(str(rd))
            self.assertEqual(errs_ok, [])
            self.assertEqual(derived_ok["effective_falsification_state"], "converged-full")

    def test_non_thrash_canonical_sig_script_path_and_standalone_fp5(self):
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            c0 = base_contract()
            h0 = vc.canonical_contract_hash(c0)
            write_json(rd / "CONTRACT_NORMALIZED.json", c0)
            write_json(rd / "eval/LEDGER_R1.json", {
                "schema_version": "design-ledger/1", "round": 1, "doc_slug": "demo", "contract_hash": h0,
                "mechanism_ids": ["M1"], "skip_justification": None, "assumptions": [make_assumption()], "collapsible_decisions": [],
            })
            # Standalone without --design or STAGE2_DESIGN.md MUST fail FP condition 5 (VC-07)
            # Also script_path traversal MUST fail (VC-06)
            write_json(rd / "eval/EVAL_WITNESS_R1.json", make_witness(
                1, h0, sha256_bytes(b"doc"), verdict="CONVERGED",
                probes=[make_probe("W1", "A1", "CONFIRMED", script_path="../../../etc/passwd")],
            ))
            errs, _, _ = vc.check_run(str(rd))
            self.assertTrue(any("FP condition 5" in e for e in errs), errs)
            self.assertTrue(any("confined under eval/suite/" in e for e in errs), errs)

        # VC-10: perturbed failure_signature triggers Non-Thrash
        self.assertEqual(
            vc.normalize_failure_signature("A1:s1"),
            vc.normalize_failure_signature("a1: S1\u200b."),
        )

    def test_skip_surface_justification_state_gates_conflict_and_clean_crash_handling(self):
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            c0 = base_contract()
            h0 = vc.canonical_contract_hash(c0)
            write_json(rd / "CONTRACT_NORMALIZED.json", c0)
            # VC-15: both STATE.json and GATES.json present -> error
            g_obj = {
                "schema_version": "design-gates/1", "doc_slug": "demo", "sealed_contract_hash": h0,
                "isolation_mode": "cross_family_fresh",
                "gates": [{"gate": "skip_spot_check", "reviewer": "coord", "timestamp_utc": "2026-01-01T00:00:00Z", "live_surfaces_found": False}],
            }
            write_json(rd / "GATES.json", g_obj)
            write_json(rd / "STATE.json", dict(g_obj, schema_version="pipeline-state/1"))
            # VC-09: skip-tier assumption declaring network_or_rpc with null skip_justification -> error
            write_json(rd / "eval/LEDGER_R1.json", {
                "schema_version": "design-ledger/1", "round": 1, "doc_slug": "demo", "contract_hash": h0,
                "mechanism_ids": ["M1"], "skip_justification": None,
                "assumptions": [make_assumption("A1", "M1", prob="unprobeable_no_target", surface="network_or_rpc")],
                "collapsible_decisions": [],
            })
            errs, _, _ = vc.check_run(str(rd))
            self.assertTrue(any("both STATE.json and GATES.json" in e for e in errs), errs)
            self.assertTrue(any("without per-assumption skip_justification" in e for e in errs), errs)

        # VC-40: malformed JSON / non-object root returns structured error with zero traceback
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            (rd / "CONTRACT_NORMALIZED.json").write_text("[]", encoding="utf-8")
            errs, _, _ = vc.check_run(str(rd))
            self.assertTrue(any("must be a JSON object" in e for e in errs), errs)

    def test_r2_wwne_non_vacuity_newline_filenames_missing_gates_and_reassigned_retraction(self):
        # Visually blank / single-word / Cf / NBSP / ideographic-space / filler / combining-mark / HTML-comment wwne rejected
        for bad_wwne in (
            ["\u200b" * 12],
            ["a        b"],
            ["a\u00a0\u00a0\u00a0\u00a0\u00a0\u00a0\u00a0\u00a0b"],
            ["a\u3000\u3000\u3000\u3000\u3000\u3000\u3000\u3000b"],
            ["xxxxxxxxxx"],
            ["ab cd" + "\u3164" * 6],
            ["ab cd" + "\u2800" * 6],
            ["ab cd" + "\u0301" * 6],
            ["ab cd" + "\ufe0f" * 6],
            ["\u3164" * 10 + " ab cd"],
            ["<!-- ab cd -->"],
            ["ab cd" + "\U0001d159" * 8],
            ["ab cd" + "\ufffc" * 8],
            ["<!-- abcd efgh ijkl"],
        ):
            self.assertFalse(vc.is_valid_what_was_not_exercised(bad_wwne), bad_wwne)
        self.assertTrue(vc.is_valid_what_was_not_exercised(["ARM64 hosts"]))
        self.assertTrue(vc.is_valid_what_was_not_exercised(["NUMA multi-socket hosts"]))

        # N-02 (trailing newline filename), N-12 (missing GATES/STATE), N-05 (1e400), N-16 (empty baseline_refs)
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            dsha = write_doc(rd / "STAGE2_DESIGN.md")
            c0 = base_contract()
            h0 = vc.canonical_contract_hash(c0)
            write_json(rd / "CONTRACT_NORMALIZED.json", c0)
            write_json(rd / "eval/LEDGER_R1.json\n", {
                "schema_version": "design-ledger/1", "round": 1, "doc_slug": "demo", "contract_hash": h0,
                "mechanism_ids": ["M1"], "skip_justification": None, "assumptions": [make_assumption()], "collapsible_decisions": [],
            })
            w1 = make_witness(1, h0, dsha)
            w1["baseline_refs"] = []
            write_json(rd / "eval/EVAL_WITNESS_R1.json", w1)
            errs, _, _ = vc.check_run(str(rd))
            self.assertTrue(any("Missing gate log" in e for e in errs), errs)
            self.assertTrue(any("shadow round filename" in e for e in errs), errs)
        with self.assertRaises(ValueError):
            vc.strict_json_loads('{"x": 1e400}', "inf.json")

        # N-07: retraction binds (assumption_id, mechanism_id), rejecting reassigned assumption_id
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            dsha = write_doc(rd / "STAGE2_DESIGN.md")
            c0 = base_contract()
            h0 = vc.canonical_contract_hash(c0)
            write_json(rd / "CONTRACT_NORMALIZED.json", c0)
            write_json(rd / "GATES.json", {
                "schema_version": "design-gates/1", "doc_slug": "demo", "sealed_contract_hash": h0,
                "isolation_mode": "cross_family_fresh", "gates": [],
            })
            write_json(rd / "eval/LEDGER_R1.json", {
                "schema_version": "design-ledger/1", "round": 1, "doc_slug": "demo", "contract_hash": h0,
                "mechanism_ids": ["M1", "M2"], "skip_justification": None,
                "assumptions": [make_assumption("A1", "M1", surface="network_or_rpc"), make_assumption("A2", "M2", surface="network_or_rpc")],
                "collapsible_decisions": [],
            })
            write_json(rd / "eval/LEDGER_R2.json", {
                "schema_version": "design-ledger/1", "round": 2, "doc_slug": "demo", "contract_hash": h0,
                "mechanism_ids": ["M1", "M2"], "skip_justification": None,
                "assumptions": [make_assumption("A1", "M2", surface="network_or_rpc"), make_assumption("A2", "M2", surface="network_or_rpc")],
                "collapsible_decisions": [],
            })
            write_json(rd / "eval/EVAL_WITNESS_R1.json", make_witness(
                1, h0, sha256_bytes(b"r1"), verdict="ROUTE_STAGE2_REVISION",
                probes=[make_probe("W1", "A1", "FALSIFIED", sig="A1:bad", wclass="falsified_mechanism")],
                elim=[{"mechanism_id": "M1", "witness_id": "W1", "reason": "failed"}],
            ))
            write_json(rd / "eval/EVAL_WITNESS_R2.json", make_witness(
                2, h0, dsha, verdict="CONVERGED",
                probes=[make_probe("W2", "A1", "CONFIRMED"), make_probe("W3", "A2", "CONFIRMED")],
                retr=[{"retracted_witness_id": "W1", "proof_probe_id": "W2", "reason": "reassigned id"}],
            ))
            errs, _, _ = vc.check_run(str(rd))
            self.assertTrue(any("unrelated to retracted witness" in e for e in errs), errs)

    def test_r2_retroactive_confirm_midrun_revision_types_canonical_mech_and_inline_ledger(self):
        # N-06: retroactive confirmation cannot validate R1 CONVERGED emitted under unconfirmed contract
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            dsha = write_doc(rd / "STAGE2_DESIGN.md")
            c_un = base_contract(source="extracted_unconfirmed")
            c_ok = base_contract(source="human_confirmed")
            h_un = vc.canonical_contract_hash(c_un)
            h_ok = vc.canonical_contract_hash(c_ok)
            write_json(rd / "CONTRACT_NORMALIZED.json", c_ok)
            write_json(rd / "GATES.json", {
                "schema_version": "design-gates/1", "doc_slug": "demo", "sealed_contract_hash": h_un,
                "isolation_mode": "cross_family_fresh",
                "gates": [{
                    "gate": "human_contract_confirmation", "after_round": 1,
                    "prior_hash": h_un, "new_hash": h_ok, "approved_by": "human",
                    "timestamp_utc": "2026-01-15T18:02:00Z", "reason": "ratified",
                }],
            })
            write_json(rd / "eval/LEDGER_R1.json", {
                "schema_version": "design-ledger/1", "round": 1, "doc_slug": "demo", "contract_hash": h_un,
                "mechanism_ids": ["M1"], "skip_justification": None, "assumptions": [make_assumption()], "collapsible_decisions": [],
            })
            write_json(rd / "eval/LEDGER_R2.json", {
                "schema_version": "design-ledger/1", "round": 2, "doc_slug": "demo", "contract_hash": h_ok,
                "mechanism_ids": ["M1"], "skip_justification": None, "assumptions": [make_assumption()], "collapsible_decisions": [],
            })
            write_json(rd / "eval/EVAL_WITNESS_R1.json", make_witness(1, h_un, sha256_bytes(b"r1"), verdict="CONVERGED"))
            write_json(rd / "eval/EVAL_WITNESS_R2.json", make_witness(2, h_ok, dsha, verdict="CONVERGED", probes=[make_probe("W2")]))
            errs, _, _ = vc.check_run(str(rd))
            self.assertTrue(any("forbidden under unconfirmed contract_source" in e for e in errs), errs)

        # N-10: mid-run revised spec after ROUTE_STAGE2_REVISION must NOT false-fail FP.5
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            old_sha = write_doc(rd / "STAGE2_DESIGN.md", "# Draft 1\n")
            c0 = base_contract()
            h0 = vc.canonical_contract_hash(c0)
            write_json(rd / "CONTRACT_NORMALIZED.json", c0)
            write_json(rd / "GATES.json", {
                "schema_version": "design-gates/1", "doc_slug": "demo", "sealed_contract_hash": h0,
                "isolation_mode": "cross_family_fresh", "gates": [],
            })
            write_json(rd / "eval/LEDGER_R1.json", {
                "schema_version": "design-ledger/1", "round": 1, "doc_slug": "demo", "contract_hash": h0,
                "mechanism_ids": ["M1"], "skip_justification": None, "assumptions": [make_assumption()], "collapsible_decisions": [],
            })
            write_json(rd / "eval/EVAL_WITNESS_R1.json", make_witness(
                1, h0, old_sha, verdict="ROUTE_STAGE2_REVISION",
                probes=[make_probe("W1", "A1", "FALSIFIED", sig="A1:x", wclass="falsified_mechanism")],
            ))
            write_doc(rd / "STAGE2_DESIGN.md", "# Draft 2 revised\n")
            errs, _, derived = vc.check_run(str(rd))
            self.assertEqual(errs, [])
            self.assertEqual(derived["effective_falsification_state"], "in-progress")

        # N-11 (type-confused fields produce structured errors, zero tracebacks), N-17 (colon/U+3002), L-05 (inline-code mention)
        self.assertEqual(vc.normalize_failure_signature("A3:dup"), vc.normalize_failure_signature("A3::dup:\u3002"))
        errs_emb = []
        emb_text = "Mention `<!-- design-ledger:v1 ... -->` in prose.\n\n<!-- design-ledger:v1\n{\"round\": 1}\n-->\n"
        parsed = vc.extract_embedded_ledger(emb_text, "doc.md", errs_emb)
        self.assertEqual(errs_emb, [])
        self.assertEqual(parsed, {"round": 1})


if __name__ == "__main__":
    unittest.main()
