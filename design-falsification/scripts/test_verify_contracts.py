"""Stdlib unittest suite for verify_contracts.py v2 and _contract_policy.py (Python 3.8+ only)."""

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _contract_policy as cp  # noqa: E402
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
    patterns=None,
    std_polish="two_pass_fresh",
    slug="demo",
):
    return {
        "schema_version": "design-contract/2",
        "doc_slug": slug,
        "contract_source": source,
        "risk_track": risk_track,
        "threat_model": threat_model,
        "threat_model_exclusions": [],
        "rigorous_surface_patterns": list(patterns) if patterns is not None else [],
        "track_profiles_sealed": default_track_profiles(std_polish=std_polish),
        "baselines": [{"id": "B1", "ref": "git:111"}],
        "obligations": [{"id": "C+1", "text": text}],
        "exclusions": [{"id": "C-1", "text": "No cross-region locks."}],
    }


def base_state(
    h0,
    schema="design-gates/2",
    slug="demo",
    iso="cross_family_fresh",
    epoch=1,
    lifecycle="ACTIVE",
    gates=None,
    design_path=None,
):
    obj = {
        "schema_version": schema,
        "doc_slug": slug,
        "schema_epoch": "v2",
        "contract_epoch": epoch,
        "lifecycle_state": lifecycle,
        "sealed_contract_hash": h0,
        "isolation_mode": iso,
        "gates": list(gates) if gates is not None else [],
    }
    if design_path is not None:
        obj["design_path"] = design_path
    return obj


def make_assumption(
    aid="A1",
    mid="M1",
    sev="blocking",
    prob="runnable_local",
    cost="micro",
    surface="interface_and_schema",
    finite=False,
    skip_justification=None,
    non_h_justification=None,
    locus="worker",
    claim=None,
):
    a = {
        "id": aid,
        "mechanism_id": mid,
        "claim": claim if claim is not None else ("claim-" + aid),
        "locus": locus,
        "surface": surface,
        "severity": sev,
        "probeability": prob,
        "cost_class": cost,
        "finite_domain": finite,
    }
    if skip_justification is not None:
        a["skip_justification"] = skip_justification
    if non_h_justification is not None:
        a["non_h_surface_justification"] = non_h_justification
    return a


def make_ledger(
    rnd,
    h,
    epoch=1,
    slug="demo",
    mechs=None,
    assumptions=None,
    collapsible=None,
    open_human=None,
    skip_just=None,
    downgrades=None,
):
    obj = {
        "schema_version": "design-ledger/2",
        "epoch": epoch,
        "round": rnd,
        "doc_slug": slug,
        "contract_hash": h,
        "mechanism_ids": list(mechs) if mechs is not None else ["M1"],
        "skip_justification": skip_just,
        "assumptions": list(assumptions) if assumptions is not None else [make_assumption()],
        "collapsible_decisions": list(collapsible) if collapsible is not None else [],
    }
    if open_human is not None:
        obj["open_human_decisions"] = list(open_human)
    if downgrades is not None:
        obj["downgrade_justifications"] = list(downgrades)
    return obj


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
    severity=None,
    sg_ref_ids=None,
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
    if severity is not None:
        p["severity"] = severity
    if sg_ref_ids is not None:
        p["shared_ground_ref_ids"] = list(sg_ref_ids)
    return p


def make_witness(
    rnd,
    chash,
    dsha,
    epoch=1,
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
    sg_refs=None,
):
    w = {
        "schema_version": "design-witness/2",
        "epoch": epoch,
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
    if sg_refs is not None:
        w["shared_ground_refs"] = list(sg_refs)
    return w


class VerifyContractsV2Tests(unittest.TestCase):
    def test_human_authority_gates_exhaustive_and_clean_break_deletions(self):
        # Mechanically verify HUMAN_AUTHORITY_GATES equals every GATE_ALLOWED_KEYS entry carrying approved_by
        expected = {
            "human_track_confirmation",
            "human_round_extension",
            "human_contract_revision",
            "human_contract_confirmation",
            "skip_falsification_waiver",
            "pipeline_resume",
        }
        derived = {k for k, v in cp.GATE_ALLOWED_KEYS.items() if "approved_by" in v}
        self.assertEqual(cp.HUMAN_AUTHORITY_GATES, frozenset(expected))
        self.assertEqual(derived, expected)
        # Clean-break & D2-B deletions verified
        self.assertNotIn("skip_polish_waiver", cp.GATE_ALLOWED_KEYS)
        self.assertNotIn("polish_author_validated", cp.GATE_ALLOWED_KEYS)
        self.assertEqual(cp.VALID_TRACKS, ("standard", "rigorous"))
        self.assertEqual(len(cp.VALID_SURFACES), 9)
        self.assertFalse(hasattr(vc, "ledger_base_tier"))

        # Byte-identical _contract_policy.py check across paired skills when sibling exists
        repo_root = Path(__file__).resolve().parents[2]
        p_df = repo_root / "design-falsification" / "scripts" / "_contract_policy.py"
        p_rdp = repo_root / "research-design-pipeline" / "scripts" / "_contract_policy.py"
        if p_rdp.is_file():
            self.assertEqual(p_df.read_bytes(), p_rdp.read_bytes())

    def test_contract_v2_closed_keys_uniform_9_field_hash_and_d2b_rejections(self):
        c1 = base_contract("Reject   bursts\n> 5 ms")
        c1["baselines"][0]["nested"] = {"k\u0065\u0301": "a   b\tc"}
        c2 = base_contract("Reject bursts > 5 ms", slug="renamed-slug")
        c2["baselines"][0]["nested"] = {"k\u00e9": "a b c"}
        self.assertEqual(vc.canonical_contract_hash(c1), vc.canonical_contract_hash(c2))
        self.assertEqual(len(cp.CONTRACT_REQUIRED_KEYS), 11)
        self.assertEqual(len(cp.CONTRACT_HASH_FIELDS), 9)

        # Promoting contract_source or changing risk_track/threat_model alters hash
        self.assertNotEqual(
            vc.canonical_contract_hash(c2),
            vc.canonical_contract_hash(base_contract("Reject bursts > 5 ms", source="provisional_partial")),
        )
        self.assertNotEqual(
            vc.canonical_contract_hash(c2),
            vc.canonical_contract_hash(base_contract("Reject bursts > 5 ms", risk_track="standard", threat_model="benign_bugs")),
        )

        # Missing required key -> MISSING_CONTRACT_KEY
        c_miss = dict(c2)
        del c_miss["threat_model"]
        with self.assertRaises(ValueError) as ctx_m:
            vc.canonical_contract_hash(c_miss)
        self.assertIn("MISSING_CONTRACT_KEY", str(ctx_m.exception))

        # Unknown key (including path-like or exec_cmd) -> UNKNOWN_CONTRACT_KEY
        for extra_k, extra_v in (("design_path", "STAGE2_DESIGN.md"), ("exec_cmd", "sh")):
            c_unk = dict(c2, **{extra_k: extra_v})
            with self.assertRaises(ValueError) as ctx_u:
                vc.canonical_contract_hash(c_unk)
            self.assertIn("UNKNOWN_CONTRACT_KEY", str(ctx_u.exception))

        # D2-B: light track and author_validated rejected
        c_light = base_contract(risk_track="light")
        with self.assertRaises(ValueError):
            vc.canonical_contract_hash(c_light)
        c_av = base_contract(std_polish="author_validated")
        with self.assertRaises(ValueError):
            vc.canonical_contract_hash(c_av)

    def test_strict_json_rejects_duplicate_keys_nan_1e400_and_bom(self):
        with self.assertRaises(ValueError):
            vc.strict_json_loads('{"a": 1, "a": 2}', "dup.json")
        with self.assertRaises(ValueError):
            vc.strict_json_loads('{"x": NaN}', "nan.json")
        with self.assertRaises(ValueError):
            vc.strict_json_loads('{"x": 1e400}', "inf.json")
        with self.assertRaises(ValueError):
            vc.strict_json_loads('\ufeff{"x": 1}', "bom.json")

    def test_9_value_surfaces_option_e1_triage_and_binding_parity(self):
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            c = base_contract(risk_track="standard", threat_model="benign_bugs", patterns=["word:authz"])
            h0 = vc.canonical_contract_hash(c)
            write_json(rd / "CONTRACT_NORMALIZED.json", c)
            write_json(rd / "eval/LEDGER_R1.json", make_ledger(1, h0, assumptions=[make_assumption(surface="interface_and_schema")]))
            # Without human_track_confirmation -> fails closed SUBRIGOROUS_TRACK_UNCONFIRMED
            write_json(rd / "STATE.json", base_state(h0, schema="pipeline-state/2", gates=[
                {"gate": "stage2_sealed", "stage": "stage2", "epoch": 1, "session_id": "s2", "design_sha256": sha256_bytes(b"d"), "timestamp_utc": "2026-01-01T00:00:00Z"},
            ]))
            errs, _, _ = vc.triage_run(str(rd))
            self.assertTrue(any("SUBRIGOROUS_TRACK_UNCONFIRMED" in e for e in errs), errs)

            # With matching human_track_confirmation + matching --binding -> PASSES
            binding = rd / "PIPELINE.md"
            binding.write_text(
                "# Binding\n\n<!-- pipeline-binding:v2\n"
                + json.dumps({
                    "schema_version": "pipeline-binding/2",
                    "rigorous_surface_patterns": ["word:authz"],
                    "track_profiles": {
                        "standard": {"falsifier_model_role": "falsifier_micro", "max_rounds": 2, "micro_max_runnable": 8, "micro_wall_cap_min": 20, "polish_mode": "two_pass_fresh", "defer_layer1_until_stage4": True},
                        "rigorous": {"falsifier_model_role": "falsifier_full", "max_rounds": 3, "micro_max_runnable": 3, "micro_wall_cap_min": 15, "polish_mode": "two_pass_fresh", "defer_layer1_until_stage4": True},
                    },
                })
                + "\n-->\n",
                encoding="utf-8",
            )
            write_json(rd / "STATE.json", base_state(h0, schema="pipeline-state/2", gates=[
                {
                    "gate": "human_track_confirmation", "approved_by": "human",
                    "declared_track": "standard", "declared_threat": "benign_bugs",
                    "contract_hash": h0, "reason": "Confirmed bounded internal workflow",
                    "timestamp_utc": "2026-01-01T00:00:00Z",
                },
                {"gate": "stage2_sealed", "stage": "stage2", "epoch": 1, "session_id": "s2", "design_sha256": sha256_bytes(b"d"), "timestamp_utc": "2026-01-01T00:01:00Z"},
            ]))
            triage_out = rd / "STAGE2_TRIAGE_R1.json"
            errs_ok, _, tri = vc.triage_run(str(rd), binding_path=str(binding), write_triage=str(triage_out))
            self.assertEqual(errs_ok, [])
            self.assertEqual(tri["effective_track"], "standard")
            self.assertEqual(tri["effective_tier"], "micro")
            self.assertTrue(triage_out.is_file())

            # Conditional NON_H touching compiler without non_h_surface_justification -> fails closed & escalates
            write_json(rd / "eval/LEDGER_R1.json", make_ledger(1, h0, assumptions=[
                make_assumption(surface="storage_and_runtime", claim="Verify compiler flag latency", locus="build/compiler.rs")
            ]))
            errs_nh, _, tri_nh = vc.triage_run(str(rd))
            self.assertTrue(any("MISSING_NON_H_SURFACE_JUSTIFICATION" in e for e in errs_nh), errs_nh)
            self.assertEqual(tri_nh["effective_track"], "rigorous")

            # Legacy surface 'security_boundary' fails closed INVALID_SURFACE and escalates to rigorous + hostile
            write_json(rd / "eval/LEDGER_R1.json", make_ledger(1, h0, assumptions=[
                make_assumption(surface="security_boundary")
            ]))
            errs_inv, _, tri_inv = vc.triage_run(str(rd))
            self.assertTrue(any("INVALID_SURFACE" in e for e in errs_inv), errs_inv)
            self.assertEqual(tri_inv["effective_track"], "rigorous")
            self.assertEqual(tri_inv["effective_threat"], "hostile_untrusted_code")

    def test_post_polish_digest_chain_stage2_sealed_and_open_human_decisions(self):
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            pre_sha = sha256_bytes(b"pre-polish")
            mid_sha = sha256_bytes(b"mid-polish")
            c = base_contract()
            h0 = vc.canonical_contract_hash(c)
            ledger_obj = make_ledger(1, h0, open_human=["D1-tradeoff", "D2-tradeoff"])
            doc_text = (
                "# Polished\n\n## 1. Overview\n\nBody.\n\n---\n\n## 2. Spec\n\n"
                "<!-- design-ledger:v2\n" + json.dumps(ledger_obj, indent=2) + "\n-->\n"
            )
            post_sha = write_doc(rd / "STAGE2_DESIGN.md", doc_text)
            write_json(rd / "CONTRACT_NORMALIZED.json", c)
            write_json(rd / "STATE.json", base_state(h0, schema="pipeline-state/2", gates=[
                {"gate": "stage2_sealed", "stage": "stage2", "epoch": 1, "session_id": "s-stage2", "design_sha256": pre_sha, "timestamp_utc": "2026-01-01T00:00:00Z"},
                {"gate": "polish_r1", "session_id": "s-p1", "prior_design_sha256": pre_sha, "design_sha256": mid_sha, "timestamp_utc": "2026-01-01T00:02:00Z"},
                {"gate": "polish_r2", "session_id": "s-p2", "prior_design_sha256": mid_sha, "design_sha256": post_sha, "timestamp_utc": "2026-01-01T00:05:00Z"},
            ]))
            write_json(rd / "eval/LEDGER_R1.json", ledger_obj)
            write_json(rd / "eval/EVAL_WITNESS_R1.json", make_witness(1, h0, pre_sha, mode="pipeline"))

            errs, _, derived = vc.check_run(str(rd))
            self.assertEqual(errs, [])
            self.assertEqual(derived["effective_falsification_state"], "converged-micro")

            # check-reconcile passes on exact claims-only parity
            rec_errs, _, rec_d = vc.check_reconcile(str(rd), str(rd / "STAGE2_DESIGN.md"))
            self.assertEqual(rec_errs, [])
            self.assertEqual(rec_d["assumptions_checked"], 1)

            # Same session_id for stage2_sealed and polish_r1 MUST FAIL
            write_json(rd / "STATE.json", base_state(h0, schema="pipeline-state/2", gates=[
                {"gate": "stage2_sealed", "stage": "stage2", "epoch": 1, "session_id": "same-sess", "design_sha256": pre_sha, "timestamp_utc": "2026-01-01T00:00:00Z"},
                {"gate": "polish_r1", "session_id": "same-sess", "prior_design_sha256": pre_sha, "design_sha256": mid_sha, "timestamp_utc": "2026-01-01T00:02:00Z"},
                {"gate": "polish_r2", "session_id": "s-p2", "prior_design_sha256": mid_sha, "design_sha256": post_sha, "timestamp_utc": "2026-01-01T00:05:00Z"},
            ]))
            errs_same, _, _ = vc.check_run(str(rd))
            self.assertTrue(any("distinct from stage2_sealed" in e for e in errs_same), errs_same)

    def test_hard_cap_3_track_round_cap_4_clause_override_route_and_check_resume(self):
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            dsha = write_doc(rd / "STAGE2_DESIGN.md")
            c = base_contract(risk_track="standard", threat_model="agent_shortcuts")
            h0 = vc.canonical_contract_hash(c)
            write_json(rd / "CONTRACT_NORMALIZED.json", c)
            write_json(rd / "eval/LEDGER_R1.json", make_ledger(1, h0))
            write_json(rd / "eval/LEDGER_R2.json", make_ledger(2, h0))
            write_json(rd / "eval/EVAL_WITNESS_R1.json", make_witness(
                1, h0, dsha, verdict="ROUTE_STAGE2_REVISION",
                probes=[make_probe("W1", "A1", "FALSIFIED", sig="A1:r1", wclass="falsified_mechanism")],
            ))
            write_json(rd / "eval/EVAL_WITNESS_R2.json", make_witness(
                2, h0, dsha, verdict="TERMINAL_HALT_ESCALATE", halt_reason="track_round_cap_reached",
                probes=[make_probe("W2", "A1", "FALSIFIED", sig="A1:r2", wclass="falsified_mechanism")],
            ))
            base_gates = [
                {
                    "gate": "human_track_confirmation", "approved_by": "human",
                    "declared_track": "standard", "declared_threat": "agent_shortcuts",
                    "contract_hash": h0, "reason": "ok", "timestamp_utc": "2026-01-01T00:00:00Z",
                },
                {
                    "gate": "human_round_extension", "epoch": 1, "after_round": 2,
                    "new_max_rounds": 3, "override_non_decreasing_r3": False,
                    "approved_by": "human", "reason": "unlock R3", "timestamp_utc": "2026-01-01T00:10:00Z",
                },
            ]
            write_json(rd / "GATES.json", base_state(h0, gates=base_gates))
            verdict_file = rd / "STAGE3_VERDICT_R2.json"
            errs, _, derived = vc.check_run(str(rd), write_verdict=str(verdict_file))
            self.assertEqual(errs, [])
            self.assertEqual(derived["override_route"], "stage2")
            vdata = json.loads(verdict_file.read_text(encoding="utf-8"))
            self.assertEqual(vdata["override_route"], "stage2")

            # check-resume requires replay-bound pipeline_resume gate
            res_errs_missing, _, _ = vc.check_resume(str(rd))
            self.assertTrue(any("pipeline_resume" in e for e in res_errs_missing), res_errs_missing)

            base_gates.append({
                "gate": "pipeline_resume", "epoch": 1, "round": 2,
                "halt_id": "halt-r2", "prior_verdict_sha256": sha256_bytes(verdict_file.read_bytes()),
                "contract_hash": h0, "nonce": "nonce-001", "approved_by": "human",
                "reason": "resume to R3", "timestamp_utc": "2026-01-01T00:11:00Z",
            })
            write_json(rd / "GATES.json", base_state(h0, gates=base_gates))
            res_errs_ok, _, res_d = vc.check_resume(str(rd))
            self.assertEqual(res_errs_ok, [])
            self.assertEqual(res_d["next_round"], 3)

            # Clause 4: budget_cap NEVER emits override_route even if human_round_extension is present
            write_json(rd / "eval/EVAL_WITNESS_R2.json", make_witness(
                2, h0, dsha, verdict="TERMINAL_HALT_ESCALATE", halt_reason="budget_cap",
                probes=[make_probe("W2", "A1", "FALSIFIED", sig="A1:r2", wclass="falsified_mechanism")],
            ))
            errs_bc, _, derived_bc = vc.check_run(str(rd))
            self.assertEqual(errs_bc, [])
            self.assertIsNone(derived_bc["override_route"])

            # new_max_rounds == 4 violates Global Hard Cap <= 3
            bad_ext = dict(base_gates[1], new_max_rounds=4)
            write_json(rd / "GATES.json", base_state(h0, gates=[base_gates[0], bad_ext]))
            errs_4, _, _ = vc.check_run(str(rd))
            self.assertTrue(any("GLOBAL_HARD_CAP_EXCEEDED" in e for e in errs_4), errs_4)

    def test_style_nit_quarantine_and_stale_cache_certification_guard(self):
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            dsha = write_doc(rd / "STAGE2_DESIGN.md")
            c = base_contract()
            h0 = vc.canonical_contract_hash(c)
            write_json(rd / "CONTRACT_NORMALIZED.json", c)
            write_json(rd / "GATES.json", base_state(h0))
            write_json(rd / "eval/LEDGER_R1.json", make_ledger(1, h0))

            # style_or_formatting on blocking severity MUST fail; threshold_calibration stays allowed
            write_json(rd / "eval/EVAL_WITNESS_R1.json", make_witness(
                1, h0, dsha, verdict="CONVERGED",
                probes=[
                    make_probe("W1", "A1", "CONFIRMED", wclass="threshold_calibration", sg_ref_ids=["FACT-1"]),
                    make_probe("W2", "OMITTED-STYLE-1", "FALSIFIED", sig="style:wrap", wclass="style_or_formatting", severity="blocking"),
                ],
                sg_refs=[{
                    "substrate_id": "sub1", "fact_id": "FACT-1",
                    "validation_status": "STALE_ADVISORY",
                    "validation_sha256": sha256_bytes(b"old"),
                    "validated_utc": "2026-01-01T00:00:00Z",
                }],
            ))
            errs, _, _ = vc.check_run(str(rd))
            self.assertTrue(any("STYLE_NIT_BLOCKING_FORBIDDEN" in e for e in errs), errs)
            self.assertTrue(any("STALE_CACHE_CERTIFICATION_FORBIDDEN" in e for e in errs), errs)

            # OMITTED-STYLE-1 as minor + CACHE_VERIFIED ref MUST PASS
            write_json(rd / "eval/EVAL_WITNESS_R1.json", make_witness(
                1, h0, dsha, verdict="INLINE_CALIBRATION",
                probes=[
                    make_probe("W1", "A1", "CONFIRMED", wclass="threshold_calibration", sg_ref_ids=["FACT-1"]),
                    make_probe("W2", "OMITTED-STYLE-1", "FALSIFIED", wclass="style_or_formatting", severity="minor"),
                ],
                sg_refs=[{
                    "substrate_id": "sub1", "fact_id": "FACT-1",
                    "validation_status": "CACHE_VERIFIED",
                    "validation_sha256": sha256_bytes(b"ok"),
                    "validated_utc": "2026-01-01T00:00:00Z",
                }],
            ))
            errs_ok, _, _ = vc.check_run(str(rd))
            self.assertEqual(errs_ok, [])

    def test_epoch_aware_eval_guard_e10_oversize_fail_closed_and_exemptions(self):
        # Regex E([2-9]|[1-9]\d+) handles epochs 2..9, 10..99, 100+ and rejects E0/E1/E01
        for good in ("EVAL_WITNESS_E2_R1.json", "EVAL_WITNESS_E9_R3.json", "EVAL_WITNESS_E10_R1.json", "LEDGER_E100_R2.json"):
            self.assertIsNotNone(cp.CANONICAL_EN_RE.fullmatch(good), good)
        for bad in ("EVAL_WITNESS_E0_R1.json", "EVAL_WITNESS_E1_R1.json", "EVAL_WITNESS_E01_R1.json"):
            self.assertIsNone(cp.CANONICAL_EN_RE.fullmatch(bad), bad)

        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            ev = rd / "eval"
            ev.mkdir()
            w_body = json.dumps({"schema_version": "design-witness/2", "round": 1})
            (ev / "EVAL_WITNESS_R1.json").write_text(w_body, encoding="utf-8")
            (ev / "EVAL_WITNESS_E10_R1.json").write_text(w_body, encoding="utf-8")
            (ev / "PROBE_R1_RESULTS.json").write_text(json.dumps({"rc": 0}), encoding="utf-8")
            # Fixtures & byte-identical mirrors are exempt
            (ev / "fixtures").mkdir()
            (ev / "fixtures" / "EVAL_WITNESS_R9.json").write_text(w_body, encoding="utf-8")
            (ev / "archive").mkdir()
            (ev / "archive" / "mirror.json").write_text(w_body, encoding="utf-8")
            # Registered eval/suite/RESULTS_R1.json >= 1 MB without witness schema passes streaming scan
            (ev / "suite").mkdir()
            (ev / "suite" / "RESULTS_R1.json").write_text(
                '{"schema_version":"probe-results/1","pad":"' + ("x" * 1_050_000) + '"}',
                encoding="utf-8",
            )

            errs_clean = []
            led_m, wit_m = cp.scan_eval_guard(ev, rd, current_epoch=10, backed_epochs=set(range(1, 11)), effective_max_rounds=3, errors=errs_clean)
            self.assertEqual(errs_clean, [])
            self.assertIn((1, 1), wit_m)
            self.assertIn((10, 1), wit_m)

            # Now inject rogue files: disguised RESULTS suffix, unprefixed witness, unbacked epoch 11, >= 1 MB top-level, >= 1 MB unregistered nested, >= 1 MB disguised in suite
            (ev / "EVAL_WITNESS_R4_RESULTS.json").write_text(w_body, encoding="utf-8")
            (ev / "FINAL_WITNESS_R4.json").write_text(w_body, encoding="utf-8")
            (ev / "EVAL_WITNESS_E11_R1.json").write_text(w_body, encoding="utf-8")
            (ev / "FINAL_WITNESS_R5.json").write_text('{"pad":"' + ("a" * 1_050_000) + '"}', encoding="utf-8")
            (ev / "sub").mkdir()
            (ev / "sub" / "big_unreg.json").write_text('{"pad":"' + ("b" * 1_050_000) + '"}', encoding="utf-8")
            (ev / "suite" / "RESULTS_R2.json").write_text(
                '{"pad":"' + ("c" * 1_050_000) + '","schema_version":"design-witness/2"}',
                encoding="utf-8",
            )
            errs_bad = []
            cp.scan_eval_guard(ev, rd, current_epoch=10, backed_epochs=set(range(1, 11)), effective_max_rounds=3, errors=errs_bad)
            self.assertTrue(any("EVAL_WITNESS_R4_RESULTS.json" in e for e in errs_bad), errs_bad)
            self.assertTrue(any("FINAL_WITNESS_R4.json" in e for e in errs_bad), errs_bad)
            self.assertTrue(any("UNBACKED_CONTRACT_EPOCH" in e and "E11" in e for e in errs_bad), errs_bad)
            self.assertTrue(any("OVERSIZED_EVAL_JSON_FORBIDDEN" in e and "FINAL_WITNESS_R5.json" in e for e in errs_bad), errs_bad)
            self.assertTrue(any("OVERSIZED_EVAL_JSON_FORBIDDEN" in e and "big_unreg.json" in e for e in errs_bad), errs_bad)
            self.assertTrue(any("UNEXPECTED_EVAL_WITNESS_SUBPATH" in e and "RESULTS_R2.json" in e for e in errs_bad), errs_bad)

    def test_retraction_downgrade_non_thrash_and_epoch_revision_chain(self):
        # Monotonic track_escalation + epoch 2 human_contract_revision chain
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            dsha = write_doc(rd / "STAGE2_DESIGN.md")
            c0 = base_contract("p99 < 10 ms", risk_track="standard", threat_model="benign_bugs")
            c1 = base_contract("p99 < 5 ms", risk_track="standard", threat_model="benign_bugs")
            h0 = vc.canonical_contract_hash(c0)
            h1 = vc.canonical_contract_hash(c1)
            write_json(rd / "CONTRACT_NORMALIZED.json", c1)
            write_json(rd / "GATES.json", base_state(h0, epoch=2, gates=[
                {
                    "gate": "human_track_confirmation", "approved_by": "human",
                    "declared_track": "standard", "declared_threat": "benign_bugs",
                    "contract_hash": h1, "reason": "confirmed", "timestamp_utc": "2026-01-01T00:00:00Z",
                },
                {
                    "gate": "track_escalation", "epoch": 1, "round": 1,
                    "from_track": "standard", "to_track": "rigorous",
                    "trigger_reason": "H_NONHOSTILE surface found", "timestamp_utc": "2026-01-01T00:01:00Z",
                },
                {
                    "gate": "human_contract_revision", "epoch": 2, "after_round": 1,
                    "prior_hash": h0, "new_hash": h1, "approved_by": "human",
                    "reason": "tighter SLA", "timestamp_utc": "2026-01-01T00:02:00Z",
                },
            ]))
            write_json(rd / "eval/LEDGER_R1.json", make_ledger(1, h0, epoch=1, assumptions=[make_assumption(surface="concurrency_and_state")]))
            write_json(rd / "eval/EVAL_WITNESS_R1.json", make_witness(1, h0, dsha, epoch=1))
            write_json(rd / "eval/LEDGER_E2_R1.json", make_ledger(1, h1, epoch=2, assumptions=[make_assumption(surface="concurrency_and_state")]))
            write_json(rd / "eval/EVAL_WITNESS_E2_R1.json", make_witness(1, h1, dsha, epoch=2, probes=[make_probe("W2")]))
            errs, _, derived = vc.check_run(str(rd))
            self.assertEqual(errs, [])
            self.assertEqual(derived["contract_epoch"], 2)
            self.assertEqual(derived["effective_track"], "rigorous")
            self.assertEqual(derived["effective_falsification_state"], "converged-full")

        # Non-vacuity and failure_signature normalization preserved
        self.assertEqual(vc.normalize_failure_signature("A3:dup"), vc.normalize_failure_signature("A3::dup:\u3002"))
        self.assertFalse(vc.is_valid_what_was_not_exercised(["\u200b" * 12]))
        self.assertTrue(vc.is_valid_what_was_not_exercised(["ARM64 multi-socket hosts"]))

    def test_rigorous_plateau_override_r3_and_retroactive_confirm_and_retraction_binding(self):
        # Rigorous non-decreasing R1(1)->R2(1) plateau halts without override, unlocks R3 with override_non_decreasing_r3=True
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            dsha = write_doc(rd / "STAGE2_DESIGN.md")
            c = base_contract(risk_track="rigorous", threat_model="hostile_untrusted_code")
            h0 = vc.canonical_contract_hash(c)
            write_json(rd / "CONTRACT_NORMALIZED.json", c)
            write_json(rd / "eval/LEDGER_R1.json", make_ledger(1, h0, assumptions=[make_assumption("A1", "M1", surface="isolation_and_authz")]))
            write_json(rd / "eval/LEDGER_R2.json", make_ledger(2, h0, assumptions=[make_assumption("A1", "M1", surface="isolation_and_authz")]))
            write_json(rd / "eval/EVAL_WITNESS_R1.json", make_witness(
                1, h0, dsha, verdict="ROUTE_STAGE2_REVISION",
                probes=[make_probe("W1", "A1", "FALSIFIED", sig="A1:p1", wclass="falsified_mechanism")],
            ))
            write_json(rd / "eval/EVAL_WITNESS_R2.json", make_witness(
                2, h0, dsha, verdict="TERMINAL_HALT_ESCALATE", halt_reason="non_decreasing_blocking_plateau",
                probes=[make_probe("W2", "A1", "FALSIFIED", sig="A1:p2", wclass="falsified_mechanism")],
            ))
            # Without override_non_decreasing_r3=True -> override_route is None
            write_json(rd / "GATES.json", base_state(h0, gates=[{
                "gate": "human_round_extension", "epoch": 1, "after_round": 2,
                "new_max_rounds": 3, "override_non_decreasing_r3": False,
                "approved_by": "human", "reason": "no plateau flag", "timestamp_utc": "2026-01-01T00:05:00Z",
            }]))
            errs_no, _, d_no = vc.check_run(str(rd))
            self.assertEqual(errs_no, [])
            self.assertIsNone(d_no["override_route"])

            # With override_non_decreasing_r3=True -> override_route == "stage2" and R3 converges cleanly
            write_json(rd / "GATES.json", base_state(h0, gates=[{
                "gate": "human_round_extension", "epoch": 1, "after_round": 2,
                "new_max_rounds": 3, "override_non_decreasing_r3": True,
                "approved_by": "human", "reason": "plateau approved", "timestamp_utc": "2026-01-01T00:05:00Z",
            }]))
            errs_yes, _, d_yes = vc.check_run(str(rd))
            self.assertEqual(errs_yes, [])
            self.assertEqual(d_yes["override_route"], "stage2")

            write_json(rd / "eval/LEDGER_R3.json", make_ledger(3, h0, assumptions=[make_assumption("A1", "M1", surface="isolation_and_authz")]))
            write_json(rd / "eval/EVAL_WITNESS_R3.json", make_witness(
                3, h0, dsha, verdict="CONVERGED",
                probes=[make_probe("W3", "A1", "CONFIRMED")],
            ))
            errs_r3, _, d_r3 = vc.check_run(str(rd))
            self.assertEqual(errs_r3, [])
            self.assertEqual(d_r3["effective_falsification_state"], "converged-full")

        # Retroactive human_contract_confirmation cannot validate earlier unconfirmed R1 CONVERGED
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            dsha = write_doc(rd / "STAGE2_DESIGN.md")
            c_un = base_contract(source="extracted_unconfirmed")
            c_ok = base_contract(source="human_confirmed")
            h_un = vc.canonical_contract_hash(c_un)
            h_ok = vc.canonical_contract_hash(c_ok)
            write_json(rd / "CONTRACT_NORMALIZED.json", c_ok)
            write_json(rd / "GATES.json", base_state(h_un, gates=[{
                "gate": "human_contract_confirmation", "after_round": 1,
                "prior_hash": h_un, "new_hash": h_ok, "approved_by": "human",
                "timestamp_utc": "2026-01-15T18:02:00Z", "reason": "ratified",
            }]))
            write_json(rd / "eval/LEDGER_R1.json", make_ledger(1, h_un))
            write_json(rd / "eval/LEDGER_R2.json", make_ledger(2, h_ok))
            write_json(rd / "eval/EVAL_WITNESS_R1.json", make_witness(1, h_un, sha256_bytes(b"r1"), verdict="CONVERGED"))
            write_json(rd / "eval/EVAL_WITNESS_R2.json", make_witness(2, h_ok, dsha, verdict="CONVERGED", probes=[make_probe("W2")]))
            errs_rc, _, _ = vc.check_run(str(rd))
            self.assertTrue(any("forbidden under unconfirmed contract_source" in e for e in errs_rc), errs_rc)

        # Ambiguous STATE.json + GATES.json coexistence and skip per-surface justification
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td)
            c = base_contract()
            h0 = vc.canonical_contract_hash(c)
            write_json(rd / "CONTRACT_NORMALIZED.json", c)
            write_json(rd / "GATES.json", base_state(h0, schema="design-gates/2", gates=[
                {"gate": "skip_spot_check", "reviewer": "coord", "timestamp_utc": "2026-01-01T00:00:00Z", "live_surfaces_found": False},
            ]))
            write_json(rd / "STATE.json", base_state(h0, schema="pipeline-state/2", gates=[
                {"gate": "stage2_sealed", "stage": "stage2", "epoch": 1, "session_id": "s2", "design_sha256": sha256_bytes(b"d"), "timestamp_utc": "2026-01-01T00:00:00Z"},
            ]))
            write_json(rd / "eval/LEDGER_R1.json", make_ledger(1, h0, assumptions=[
                make_assumption("A1", "M1", prob="unprobeable_no_target", surface="network_and_rpc")
            ]))
            errs_amb, _, _ = vc.check_run(str(rd))
            self.assertTrue(any("both STATE.json and GATES.json" in e for e in errs_amb), errs_amb)
            self.assertTrue(any("without per-assumption skip_justification" in e for e in errs_amb), errs_amb)


if __name__ == "__main__":
    unittest.main()
