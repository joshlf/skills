#!/usr/bin/env python3
"""Optional stdlib validator for verification-contracts/2 (Python 3.8+ only).

Subcommands:
  hash-contract    Compute uniform 9-field SHA-256 contract_hash for design-contract/2
  triage           Resolve track/threat/tier, Option-E1 confirmation, and --binding parity
  check-run        Validate run directory artifacts, eval/ guard, entailment, and verdicts
  check-resume     Verify post-halt human_round_extension + pipeline_resume readiness
  check-reconcile  Verify claims-only embedded <!-- design-ledger:v2 --> parity & settlement
"""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import unicodedata

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import _contract_policy as cp  # noqa: E402

# Re-export core constants/helpers for unit tests and callers
SHA256_RE = cp.SHA256_RE
ISO_UTC_RE = cp.ISO_UTC_RE
ASCII_WS_RE = cp.ASCII_WS_RE
GLOBAL_HARD_CAP_ROUNDS = cp.GLOBAL_HARD_CAP_ROUNDS
VALID_TRACKS = cp.VALID_TRACKS
TRACK_RANK = cp.TRACK_RANK
VALID_THREAT_MODELS = cp.VALID_THREAT_MODELS
THREAT_RANK = cp.THREAT_RANK
VALID_POLISH_MODES = cp.VALID_POLISH_MODES
VALID_MODES = cp.VALID_MODES
VALID_ISOLATION_MODES = cp.VALID_ISOLATION_MODES
VALID_LIFECYCLE_STATES = cp.VALID_LIFECYCLE_STATES
H_HOSTILE_SURFACES = cp.H_HOSTILE_SURFACES
H_NONHOSTILE_SURFACES = cp.H_NONHOSTILE_SURFACES
NON_H_SURFACES = cp.NON_H_SURFACES
HIGH_RISK_SURFACES = cp.HIGH_RISK_SURFACES
VALID_SURFACES = cp.VALID_SURFACES
SURFACE_PRECEDENCE = cp.SURFACE_PRECEDENCE
BUILTIN_HOSTILE_TOKENS = cp.BUILTIN_HOSTILE_TOKENS
RUNNABLE_PROBEABILITIES = cp.RUNNABLE_PROBEABILITIES
VALID_PROBEABILITIES = cp.VALID_PROBEABILITIES
VALID_SEVERITIES = cp.VALID_SEVERITIES
SEVERITY_RANK = cp.SEVERITY_RANK
TIER_RANK = cp.TIER_RANK
VALID_COST_CLASSES = cp.VALID_COST_CLASSES
VALID_WITNESS_CLASSES = cp.VALID_WITNESS_CLASSES
VALID_OUTCOMES = cp.VALID_OUTCOMES
VALID_EVIDENCE_TAGS = cp.VALID_EVIDENCE_TAGS
VERDICTS = cp.VERDICTS
ROUTING_VERDICTS = cp.ROUTING_VERDICTS
HALT_REASONS = cp.HALT_REASONS
VALID_CONTRACT_SOURCES = cp.VALID_CONTRACT_SOURCES
CONTRACT_REQUIRED_KEYS = cp.CONTRACT_REQUIRED_KEYS
CONTRACT_ALLOWED_KEYS = cp.CONTRACT_ALLOWED_KEYS
CONTRACT_HASH_FIELDS = cp.CONTRACT_HASH_FIELDS
GATE_ALLOWED_KEYS = cp.GATE_ALLOWED_KEYS
HUMAN_AUTHORITY_GATES = cp.HUMAN_AUTHORITY_GATES
POST_CONVERGENCE_DIGEST_GATES = cp.POST_CONVERGENCE_DIGEST_GATES
STATE_ALLOWED_TOP_KEYS = cp.STATE_ALLOWED_TOP_KEYS
FORBIDDEN_STATE_KEYS = cp.FORBIDDEN_STATE_KEYS
FORBIDDEN_LEDGER_KEYS = cp.FORBIDDEN_LEDGER_KEYS

is_strict_int = cp.is_strict_int
is_finite_number = cp.is_finite_number
non_empty_str = cp.non_empty_str
in_set = cp.in_set
safe_dict = cp.safe_dict
safe_sev_rank = cp.safe_sev_rank
canonical_id = cp.canonical_id
canonical_session_id = cp.canonical_session_id
is_sha256 = cp.is_sha256
parse_iso_utc = cp.parse_iso_utc
is_valid_what_was_not_exercised = cp.is_valid_what_was_not_exercised
strict_json_loads = cp.strict_json_loads
is_path_within = cp.is_path_within
read_regular_text = cp.read_regular_text
read_regular_bytes = cp.read_regular_bytes
norm_text = cp.norm_text
canonical_contract_hash = cp.canonical_contract_hash

LEDGER_ALLOWED_KEYS = {
    "schema_version",
    "epoch",
    "round",
    "doc_slug",
    "contract_hash",
    "mechanism_ids",
    "skip_justification",
    "assumptions",
    "collapsible_decisions",
    "open_human_decisions",
    "downgrade_justifications",
}
ASSUMPTION_ALLOWED_KEYS = {
    "id",
    "mechanism_id",
    "claim",
    "locus",
    "surface",
    "severity",
    "probeability",
    "cost_class",
    "finite_domain",
    "skip_justification",
    "non_h_surface_justification",
}
WITNESS_REQUIRED_KEYS = {
    "schema_version",
    "epoch",
    "round",
    "mode",
    "isolation_mode",
    "baseline_refs",
    "contract_hash",
    "design_sha256",
    "budget_declared",
    "verdict",
    "halt_reason",
    "delta_carried_from_round",
    "probes",
    "eliminated_mechanisms",
    "retractions",
    "collapsed_decisions",
    "what_was_not_exercised",
}
WITNESS_ALLOWED_KEYS = WITNESS_REQUIRED_KEYS | {"shared_ground_refs"}
PROBE_REQUIRED_KEYS = {
    "id",
    "assumption_id",
    "witness_class",
    "outcome",
    "evidence_tag",
    "negative_control",
    "script_path",
    "output_sha256",
    "summary",
}
PROBE_ALLOWED_KEYS = PROBE_REQUIRED_KEYS | {
    "failure_signature",
    "severity",
    "shared_ground_ref_ids",
}
SHARED_GROUND_REF_KEYS = {
    "substrate_id",
    "fact_id",
    "validation_status",
    "validation_sha256",
    "validated_utc",
}
ADVISORY_SURFACE_RE = re.compile(
    r"\b(CLI|SQLite|Postgres|Redis|WAL|POSIX|socket|TCP|UDP|HTTP|gRPC|TLS|"
    r"mutex|lock|syscall|IPC|Kubernetes|Docker|compiler|toolchain|proxy|unsafe)\b",
    re.IGNORECASE,
)


def strip_fenced_blocks(text):
    """CommonMark-compliant fenced code block stripper tracking exact fence char & length."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    out = []
    in_fence = False
    fence_char = None
    fence_len = 0
    for line in text.split("\n"):
        if not in_fence:
            m = re.match(r"^\s{0,3}(`{3,}|~{3,})(.*)$", line)
            if m and not (m.group(1)[0] == "`" and "`" in m.group(2)):
                in_fence = True
                fence_char = m.group(1)[0]
                fence_len = len(m.group(1))
                continue
            out.append(line)
        else:
            close_re = r"^\s{0,3}%s{%d,}\s*$" % (re.escape(fence_char), fence_len)
            if re.match(close_re, line):
                in_fence = False
                fence_char = None
                fence_len = 0
    return "\n".join(out)


def mask_inline_code_spans(text):
    """O(n) CommonMark inline code span masker preserving exact character offsets."""
    out = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "`":
            j = i
            while j < n and text[j] == "`":
                j += 1
            tick_len = j - i
            k = j
            closed = False
            while k < n:
                if text[k] == "`":
                    m = k
                    while m < n and text[m] == "`":
                        m += 1
                    if m - k == tick_len:
                        out.append("".join("\n" if ch == "\n" else " " for ch in text[i:m]))
                        i = m
                        closed = True
                        break
                    k = m
                else:
                    k += 1
            if not closed:
                out.append(text[i:j])
                i = j
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def mask_indented_code_lines(text):
    """Mask 4-space/tab indented CommonMark code blocks with spaces preserving character offsets."""
    lines = text.split("\n")
    out = []
    prev_blank = True
    in_indented = False
    for ln in lines:
        if not ln.strip():
            out.append(ln)
            prev_blank = True
            in_indented = False
        elif (prev_blank or in_indented) and (ln.startswith("    ") or ln.startswith("\t")):
            out.append(" " * len(ln))
            in_indented = True
            prev_blank = False
        else:
            out.append(ln)
            in_indented = False
            prev_blank = False
    return "\n".join(out)


def normalize_failure_signature(sig):
    """Canonical failure_signature for Non-Thrash comparison."""
    cleaned = "".join(ch for ch in sig if unicodedata.category(ch) != "Cf")
    nfkc = unicodedata.normalize("NFKC", cleaned).casefold()
    nfkc = re.sub(r"\s*:\s*", ":", nfkc)
    nfkc = re.sub(r":+", ":", nfkc)
    nfkc = re.sub(r"\s+", " ", nfkc).strip()
    while nfkc and (nfkc[-1].isspace() or unicodedata.category(nfkc[-1]).startswith("P")):
        nfkc = nfkc[:-1].rstrip()
    return nfkc


def validate_script_path(sp, run_path):
    """Confine probe script_path strictly under <run-dir>/eval/suite/."""
    if not non_empty_str(sp):
        return "missing or empty script_path"
    if "\x00" in sp or "\\" in sp:
        return "invalid characters in script_path %r" % (sp,)
    if sp.startswith("/"):
        return "script_path %r must be relative under eval/suite/" % (sp,)
    pp = PurePosixPath(sp)
    parts = pp.parts
    if ".." in parts or len(parts) < 3 or parts[0] != "eval" or parts[1] != "suite":
        return "script_path %r must be strictly confined under eval/suite/" % (sp,)
    disk = run_path / Path(*parts)
    if disk.exists() or disk.is_symlink():
        suite_root = run_path / "eval" / "suite"
        if not is_path_within(disk, suite_root):
            return "script_path %r escapes eval/suite/ via symlink" % (sp,)
    return None


def extract_embedded_ledger(text, label, errors):
    """Linear-time extractor for <!-- design-ledger:v2 ... --> outside fenced/indented/inline code."""
    no_fence = strip_fenced_blocks(text)
    masked = mask_inline_code_spans(mask_indented_code_lines(no_fence))
    if re.search(r"<!--\s*design-ledger:v1\b", masked, re.IGNORECASE):
        errors.append("%s: legacy <!-- design-ledger:v1 ... --> is forbidden (expected design-ledger:v2)" % label)
    marker_re = re.compile(r"<!--\s*design-ledger:v2\b", re.IGNORECASE)
    matches = list(marker_re.finditer(masked))
    if not matches:
        return None
    if len(matches) > 1:
        errors.append("%s: multiple <!-- design-ledger:v2 ... --> blocks found (expected at most 1)" % label)
        return None
    start = matches[0].end()
    end = no_fence.find("-->", start)
    if end == -1:
        errors.append("%s: unterminated <!-- design-ledger:v2 comment" % label)
        return None
    body = no_fence[start:end].strip()
    try:
        return strict_json_loads(body, "%s embedded design-ledger:v2" % label)
    except ValueError as exc:
        errors.append(str(exc))
        return None


def expected_hash_for_epoch_round(epoch, round_num, current_hash, hash_events):
    """Resolve expected contract_hash for a given (epoch, round) across confirmation/revision transitions."""
    if not hash_events:
        return current_hash
    # hash_events is ordered chronologically: each entry has (event_epoch, after_round, prior_hash, new_hash)
    for ev_epoch, ev_after_round, prior_h, _new_h in hash_events:
        if (epoch, round_num) <= (ev_epoch, ev_after_round):
            return prior_h
    return hash_events[-1][3]


def _load_binding_if_given(binding_path, contract_obj, errors):
    if not binding_path:
        return None
    expanded = Path(binding_path).expanduser()
    try:
        b_obj, _ = cp.extract_binding_v2(expanded)
    except (ValueError, OSError, UnicodeDecodeError, RecursionError) as exc:
        errors.append("Binding error (%s): %s" % (binding_path, exc))
        return None
    b_errs = []
    cp.validate_binding_structure(b_obj, b_errs)
    for e in b_errs:
        errors.append("[binding] %s" % e)
    if not b_errs and contract_obj is not None:
        cp.check_contract_binding_parity(contract_obj, b_obj, errors)
    return b_obj


def _load_and_validate_state(run_path, contract_slug, errors):
    """Load and validate exactly one of STATE.json (pipeline-state/2) or GATES.json (design-gates/2)."""
    state_file = run_path / "STATE.json"
    gates_file = run_path / "GATES.json"
    has_state = state_file.exists() or state_file.is_symlink()
    has_gates = gates_file.exists() or gates_file.is_symlink()
    if has_state and has_gates:
        errors.append("Ambiguous gate log: both STATE.json and GATES.json exist in run directory (keep exactly one)")
    elif not has_state and not has_gates:
        errors.append("Missing gate log: run directory requires GATES.json (standalone) or STATE.json (pipeline) to anchor sealed_contract_hash (H0) and isolation_mode")

    gates = []
    state_obj = None
    state_name = None
    for gname, exists_flag, gf in (("STATE.json", has_state, state_file), ("GATES.json", has_gates, gates_file)):
        if not exists_flag:
            continue
        state_name = gname
        try:
            graw = read_regular_text(gf, gname, confine_root=run_path)
            state_obj = strict_json_loads(graw, gname)
        except ValueError as exc:
            errors.append(str(exc))
            state_obj = None
            break
        if not isinstance(state_obj, dict):
            errors.append("%s: root must be a JSON object" % gname)
            state_obj = None
            break
        expected_sv = cp.STATE_SCHEMA_VERSION if gname == "STATE.json" else cp.GATES_SCHEMA_VERSION
        if state_obj.get("schema_version") != expected_sv:
            errors.append("%s: schema_version must be %r (got %r)" % (gname, expected_sv, state_obj.get("schema_version")))
        if state_obj.get("schema_epoch") != "v2":
            errors.append("%s: FAIL_MISSING_SCHEMA_EPOCH (schema_epoch must be 'v2', got %r)" % (gname, state_obj.get("schema_epoch")))
        ce = state_obj.get("contract_epoch")
        if not is_strict_int(ce) or ce < 1:
            errors.append("%s: contract_epoch must be a positive integer >= 1 (got %r)" % (gname, ce))
        if not in_set(state_obj.get("lifecycle_state"), VALID_LIFECYCLE_STATES):
            errors.append("%s: invalid or missing lifecycle_state %r" % (gname, state_obj.get("lifecycle_state")))

        cp.check_forbidden_state_keys_recursive(state_obj, gname, errors)
        unk_sk = sorted(set(state_obj.keys()) - STATE_ALLOWED_TOP_KEYS - FORBIDDEN_STATE_KEYS)
        if unk_sk:
            errors.append("%s: unknown top-level keys: %s" % (gname, ", ".join(unk_sk)))
        if not non_empty_str(state_obj.get("doc_slug")) or state_obj.get("doc_slug") != contract_slug:
            errors.append("%s: doc_slug (%r) != contract doc_slug (%r)" % (gname, state_obj.get("doc_slug"), contract_slug))
        if not in_set(state_obj.get("isolation_mode"), VALID_ISOLATION_MODES):
            errors.append("%s: invalid or missing isolation_mode %r" % (gname, state_obj.get("isolation_mode")))
        if "design_path" in state_obj and state_obj["design_path"] is not None:
            if not non_empty_str(state_obj["design_path"]) or "\x00" in state_obj["design_path"]:
                errors.append("%s: design_path must be a non-empty string without NUL bytes" % gname)

        raw_gates = state_obj.get("gates", [])
        if not isinstance(raw_gates, list):
            errors.append("%s: gates must be a list" % gname)
        else:
            seen_nonces = set()
            for g in raw_gates:
                if not isinstance(g, dict):
                    errors.append("%s: gate entry must be a JSON object" % gname)
                    continue
                gtype = g.get("gate")
                if not in_set(gtype, GATE_ALLOWED_KEYS):
                    errors.append("%s: unknown or disallowed gate type %r" % (gname, gtype))
                    continue
                unk_g = sorted(set(g.keys()) - GATE_ALLOWED_KEYS[gtype])
                if unk_g:
                    errors.append("%s: gate %r contains disallowed keys: %s" % (gname, gtype, ", ".join(unk_g)))
                if "timestamp_utc" in g and parse_iso_utc(g.get("timestamp_utc")) is None:
                    errors.append("%s: gate %r requires valid ISO-8601 UTC timestamp_utc (got %r)" % (gname, gtype, g.get("timestamp_utc")))
                if gtype in {"skip_falsification_waiver", "pipeline_resume"}:
                    nonce = g.get("nonce")
                    if non_empty_str(nonce):
                        nk = (contract_slug, gtype, nonce)
                        if nk in seen_nonces:
                            errors.append("%s: REPLAY_NONCE_REUSED for (%s, %s, %s)" % (gname, contract_slug, gtype, nonce))
                        seen_nonces.add(nk)
                gates.append(g)
        break
    return state_obj, state_name, gates


def _validate_gate_semantics(gates, state_obj, state_name, chash, errors):
    """Validate gate field types, hash transition chain, epochs, track escalations, and round extensions."""
    hash_events = []  # list of (event_epoch, after_round, prior_hash, new_hash, gate_dict)
    backed_epochs = {1}
    expected_next_epoch = 2
    cur_ev_epoch = 1

    round_extensions = []
    track_escalations = []

    for g in gates:
        gtype = g.get("gate")
        if gtype == "human_contract_confirmation":
            if not (
                is_strict_int(g.get("after_round"))
                and g["after_round"] >= 0
                and is_sha256(g.get("prior_hash"))
                and is_sha256(g.get("new_hash"))
                and non_empty_str(g.get("approved_by"))
                and non_empty_str(g.get("reason"))
                and parse_iso_utc(g.get("timestamp_utc")) is not None
            ):
                errors.append("Malformed human_contract_confirmation gate entry")
            elif g["prior_hash"] == g["new_hash"]:
                errors.append("human_contract_confirmation: no-op hash transition (prior_hash == new_hash) is forbidden")
            else:
                hash_events.append((cur_ev_epoch, g["after_round"], g["prior_hash"], g["new_hash"], g))

        elif gtype == "human_contract_revision":
            ep = g.get("epoch")
            if not (
                is_strict_int(ep)
                and ep >= 2
                and is_strict_int(g.get("after_round"))
                and g["after_round"] >= 0
                and is_sha256(g.get("prior_hash"))
                and is_sha256(g.get("new_hash"))
                and non_empty_str(g.get("approved_by"))
                and non_empty_str(g.get("reason"))
                and parse_iso_utc(g.get("timestamp_utc")) is not None
            ):
                errors.append("Malformed human_contract_revision gate entry (requires epoch >= 2, after_round, hashes, approved_by, reason, timestamp_utc)")
            elif g["prior_hash"] == g["new_hash"]:
                errors.append("human_contract_revision: no-op hash transition (prior_hash == new_hash) is forbidden")
            elif ep != expected_next_epoch:
                errors.append(
                    "UNBACKED_CONTRACT_EPOCH: human_contract_revision epoch must increment strictly by +1 (expected %d, got %d)"
                    % (expected_next_epoch, ep)
                )
            else:
                hash_events.append((cur_ev_epoch, g["after_round"], g["prior_hash"], g["new_hash"], g))
                backed_epochs.add(ep)
                cur_ev_epoch = ep
                expected_next_epoch = ep + 1

        elif gtype == "human_track_confirmation":
            if not (
                non_empty_str(g.get("approved_by"))
                and in_set(g.get("declared_track"), VALID_TRACKS)
                and in_set(g.get("declared_threat"), VALID_THREAT_MODELS)
                and is_sha256(g.get("contract_hash"))
                and non_empty_str(g.get("reason"))
                and parse_iso_utc(g.get("timestamp_utc")) is not None
            ):
                errors.append("Malformed human_track_confirmation gate entry")

        elif gtype == "human_round_extension":
            ep = g.get("epoch")
            ar = g.get("after_round")
            nmr = g.get("new_max_rounds")
            ond = g.get("override_non_decreasing_r3")
            if not (
                is_strict_int(ep)
                and ep >= 1
                and is_strict_int(ar)
                and ar >= 1
                and is_strict_int(nmr)
                and isinstance(ond, bool)
                and non_empty_str(g.get("approved_by"))
                and non_empty_str(g.get("reason"))
                and parse_iso_utc(g.get("timestamp_utc")) is not None
            ):
                errors.append("Malformed human_round_extension gate entry")
            elif not (1 <= nmr <= GLOBAL_HARD_CAP_ROUNDS):
                errors.append(
                    "GLOBAL_HARD_CAP_EXCEEDED: human_round_extension new_max_rounds (%d) exceeds unconditional Global Hard Cap %d"
                    % (nmr, GLOBAL_HARD_CAP_ROUNDS)
                )
            elif nmr <= ar:
                errors.append(
                    "Malformed human_round_extension: new_max_rounds (%d) must exceed after_round (%d)"
                    % (nmr, ar)
                )
            else:
                round_extensions.append(g)

        elif gtype == "track_escalation":
            ep = g.get("epoch")
            rnd = g.get("round")
            ft = g.get("from_track")
            tt = g.get("to_track")
            if not (
                is_strict_int(ep)
                and ep >= 1
                and is_strict_int(rnd)
                and rnd >= 1
                and in_set(ft, VALID_TRACKS)
                and in_set(tt, VALID_TRACKS)
                and non_empty_str(g.get("trigger_reason"))
                and parse_iso_utc(g.get("timestamp_utc")) is not None
            ):
                errors.append("Malformed track_escalation gate entry")
            elif TRACK_RANK[tt] <= TRACK_RANK[ft]:
                errors.append(
                    "TRACK_FLOOR_VIOLATION: track_escalation must be strictly upward (%s -> %s forbidden)"
                    % (ft, tt)
                )
            else:
                track_escalations.append(g)

        elif gtype == "stage2_sealed":
            if not (
                non_empty_str(g.get("stage"))
                and is_strict_int(g.get("epoch"))
                and g["epoch"] >= 1
                and non_empty_str(g.get("session_id"))
                and is_sha256(g.get("design_sha256"))
                and parse_iso_utc(g.get("timestamp_utc")) is not None
            ):
                errors.append("Malformed stage2_sealed gate entry")

        elif gtype == "skip_falsification_waiver":
            if not (
                is_strict_int(g.get("epoch"))
                and g["epoch"] >= 1
                and is_strict_int(g.get("round"))
                and g["round"] >= 0
                and is_sha256(g.get("contract_hash"))
                and non_empty_str(g.get("nonce"))
                and non_empty_str(g.get("approved_by"))
                and non_empty_str(g.get("reason"))
                and parse_iso_utc(g.get("timestamp_utc")) is not None
            ):
                errors.append(
                    "Malformed skip_falsification_waiver gate (requires epoch, round, contract_hash, nonce, approved_by, reason, timestamp_utc)"
                )

        elif gtype == "pipeline_resume":
            if not (
                is_strict_int(g.get("epoch"))
                and g["epoch"] >= 1
                and is_strict_int(g.get("round"))
                and g["round"] >= 1
                and non_empty_str(g.get("halt_id"))
                and is_sha256(g.get("prior_verdict_sha256"))
                and is_sha256(g.get("contract_hash"))
                and non_empty_str(g.get("nonce"))
                and non_empty_str(g.get("approved_by"))
                and non_empty_str(g.get("reason"))
                and parse_iso_utc(g.get("timestamp_utc")) is not None
            ):
                errors.append(
                    "Malformed pipeline_resume gate (requires epoch, round, halt_id, prior_verdict_sha256, contract_hash, nonce, approved_by, reason, timestamp_utc)"
                )

    # Validate contiguous hash transition chain
    if hash_events:
        for i in range(1, len(hash_events)):
            if hash_events[i][2] != hash_events[i - 1][3]:
                errors.append("Contract hash transition chain broken between human_contract gates")
            if (hash_events[i][0], hash_events[i][1]) < (hash_events[i - 1][0], hash_events[i - 1][1]):
                errors.append("Contract hash transition (epoch, after_round) not monotonic")
        if hash_events[-1][3] != chash:
            errors.append("Contract revision final new_hash != current CONTRACT_NORMALIZED.json hash")

    current_epoch = max(backed_epochs)
    if state_obj is not None:
        ce = state_obj.get("contract_epoch")
        if is_strict_int(ce) and ce != current_epoch:
            errors.append(
                "UNBACKED_CONTRACT_EPOCH: %s contract_epoch (%d) != backed epoch count (%d)"
                % (state_name, ce, current_epoch)
            )
        sealed = state_obj.get("sealed_contract_hash")
        expected_initial = expected_hash_for_epoch_round(
            1, 0, chash, [(e, r, ph, nh) for e, r, ph, nh, _ in hash_events]
        )
        if not is_sha256(sealed):
            errors.append("%s: missing or invalid sealed_contract_hash" % state_name)
        elif sealed != expected_initial:
            errors.append(
                "%s: contract_drift (sealed_contract_hash %s != initial sealed hash %s)"
                % (state_name, sealed, expected_initial)
            )

    return hash_events, backed_epochs, current_epoch, round_extensions, track_escalations


def validate_ledger(ledger, epoch, rnum, label, expected_hash, contract_slug, errors):
    if not isinstance(ledger, dict):
        errors.append("%s: ledger must be a JSON object" % label)
        return {}
    if ledger.get("schema_version") != cp.LEDGER_SCHEMA_VERSION:
        errors.append("%s: schema_version must be %r (got %r)" % (label, cp.LEDGER_SCHEMA_VERSION, ledger.get("schema_version")))
    bad_keys = sorted(FORBIDDEN_LEDGER_KEYS & set(ledger.keys()))
    if bad_keys:
        errors.append("%s: contains forbidden mutable keys: %s" % (label, ", ".join(bad_keys)))
    unk_keys = sorted(set(ledger.keys()) - LEDGER_ALLOWED_KEYS - FORBIDDEN_LEDGER_KEYS)
    if unk_keys:
        errors.append("%s: contains unknown keys: %s" % (label, ", ".join(unk_keys)))

    le = ledger.get("epoch")
    if not is_strict_int(le) or le != epoch:
        errors.append("%s: ledger epoch field (%r) must be strict integer matching epoch %d" % (label, le, epoch))
    lr = ledger.get("round")
    if not is_strict_int(lr) or lr != rnum:
        errors.append("%s: ledger round field (%r) must be strict integer matching round %d" % (label, lr, rnum))
    if not non_empty_str(ledger.get("doc_slug")) or ledger.get("doc_slug") != contract_slug:
        errors.append("%s: doc_slug (%r) != contract doc_slug (%r)" % (label, ledger.get("doc_slug"), contract_slug))
    if ledger.get("contract_hash") != expected_hash:
        errors.append("%s: contract_drift (ledger contract_hash != expected %s)" % (label, expected_hash))

    mech_ids = ledger.get("mechanism_ids")
    if not isinstance(mech_ids, list) or not all(non_empty_str(m) for m in mech_ids):
        errors.append("%s: mechanism_ids must be a list of non-empty strings" % label)
        mech_set = set()
    else:
        if len(set(mech_ids)) != len(mech_ids):
            errors.append("%s: duplicate entries in mechanism_ids" % label)
        canon_mechs = [canonical_id(m) for m in mech_ids]
        if len(set(canon_mechs)) != len(canon_mechs):
            errors.append("%s: colliding canonical mechanism_ids entries (case/whitespace/Cf variants)" % label)
        mech_set = set(mech_ids)

    cdec = ledger.get("collapsible_decisions")
    if not isinstance(cdec, list) or not all(non_empty_str(d) for d in cdec):
        errors.append("%s: collapsible_decisions must be a list of non-empty strings" % label)
    elif len(set(cdec)) != len(cdec):
        errors.append("%s: duplicate entries in collapsible_decisions" % label)

    if "open_human_decisions" in ledger:
        ohd = ledger["open_human_decisions"]
        if not isinstance(ohd, list) or not all(non_empty_str(d) or isinstance(d, dict) for d in ohd):
            errors.append("%s: open_human_decisions must be a list of non-empty strings or objects" % label)

    sj = ledger.get("skip_justification")
    if sj is not None and not non_empty_str(sj):
        errors.append("%s: skip_justification must be null or a non-empty string" % label)

    assumptions = ledger.get("assumptions")
    if not isinstance(assumptions, list):
        errors.append("%s: assumptions must be a list" % label)
        return {}

    assumptions_by_id = {}
    for a in assumptions:
        if not isinstance(a, dict):
            errors.append("%s: assumption entry must be a JSON object" % label)
            continue
        unk_a = sorted(set(a.keys()) - ASSUMPTION_ALLOWED_KEYS)
        if unk_a:
            errors.append("%s: assumption contains unknown keys: %s" % (label, ", ".join(unk_a)))
        aid = a.get("id")
        if not non_empty_str(aid) or aid in assumptions_by_id:
            errors.append("%s: missing or duplicate assumption id %r" % (label, aid))
            continue
        assumptions_by_id[aid] = a
        mid = a.get("mechanism_id")
        if not non_empty_str(mid) or mid not in mech_set:
            errors.append("%s: assumption %s references mechanism_id %r not in ledger.mechanism_ids" % (label, aid, mid))
        if not non_empty_str(a.get("claim")):
            errors.append("%s: assumption %s requires non-empty claim" % (label, aid))
        if not non_empty_str(a.get("locus")):
            errors.append("%s: assumption %s requires non-empty locus" % (label, aid))
        if not in_set(a.get("severity"), VALID_SEVERITIES):
            errors.append("%s: invalid severity on %s: %r" % (label, aid, a.get("severity")))
        if not in_set(a.get("probeability"), VALID_PROBEABILITIES):
            errors.append("%s: invalid probeability on %s: %r" % (label, aid, a.get("probeability")))
        if not in_set(a.get("cost_class"), VALID_COST_CLASSES):
            errors.append("%s: invalid cost_class on %s: %r" % (label, aid, a.get("cost_class")))
        surf = a.get("surface")
        if not in_set(surf, VALID_SURFACES):
            errors.append("%s: INVALID_SURFACE on %s: %r (must be in 9-value VALID_SURFACES)" % (label, aid, surf))
        if not isinstance(a.get("finite_domain"), bool):
            errors.append("%s: assumption %s requires boolean finite_domain" % (label, aid))
        if a.get("probeability") == "policy_only" and surf != "policy_only":
            errors.append("%s: assumption %s with probeability='policy_only' must declare surface='policy_only' (got %r)" % (label, aid, surf))
        if "skip_justification" in a and a["skip_justification"] is not None and not non_empty_str(a["skip_justification"]):
            errors.append("%s: assumption %s skip_justification must be null or non-empty string" % (label, aid))
        if "non_h_surface_justification" in a and a["non_h_surface_justification"] is not None and not non_empty_str(a["non_h_surface_justification"]):
            errors.append("%s: assumption %s non_h_surface_justification must be null or non-empty string" % (label, aid))
        if surf in cp.NON_H_CONDITIONAL_SURFACES:
            text_blob = "%s %s" % (a.get("claim", ""), a.get("locus", ""))
            if cp.NON_H_CONDITIONAL_DOMAIN_RE.search(text_blob) and not non_empty_str(a.get("non_h_surface_justification")):
                errors.append(
                    "%s: MISSING_NON_H_SURFACE_JUSTIFICATION on %s: surface '%s' touches conditional H domain without non_h_surface_justification"
                    % (label, aid, surf)
                )

    djs = ledger.get("downgrade_justifications")
    if djs is not None:
        if not isinstance(djs, list):
            errors.append("%s: downgrade_justifications must be a list" % label)
        else:
            for dj in djs:
                if not isinstance(dj, dict):
                    errors.append("%s: downgrade_justifications entry must be an object" % label)
                    continue
                if set(dj.keys()) != {"assumption_id", "field", "evidence_witness_id", "reason"}:
                    errors.append("%s: downgrade_justifications entry keys must be {assumption_id, field, evidence_witness_id, reason}" % label)
                elif (
                    not non_empty_str(dj.get("assumption_id"))
                    or not in_set(dj.get("field"), {"severity", "probeability", "finite_domain", "deleted"})
                    or not non_empty_str(dj.get("evidence_witness_id"))
                    or not non_empty_str(dj.get("reason"))
                ):
                    errors.append("%s: malformed downgrade_justifications entry %r" % (label, dj))
    return assumptions_by_id


def assumption_fingerprint(a):
    return (
        a.get("mechanism_id"),
        a.get("claim"),
        a.get("locus"),
        a.get("surface"),
        a.get("severity"),
        a.get("probeability"),
        a.get("cost_class"),
        a.get("finite_domain"),
    )


def probe_admissible_for_certification(etag, finite_dom):
    if in_set(etag, {"real_measurement", "replay_simulation"}):
        return True
    if etag == "bounded_search" and finite_dom is True:
        return True
    return False


def _canonical_ledger_label(epoch, rnum):
    return "LEDGER_R%d" % rnum if epoch == 1 else "LEDGER_E%d_R%d" % (epoch, rnum)


def _compute_override_route(
    current_epoch,
    current_round,
    verdict,
    halt_reason,
    round_extensions,
):
    """Strict 4-clause override_route emission guard.

    Emits 'stage2' ONLY if all four clauses hold:
      1. extension.epoch == current_epoch and extension.after_round == current_round
      2. current_round + 1 <= extension.new_max_rounds <= 3
      3. verdict is recoverable round-progression stop:
         - ROUTE_STAGE2_REVISION (non-decreasing rigorous plateau, override_non_decreasing_r3 == True), OR
         - TERMINAL_HALT_ESCALATE with halt_reason in {'track_round_cap_reached', 'non_decreasing_blocking_plateau'}
           (non_decreasing_blocking_plateau also requires override_non_decreasing_r3 == True)
      4. Never emits on budget_cap / BOUNDED_STOP, contract_contradiction, contract_drift,
         non_thrash_triggered, single_context_cap, unconfirmed_contract, env_blocked, or schema errors.
    """
    if not current_round or current_round >= GLOBAL_HARD_CAP_ROUNDS:
        return None
    for ext in round_extensions:
        if ext.get("epoch") != current_epoch or ext.get("after_round") != current_round:
            continue
        nmr = ext.get("new_max_rounds")
        if not (is_strict_int(nmr) and (current_round + 1) <= nmr <= GLOBAL_HARD_CAP_ROUNDS):
            continue
        if verdict == "ROUTE_STAGE2_REVISION" and ext.get("override_non_decreasing_r3") is True:
            return "stage2"
        if verdict == "TERMINAL_HALT_ESCALATE":
            if halt_reason == "track_round_cap_reached":
                return "stage2"
            if halt_reason == "non_decreasing_blocking_plateau" and ext.get("override_non_decreasing_r3") is True:
                return "stage2"
    return None


def _write_json_atomic(out_path, payload):
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.parent / (".%s.tmp.%d" % (p.name, os.getpid()))
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(str(tmp), str(p))


def triage_run(run_dir, ledger_path=None, design_path=None, binding_path=None, write_triage=None):
    """Pre-Stage-3 triage: validate contract/binding parity, Option-E1 confirmation, and track/tier."""
    run_path = Path(run_dir)
    errors = []
    warnings = []
    if not run_path.is_dir():
        return ["Run directory does not exist or is not a directory: %s" % run_dir], warnings, {}

    contract_file = run_path / "CONTRACT_NORMALIZED.json"
    if not (contract_file.exists() or contract_file.is_symlink()):
        return ["Missing CONTRACT_NORMALIZED.json"], warnings, {}
    try:
        contract_obj = strict_json_loads(
            read_regular_text(contract_file, "CONTRACT_NORMALIZED.json", confine_root=run_path),
            "CONTRACT_NORMALIZED.json",
        )
        chash = canonical_contract_hash(contract_obj)
    except ValueError as exc:
        return [str(exc)], warnings, {}

    contract_slug = contract_obj["doc_slug"]
    _load_binding_if_given(binding_path, contract_obj, errors)
    state_obj, _state_name, gates = _load_and_validate_state(run_path, contract_slug, errors)
    hash_events, backed_epochs, current_epoch, _exts, track_escalations = _validate_gate_semantics(
        gates, state_obj, _state_name or "STATE.json", chash, errors
    )

    eval_dir = run_path / "eval"
    ledgers_by_er, _ = cp.scan_eval_guard(
        eval_dir, run_path, current_epoch, backed_epochs, GLOBAL_HARD_CAP_ROUNDS, errors
    )

    ledgers = {}
    for (ep, rnum), p in sorted(ledgers_by_er.items()):
        try:
            obj = strict_json_loads(read_regular_text(p, p.name, confine_root=run_path), p.name)
            if isinstance(obj, dict):
                ledgers[(ep, rnum)] = obj
            else:
                errors.append("%s: ledger root must be a JSON object" % p.name)
        except ValueError as exc:
            errors.append(str(exc))

    if ledger_path:
        try:
            obj = strict_json_loads(read_regular_text(ledger_path, str(ledger_path)), str(ledger_path))
            if isinstance(obj, dict):
                ep = obj.get("epoch", current_epoch)
                rn = obj.get("round", 1)
                if is_strict_int(ep) and ep >= 1 and is_strict_int(rn) and rn >= 1:
                    ledgers[(ep, rn)] = obj
                else:
                    errors.append("%s: ledger requires positive integer epoch and round" % ledger_path)
            else:
                errors.append("%s: ledger root must be a JSON object" % ledger_path)
        except ValueError as exc:
            errors.append(str(exc))
    elif not ledgers and design_path:
        try:
            text = read_regular_text(design_path, str(design_path))
            obj = extract_embedded_ledger(text, Path(design_path).name, errors)
            if isinstance(obj, dict):
                ep = obj.get("epoch", current_epoch)
                rn = obj.get("round", 1)
                if is_strict_int(ep) and ep >= 1 and is_strict_int(rn) and rn >= 1:
                    ledgers[(ep, rn)] = obj
        except ValueError as exc:
            errors.append(str(exc))

    if not ledgers:
        errors.append("No design-ledger/2 found for triage")
        return errors, warnings, {}

    he_tuples = [(e, r, ph, nh) for e, r, ph, nh, _ in hash_events]
    eff_track = contract_obj["risk_track"]
    eff_threat = contract_obj["threat_model"]
    eff_tier = "skip"
    all_token_hits = []
    all_reasons = []

    for (ep, rnum) in sorted(ledgers):
        exp_h = expected_hash_for_epoch_round(ep, rnum, chash, he_tuples)
        validate_ledger(ledgers[(ep, rnum)], ep, rnum, _canonical_ledger_label(ep, rnum), exp_h, contract_slug, errors)
        res = cp.resolve_round_policy(contract_obj, ledgers[(ep, rnum)], prev_track=eff_track, prev_threat=eff_threat)
        eff_track = res["effective_track"]
        eff_threat = res["effective_threat"]
        if TIER_RANK[res["effective_tier"]] > TIER_RANK[eff_tier]:
            eff_tier = res["effective_tier"]
        all_token_hits.extend(t for t in res["token_hits"] if t not in all_token_hits)
        all_reasons.extend(res["reasons"])

    for g in track_escalations:
        if TRACK_RANK[g["to_track"]] > TRACK_RANK[eff_track]:
            eff_track = g["to_track"]
    for g in gates:
        if g.get("gate") == "skip_override" and in_set(g.get("override_tier"), {"micro", "full"}):
            if TIER_RANK[g["override_tier"]] > TIER_RANK[eff_tier]:
                eff_tier = g["override_tier"]

    # Option-E1 hard gate below rigorous
    if contract_obj["risk_track"] != "rigorous" or eff_track != "rigorous":
        if contract_obj["contract_source"] != "human_confirmed" or not cp.has_matching_track_confirmation(gates, contract_obj, chash):
            errors.append(
                "SUBRIGOROUS_TRACK_UNCONFIRMED: risk_track=%r (effective=%r) requires contract_source='human_confirmed' and matching recorded human_track_confirmation gate"
                % (contract_obj["risk_track"], eff_track)
            )

    profile = contract_obj["track_profiles_sealed"][eff_track]
    triage_out = {
        "schema_version": "stage2-triage/2",
        "doc_slug": contract_slug,
        "contract_hash": chash,
        "contract_epoch": current_epoch,
        "declared_track": contract_obj["risk_track"],
        "effective_track": eff_track,
        "declared_threat": contract_obj["threat_model"],
        "effective_threat": eff_threat,
        "effective_tier": eff_tier,
        "effective_max_rounds": profile["max_rounds"],
        "polish_mode": profile["polish_mode"],
        "token_hits": all_token_hits,
        "reasons": all_reasons,
        "ok": not errors,
        "errors": errors,
    }
    if write_triage:
        _write_json_atomic(write_triage, triage_out)
    return errors, warnings, triage_out


def check_run(
    run_dir,
    ledger_path=None,
    design_path=None,
    max_rounds_override=None,
    binding_path=None,
    write_verdict=None,
):
    run_path = Path(run_dir)
    errors = []
    warnings = []

    if not run_path.is_dir():
        return ["Run directory does not exist or is not a directory: %s" % run_dir], warnings, {}
    if max_rounds_override is not None and (
        not is_strict_int(max_rounds_override)
        or max_rounds_override < 1
        or max_rounds_override > GLOBAL_HARD_CAP_ROUNDS
    ):
        return [
            "--max-rounds must be a strict integer in 1..%d (got %r)"
            % (GLOBAL_HARD_CAP_ROUNDS, max_rounds_override)
        ], warnings, {}

    contract_file = run_path / "CONTRACT_NORMALIZED.json"
    if not (contract_file.exists() or contract_file.is_symlink()):
        return ["Missing CONTRACT_NORMALIZED.json"], warnings, {}
    try:
        contract_raw = read_regular_text(contract_file, "CONTRACT_NORMALIZED.json", confine_root=run_path)
        contract_obj = strict_json_loads(contract_raw, "CONTRACT_NORMALIZED.json")
        chash = canonical_contract_hash(contract_obj)
    except ValueError as exc:
        return [str(exc)], warnings, {}

    contract_source = contract_obj["contract_source"]
    contract_slug = contract_obj["doc_slug"]
    declared_track = contract_obj["risk_track"]
    declared_threat = contract_obj["threat_model"]
    track_profiles_sealed = contract_obj["track_profiles_sealed"]
    contract_baseline_ids = {
        norm_text(b["id"]) for b in contract_obj["baselines"] if isinstance(b, dict) and non_empty_str(b.get("id"))
    }

    b_obj = _load_binding_if_given(binding_path, contract_obj, errors)
    if b_obj is not None and max_rounds_override is None:
        pc_b = b_obj.get("probe_constraints")
        if isinstance(pc_b, dict) and is_strict_int(pc_b.get("max_rounds")):
            max_rounds_override = pc_b["max_rounds"]

    state_obj, state_name, gates = _load_and_validate_state(run_path, contract_slug, errors)
    hash_events, backed_epochs, current_epoch, round_extensions, track_escalations = _validate_gate_semantics(
        gates, state_obj, state_name or "STATE.json", chash, errors
    )
    he_tuples = [(e, r, ph, nh) for e, r, ph, nh, _ in hash_events]

    # Resolve design_path
    design_confine_root = None
    if design_path is None:
        if isinstance(state_obj, dict) and non_empty_str(state_obj.get("design_path")) and "\x00" not in state_obj["design_path"]:
            dp = Path(state_obj["design_path"])
            if not dp.is_absolute():
                dp = run_path / dp
            design_path = str(dp)
        else:
            candidate_doc = run_path / "STAGE2_DESIGN.md"
            if candidate_doc.exists() or candidate_doc.is_symlink():
                design_path = str(candidate_doc)
                design_confine_root = run_path

    # Require stage2_sealed in pipeline-state/2 whenever Stage 2 produced a spec/ledger
    stage2_sealed_gates = [g for g in gates if g.get("gate") == "stage2_sealed"]
    if state_name == "STATE.json" and not any(g.get("gate") == "stage2_non_spec_exit" for g in gates):
        if not stage2_sealed_gates:
            errors.append("STAGE2_SEALED_MISSING: pipeline-state/2 requires a stage2_sealed gate")

    # Bounded epoch-aware eval/ guard (uses GLOBAL_HARD_CAP_ROUNDS=3; round-cap enforced per epoch below)
    eval_dir = run_path / "eval"
    ledgers_by_er, witnesses_by_er = cp.scan_eval_guard(
        eval_dir,
        run_path,
        current_epoch,
        backed_epochs,
        GLOBAL_HARD_CAP_ROUNDS if max_rounds_override is None else min(GLOBAL_HARD_CAP_ROUNDS, max_rounds_override),
        errors,
    )

    ledgers = {}
    for (ep, rnum), p in sorted(ledgers_by_er.items()):
        try:
            raw = read_regular_text(p, p.name, confine_root=run_path)
            obj = strict_json_loads(raw, p.name)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if not isinstance(obj, dict):
            errors.append("%s: ledger root must be a JSON object" % p.name)
            continue
        ledgers[(ep, rnum)] = obj

    if ledger_path:
        try:
            obj = strict_json_loads(read_regular_text(ledger_path, str(ledger_path)), str(ledger_path))
            if isinstance(obj, dict):
                ep = obj.get("epoch", current_epoch)
                rn = obj.get("round", 1)
                if is_strict_int(ep) and ep >= 1 and is_strict_int(rn) and rn >= 1:
                    ledgers[(ep, rn)] = obj
                else:
                    errors.append("%s: ledger requires positive integer epoch and round" % ledger_path)
            else:
                errors.append("%s: ledger root must be a JSON object" % ledger_path)
        except ValueError as exc:
            errors.append(str(exc))
    elif not ledgers and design_path:
        try:
            text = read_regular_text(design_path, str(design_path), confine_root=design_confine_root)
            obj = extract_embedded_ledger(text, Path(design_path).name, errors)
            if isinstance(obj, dict):
                ep = obj.get("epoch", current_epoch)
                rn = obj.get("round", 1)
                if is_strict_int(ep) and ep >= 1 and is_strict_int(rn) and rn >= 1:
                    ledgers[(ep, rn)] = obj
        except ValueError as exc:
            errors.append(str(exc))

    if not ledgers:
        return errors + ["No design-ledger/2 found (expected eval/LEDGER_R<r>.json or embedded design-ledger:v2)"], warnings, {}

    raw_witnesses = [((ep, rnum), witnesses_by_er[(ep, rnum)]) for (ep, rnum) in sorted(witnesses_by_er)]

    # Validate revisions after_round against completed witnesses in that epoch
    witness_count_by_epoch = {}
    for (ep, _rnum), _p in raw_witnesses:
        witness_count_by_epoch[ep] = witness_count_by_epoch.get(ep, 0) + 1
    for ev_ep, ev_ar, _ph, _nh, g in hash_events:
        if ev_ar > witness_count_by_epoch.get(ev_ep, 0):
            errors.append(
                "%s: after_round (%d) exceeds completed witness count (%d) in epoch %d"
                % (g.get("gate"), ev_ar, witness_count_by_epoch.get(ev_ep, 0), ev_ep)
            )

    # Multi-round epochs require per-round immutable ledgers
    for ep, cnt in witness_count_by_epoch.items():
        if cnt >= 2:
            for r in range(1, cnt + 1):
                if (ep, r) not in ledgers:
                    errors.append("Missing immutable per-round ledger %s.json required for cross-round diff" % _canonical_ledger_label(ep, r))

    # Validate ledgers and compute monotonic effective_track, effective_threat, effective_tier
    ledgers_assumptions = {}
    eff_track = declared_track
    eff_threat = declared_threat
    eff_tier = "skip"

    for (ep, rnum) in sorted(ledgers):
        exp_h = expected_hash_for_epoch_round(ep, rnum, chash, he_tuples)
        ledgers_assumptions[(ep, rnum)] = validate_ledger(
            ledgers[(ep, rnum)], ep, rnum, _canonical_ledger_label(ep, rnum), exp_h, contract_slug, errors
        )
        pol = cp.resolve_round_policy(contract_obj, ledgers[(ep, rnum)], prev_track=eff_track, prev_threat=eff_threat)
        eff_track = pol["effective_track"]
        eff_threat = pol["effective_threat"]
        if TIER_RANK[pol["effective_tier"]] > TIER_RANK[eff_tier]:
            eff_tier = pol["effective_tier"]

    for g in track_escalations:
        if TRACK_RANK[g["to_track"]] > TRACK_RANK[eff_track]:
            eff_track = g["to_track"]
    for g in gates:
        if g.get("gate") == "skip_override":
            target = g.get("override_tier")
            if not in_set(target, {"micro", "full"}) or not non_empty_str(g.get("reviewer")) or not non_empty_str(g.get("reason")):
                errors.append("Malformed skip_override gate entry: %r" % (g,))
            elif TIER_RANK[target] > TIER_RANK[eff_tier]:
                eff_tier = target

    # Option-E1 hard gate below rigorous
    if declared_track != "rigorous" or eff_track != "rigorous":
        if contract_source != "human_confirmed" or not cp.has_matching_track_confirmation(gates, contract_obj, chash):
            errors.append(
                "SUBRIGOROUS_TRACK_UNCONFIRMED: risk_track=%r (effective=%r) requires contract_source='human_confirmed' and matching recorded human_track_confirmation gate"
                % (declared_track, eff_track)
            )

    active_profile = track_profiles_sealed[eff_track]
    track_base_cap = active_profile["max_rounds"]
    polish_mode = active_profile["polish_mode"]

    latest_ledger_key = max(ledgers)
    latest_ledger = ledgers[latest_ledger_key]
    latest_assumptions = ledgers_assumptions.get(latest_ledger_key, {})

    # Validate skip_spot_check gates strictly
    spot_checks = [g for g in gates if g.get("gate") == "skip_spot_check"]
    valid_clean_spot = False
    has_override = any(g.get("gate") == "skip_override" for g in gates)
    last_dirty_spot_idx = -1
    last_override_idx = -1
    for gi, g in enumerate(gates):
        if g.get("gate") == "skip_spot_check" and g.get("live_surfaces_found") is True:
            last_dirty_spot_idx = gi
        if g.get("gate") == "skip_override":
            last_override_idx = gi

    for sc in spot_checks:
        if not (
            non_empty_str(sc.get("reviewer"))
            and parse_iso_utc(sc.get("timestamp_utc")) is not None
            and isinstance(sc.get("live_surfaces_found"), bool)
        ):
            errors.append("Malformed skip_spot_check gate entry: %r" % (sc,))
        elif sc["live_surfaces_found"] is True:
            if not has_override or last_override_idx < last_dirty_spot_idx:
                errors.append("skip_spot_check recorded live_surfaces_found=true without a subsequent skip_override escalation gate")
        elif sc["live_surfaces_found"] is False:
            if eff_tier != "skip":
                errors.append(
                    "skip_spot_check(live_surfaces_found=false) rejected on runnable tier '%s' (cannot bypass Stage 3 without human skip_falsification_waiver)"
                    % eff_tier
                )
            else:
                valid_clean_spot = True

    has_skip_waiver = any(
        g.get("gate") == "skip_falsification_waiver"
        and is_strict_int(g.get("epoch"))
        and g.get("epoch") == current_epoch
        and g.get("contract_hash") == chash
        and non_empty_str(g.get("nonce"))
        and non_empty_str(g.get("approved_by"))
        and non_empty_str(g.get("reason"))
        and parse_iso_utc(g.get("timestamp_utc")) is not None
        for g in gates
    )

    if eff_tier != "skip" and not raw_witnesses and not has_skip_waiver:
        errors.append("Runnable tier '%s' has 0 witness rounds and no human skip_falsification_waiver" % eff_tier)

    if eff_tier == "skip":
        for aid, a in latest_assumptions.items():
            if a.get("surface") != "policy_only" and not non_empty_str(a.get("skip_justification")):
                errors.append(
                    "%s: skip-tier assumption %s declares live surface '%s' without per-assumption skip_justification"
                    % (_canonical_ledger_label(*latest_ledger_key), aid, a.get("surface"))
                )
        if not valid_clean_spot and not has_skip_waiver:
            errors.append("skip tier requires valid skip_spot_check (live_surfaces_found=false) or skip_falsification_waiver")
        if design_path:
            try:
                doc_text = strip_fenced_blocks(read_regular_text(design_path, str(design_path), confine_root=design_confine_root))
                if ADVISORY_SURFACE_RE.search(doc_text) and not non_empty_str(latest_ledger.get("skip_justification")):
                    warnings.append("Advisory Live-Surface Audit: spec cites runtime surface terms without skip_justification; coordinator spot-check required")
            except ValueError as exc:
                errors.append(str(exc))
        if raw_witnesses:
            errors.append("skip tier must have 0 witness rounds (found %d)" % len(raw_witnesses))

    design_disk_sha = None
    if design_path is not None:
        try:
            design_disk_sha = "sha256:" + hashlib.sha256(
                read_regular_bytes(design_path, str(design_path), confine_root=design_confine_root)
            ).hexdigest()
        except ValueError as exc:
            errors.append(str(exc))

    eliminated_sets = {}
    elim_raw_names = {}
    elim_witness_meta = {}
    retracted_wids = set()
    global_probe_ids = set()
    primary_evidence_probes = {}
    confirmed_by_er = {}
    collapsed_all = set()
    first_mode = None

    rounds_by_epoch = {}
    latest_counts = {"blocking": 0, "blocking_falsified": 0, "blocking_blocked": 0, "substantive": 0, "minor": 0}
    latest_witness_sha = None
    all_rounds_list = []

    # Group raw_witnesses by epoch so each epoch enforces contiguous rounds 1..3 independently
    by_epoch_files = {}
    for (ep, rnum), rf in raw_witnesses:
        by_epoch_files.setdefault(ep, []).append((rnum, rf))

    for ep in sorted(by_epoch_files):
        ep_files = sorted(by_epoch_files[ep], key=lambda x: x[0])
        ep_rounds = []
        prev_unelim_blocking_sigs = set()
        prev_blocking_falsified_counts = []

        for idx, (rnum, rf) in enumerate(ep_files, 1):
            try:
                w_bytes = read_regular_bytes(rf, rf.name, confine_root=run_path)
                w_raw = w_bytes.decode("utf-8")
                w = strict_json_loads(w_raw, rf.name)
                w_sha = "sha256:" + hashlib.sha256(w_bytes).hexdigest()
            except (ValueError, UnicodeDecodeError) as exc:
                errors.append(str(exc))
                continue
            if not isinstance(w, dict):
                errors.append("%s: witness root must be a JSON object" % rf.name)
                continue
            ep_rounds.append(w)
            all_rounds_list.append((ep, idx, w, w_sha))
            latest_witness_sha = w_sha

            missing_wk = sorted(WITNESS_REQUIRED_KEYS - set(w.keys()))
            if missing_wk:
                errors.append("%s: missing required witness key(s): %s" % (rf.name, ", ".join(missing_wk)))
            extra_wk = sorted(set(w.keys()) - WITNESS_ALLOWED_KEYS)
            if extra_wk:
                errors.append("%s: disallowed witness key(s): %s" % (rf.name, ", ".join(extra_wk)))

            if idx >= 2 and not in_set(ep_rounds[idx - 2].get("verdict"), ROUTING_VERDICTS):
                prev_v = ep_rounds[idx - 2].get("verdict")
                prev_h = ep_rounds[idx - 2].get("halt_reason")
                has_rev_after_prev = any(ev_ep == ep and ev_ar == idx - 1 for ev_ep, ev_ar, _, _, _ in hash_events)
                has_ext_after_prev = _compute_override_route(ep, idx - 1, prev_v, prev_h, round_extensions) == "stage2"
                if not (has_rev_after_prev or has_ext_after_prev):
                    errors.append(
                        "%s: witness round %d appeared after non-routing round %d verdict %r without contract revision or valid human_round_extension"
                        % (rf.name, idx, idx - 1, prev_v)
                    )

            we = w.get("epoch")
            wr = w.get("round")
            if not is_strict_int(we) or we != ep:
                errors.append("%s: expected strict-int epoch %d, got %r" % (rf.name, ep, we))
            if rnum != idx or not is_strict_int(wr) or wr != idx:
                errors.append("%s: expected contiguous strict-int round %d, got filename=%d field=%r" % (rf.name, idx, rnum, wr))
            if w.get("schema_version") != cp.WITNESS_SCHEMA_VERSION:
                errors.append("%s: schema_version must be %r" % (rf.name, cp.WITNESS_SCHEMA_VERSION))

            mode = w.get("mode")
            if not in_set(mode, VALID_MODES):
                errors.append("%s: invalid mode %r" % (rf.name, mode))
            else:
                if first_mode is None:
                    first_mode = mode
                elif mode != first_mode:
                    errors.append("%s: inconsistent mode %r across rounds (earlier round used %r)" % (rf.name, mode, first_mode))
            if mode == "pipeline" and contract_source == "extracted_unconfirmed":
                errors.append("%s: contract_source 'extracted_unconfirmed' is forbidden in pipeline mode" % rf.name)
            if mode == "standalone" and contract_source == "provisional_partial":
                errors.append("%s: contract_source 'provisional_partial' is forbidden in standalone mode" % rf.name)

            iso = w.get("isolation_mode")
            if not in_set(iso, VALID_ISOLATION_MODES):
                errors.append("%s: invalid isolation_mode %r" % (rf.name, iso))
            elif state_obj is not None and in_set(state_obj.get("isolation_mode"), VALID_ISOLATION_MODES) and iso != state_obj["isolation_mode"]:
                errors.append("%s: isolation_mode (%s) != %s isolation_mode (%s)" % (rf.name, iso, state_name, state_obj["isolation_mode"]))

            brefs = w.get("baseline_refs")
            if not isinstance(brefs, list) or len(brefs) == 0 or not all(non_empty_str(b) for b in brefs):
                errors.append("%s: baseline_refs must be a non-empty list of contract baseline IDs" % rf.name)
            else:
                for br in brefs:
                    if norm_text(br) not in contract_baseline_ids:
                        errors.append("%s: baseline_ref %r not declared in CONTRACT_NORMALIZED.json" % (rf.name, br))

            bd = w.get("budget_declared")
            if not isinstance(bd, dict) or set(bd.keys()) != {"max_synthetic_cases", "estimated_cost_usd"}:
                errors.append("%s: budget_declared must be object with exact keys {max_synthetic_cases, estimated_cost_usd}" % rf.name)
            else:
                if not is_strict_int(bd["max_synthetic_cases"]) or bd["max_synthetic_cases"] < 0:
                    errors.append("%s: budget_declared.max_synthetic_cases must be non-negative strict integer" % rf.name)
                if not is_finite_number(bd["estimated_cost_usd"]) or bd["estimated_cost_usd"] < 0:
                    errors.append("%s: budget_declared.estimated_cost_usd must be finite non-negative number" % rf.name)

            if not is_sha256(w.get("design_sha256")):
                errors.append("%s: design_sha256 must match sha256:<64-hex> (got %r)" % (rf.name, w.get("design_sha256")))

            exp_h = expected_hash_for_epoch_round(ep, idx, chash, he_tuples)
            if w.get("contract_hash") != exp_h:
                errors.append("%s: contract_drift (witness contract_hash != expected %s)" % (rf.name, exp_h))

            carried_from = w.get("delta_carried_from_round")
            if carried_from is not None:
                if not (is_strict_int(carried_from) and 1 <= carried_from < idx):
                    errors.append("%s: delta_carried_from_round must be null or strict integer in 1..%d (got %r)" % (rf.name, idx - 1, carried_from))

            if not is_valid_what_was_not_exercised(w.get("what_was_not_exercised")):
                errors.append("%s: what_was_not_exercised must be a non-empty list of descriptive strings (>= 10 visible non-whitespace chars and >= 2 distinct words each)" % rf.name)

            # Validate optional shared_ground_refs
            stale_sg_ids = set()
            valid_sg_ids = set()
            if "shared_ground_refs" in w:
                sg_refs = w["shared_ground_refs"]
                if not isinstance(sg_refs, list):
                    errors.append("%s: shared_ground_refs must be a list" % rf.name)
                else:
                    for sgr in sg_refs:
                        if not isinstance(sgr, dict) or set(sgr.keys()) != SHARED_GROUND_REF_KEYS:
                            errors.append("%s: malformed shared_ground_refs entry (exact keys %s)" % (rf.name, sorted(SHARED_GROUND_REF_KEYS)))
                            continue
                        if not (
                            non_empty_str(sgr.get("substrate_id"))
                            and non_empty_str(sgr.get("fact_id"))
                            and in_set(sgr.get("validation_status"), {"CACHE_VERIFIED", "STALE_ADVISORY"})
                            and is_sha256(sgr.get("validation_sha256"))
                            and parse_iso_utc(sgr.get("validated_utc")) is not None
                        ):
                            errors.append("%s: malformed shared_ground_refs entry %r" % (rf.name, sgr))
                            continue
                        fid = sgr["fact_id"]
                        valid_sg_ids.add(fid)
                        if sgr["validation_status"] == "STALE_ADVISORY":
                            stale_sg_ids.add(fid)

            verdict = w.get("verdict")
            if not in_set(verdict, VERDICTS):
                errors.append("%s: invalid verdict %r" % (rf.name, verdict))
            halt_reason = w.get("halt_reason")
            if verdict == "TERMINAL_HALT_ESCALATE":
                if not in_set(halt_reason, HALT_REASONS):
                    errors.append("%s: TERMINAL_HALT_ESCALATE requires valid halt_reason, got %r" % (rf.name, halt_reason))
            elif halt_reason is not None:
                errors.append("%s: halt_reason must be null when verdict != TERMINAL_HALT_ESCALATE" % rf.name)

            # Compute effective round cap for this epoch (honoring Global Hard Cap <= 3 and human_round_extension)
            eff_cap = 0 if eff_tier == "skip" else track_base_cap
            for ext in round_extensions:
                if ext["epoch"] == ep and ext["after_round"] < idx and ext["new_max_rounds"] > eff_cap:
                    eff_cap = min(GLOBAL_HARD_CAP_ROUNDS, ext["new_max_rounds"])
            if max_rounds_override is not None:
                eff_cap = min(eff_cap, max_rounds_override)
            eff_cap = min(eff_cap, GLOBAL_HARD_CAP_ROUNDS)
            if iso == "degraded_single_context":
                eff_cap = min(eff_cap, 1)

            if idx > eff_cap:
                errors.append(
                    "%s: round %d exceeds cap %d (track=%s, tier=%s, isolation=%s)"
                    % (rf.name, idx, eff_cap, eff_track, eff_tier, iso)
                )
            if idx == eff_cap and in_set(verdict, ROUTING_VERDICTS):
                has_live_ext = any(
                    ext["epoch"] == ep and ext["after_round"] == idx and idx < ext["new_max_rounds"] <= GLOBAL_HARD_CAP_ROUNDS
                    for ext in round_extensions
                )
                if not has_live_ext:
                    errors.append(
                        "%s: round cap %d reached; routing %s forbidden (must TERMINAL_HALT_ESCALATE with track_round_cap_reached or round_cap_reached)"
                        % (rf.name, eff_cap, verdict)
                    )
            if iso == "degraded_single_context" and in_set(verdict, {"CONVERGED", "INLINE_CALIBRATION"}):
                errors.append(
                    "%s: degraded_single_context cannot emit %s (must cap at TERMINAL_HALT_ESCALATE with single_context_cap)"
                    % (rf.name, verdict)
                )

            l_for_round = ledgers.get((ep, idx)) if (ep, idx) in ledgers else (latest_ledger if len(raw_witnesses) == 1 else {})
            a_for_round = ledgers_assumptions.get((ep, idx)) if (ep, idx) in ledgers_assumptions else (ledgers_assumptions[latest_ledger_key] if len(raw_witnesses) == 1 else {})

            raw_probes = w.get("probes")
            if not isinstance(raw_probes, list):
                errors.append("%s: probes must be a list" % rf.name)
                raw_probes = []

            probes_by_id = {}
            blocking_sigs_with_mech = []
            blocking_falsified = 0
            blocking_blocked = 0
            substantive_falsified = 0
            minor_falsified = 0
            any_falsified = 0
            confirmed_this_round = {}

            for p in raw_probes:
                if not isinstance(p, dict):
                    errors.append("%s: probe entry must be a JSON object" % rf.name)
                    continue
                pid = p.get("id")
                if not non_empty_str(pid):
                    errors.append("%s: missing or invalid probe id %r" % (rf.name, pid))
                    continue
                if pid in probes_by_id or pid in global_probe_ids:
                    errors.append("%s: duplicate probe id %r (probe IDs must be globally unique across rounds)" % (rf.name, pid))
                    continue
                probes_by_id[pid] = p
                global_probe_ids.add(pid)

                miss_pk = sorted(PROBE_REQUIRED_KEYS - set(p.keys()))
                if miss_pk:
                    errors.append("%s: probe %s missing required key(s): %s" % (rf.name, pid, ", ".join(miss_pk)))
                extra_pk = sorted(set(p.keys()) - PROBE_ALLOWED_KEYS)
                if extra_pk:
                    errors.append("%s: probe %s contains disallowed key(s): %s" % (rf.name, pid, ", ".join(extra_pk)))

                wclass = p.get("witness_class")
                if not in_set(wclass, VALID_WITNESS_CLASSES):
                    errors.append("%s: probe %s invalid witness_class %r" % (rf.name, pid, wclass))
                outcome = p.get("outcome")
                if not in_set(outcome, VALID_OUTCOMES):
                    errors.append("%s: probe %s invalid outcome %r" % (rf.name, pid, outcome))
                etag = p.get("evidence_tag")
                if not in_set(etag, VALID_EVIDENCE_TAGS):
                    errors.append("%s: probe %s invalid evidence_tag %r" % (rf.name, pid, etag))
                if not non_empty_str(p.get("summary")):
                    errors.append("%s: probe %s requires non-empty summary" % (rf.name, pid))

                sp_err = validate_script_path(p.get("script_path"), run_path)
                if sp_err:
                    errors.append("%s: probe %s %s" % (rf.name, pid, sp_err))

                out_sha = p.get("output_sha256")
                if not is_sha256(out_sha) and not (etag == "not_run" and out_sha == "not_run"):
                    errors.append("%s: probe %s output_sha256 must match sha256:<64-hex> (got %r)" % (rf.name, pid, out_sha))

                nc = p.get("negative_control")
                if not isinstance(nc, dict) or set(nc.keys()) != {"id", "description", "passed"} or not (
                    non_empty_str(nc.get("id"))
                    and non_empty_str(nc.get("description"))
                    and isinstance(nc.get("passed"), bool)
                ):
                    errors.append("%s: probe %s missing valid negative_control {id, description, passed}" % (rf.name, pid))
                    nc = {}

                aid = p.get("assumption_id")
                if not non_empty_str(aid):
                    errors.append("%s: probe %s missing string assumption_id" % (rf.name, pid))
                    aid = ""
                    sev = "blocking"
                    finite_dom = False
                    mech_for_probe = None
                elif aid in a_for_round:
                    if "severity" in p:
                        errors.append("%s: probe %s must not override ledger severity for listed assumption %s" % (rf.name, pid, aid))
                    a_entry = a_for_round[aid]
                    sev = a_entry.get("severity") if in_set(a_entry.get("severity"), VALID_SEVERITIES) else "blocking"
                    finite_dom = a_entry.get("finite_domain") is True
                    mech_for_probe = a_entry.get("mechanism_id") if isinstance(a_entry.get("mechanism_id"), str) else None
                elif aid.startswith("OMITTED-"):
                    sev = p.get("severity")
                    if not in_set(sev, VALID_SEVERITIES):
                        errors.append("%s: omitted-surface probe %s requires valid severity" % (rf.name, pid))
                        sev = "blocking"
                    finite_dom = False
                    mech_for_probe = None
                else:
                    errors.append("%s: probe %s references unknown assumption_id %r" % (rf.name, pid, aid))
                    sev = p.get("severity") if in_set(p.get("severity"), VALID_SEVERITIES) else "blocking"
                    finite_dom = False
                    mech_for_probe = None

                # Narrow style_or_formatting blocking ban (leaves threshold_calibration untouched!)
                if wclass == "style_or_formatting" and sev == "blocking":
                    errors.append(
                        "%s: STYLE_NIT_BLOCKING_FORBIDDEN: probe %s with witness_class='style_or_formatting' cannot have blocking severity (file as OMITTED-STYLE-* minor)"
                        % (rf.name, pid)
                    )

                # Shared-ground STALE_ADVISORY certification guard
                sg_ids = p.get("shared_ground_ref_ids")
                if sg_ids is not None:
                    if not isinstance(sg_ids, list) or not all(non_empty_str(x) for x in sg_ids):
                        errors.append("%s: probe %s shared_ground_ref_ids must be a list of non-empty strings" % (rf.name, pid))
                        sg_ids = []
                    else:
                        for rid in sg_ids:
                            if rid not in valid_sg_ids:
                                errors.append("%s: probe %s references undeclared shared_ground_ref_id %r" % (rf.name, pid, rid))
                            elif sev == "blocking" and outcome == "CONFIRMED" and rid in stale_sg_ids:
                                errors.append(
                                    "%s: STALE_CACHE_CERTIFICATION_FORBIDDEN: blocking CONFIRMED probe %s cites STALE_ADVISORY ref %r"
                                    % (rf.name, pid, rid)
                                )
                elif sev == "blocking" and outcome == "CONFIRMED" and stale_sg_ids:
                    # Also block implicit citation via summary containing a STALE_ADVISORY fact_id
                    summary_txt = p.get("summary", "")
                    for sfid in sorted(stale_sg_ids):
                        if sfid in summary_txt:
                            errors.append(
                                "%s: STALE_CACHE_CERTIFICATION_FORBIDDEN: blocking CONFIRMED probe %s cites STALE_ADVISORY ref %r"
                                % (rf.name, pid, sfid)
                            )

                if in_set(etag, {"real_measurement", "replay_simulation"}) and nc.get("passed") is True and outcome != "BLOCKED":
                    primary_evidence_probes[pid] = (ep, idx)

                if outcome == "FALSIFIED":
                    any_falsified += 1
                    if sev == "substantive":
                        substantive_falsified += 1
                    elif sev == "minor":
                        minor_falsified += 1
                if sev == "blocking" and outcome == "CONFIRMED":
                    if not probe_admissible_for_certification(etag, finite_dom):
                        errors.append("%s: No Toy-Certifies-Real / finite_domain violation on blocking probe %s (%s, finite_domain=%s)" % (rf.name, pid, etag, finite_dom))
                    if nc.get("passed") is not True:
                        errors.append("%s: probe %s cannot confirm blocking assumption with failed negative control" % (rf.name, pid))
                    if aid in a_for_round:
                        confirmed_this_round[aid] = (exp_h, assumption_fingerprint(a_for_round[aid]))
                elif sev == "blocking" and outcome == "FALSIFIED":
                    blocking_falsified += 1
                    sig = p.get("failure_signature")
                    if not non_empty_str(sig):
                        errors.append("%s: blocking FALSIFIED probe %s requires non-empty failure_signature" % (rf.name, pid))
                    else:
                        norm_sig = normalize_failure_signature(sig)
                        if not norm_sig:
                            errors.append("%s: blocking FALSIFIED probe %s failure_signature normalizes to empty" % (rf.name, pid))
                        else:
                            blocking_sigs_with_mech.append((norm_sig, mech_for_probe))
                elif sev == "blocking" and outcome == "BLOCKED":
                    blocking_blocked += 1

            confirmed_by_er[(ep, idx)] = confirmed_this_round
            latest_counts = {
                "blocking": blocking_falsified + blocking_blocked,
                "blocking_falsified": blocking_falsified,
                "blocking_blocked": blocking_blocked,
                "substantive": substantive_falsified,
                "minor": minor_falsified,
            }

            # Retractions BEFORE cross-round diff & monotonic elimination
            raw_retr = w.get("retractions")
            if not isinstance(raw_retr, list):
                errors.append("%s: retractions must be a list" % rf.name)
                raw_retr = []
            for ret in raw_retr:
                if not isinstance(ret, dict) or set(ret.keys()) != {"retracted_witness_id", "proof_probe_id", "reason"}:
                    errors.append("%s: malformed retraction entry %r" % (rf.name, ret))
                    continue
                wid = ret.get("retracted_witness_id")
                ppid = ret.get("proof_probe_id")
                reason = ret.get("reason")
                if not (non_empty_str(wid) and non_empty_str(ppid) and non_empty_str(reason) and wid in elim_witness_meta):
                    errors.append("%s: invalid retraction %r (retracted_witness_id must match an existing eliminating witness)" % (rf.name, ret))
                    continue
                proof_p = probes_by_id.get(ppid)
                if not isinstance(proof_p, dict) or proof_p.get("outcome") != "CONFIRMED" or safe_dict(proof_p.get("negative_control")).get("passed") is not True:
                    errors.append("%s: retraction %r proof_probe_id %r must be CONFIRMED with passed negative control" % (rf.name, wid, ppid))
                    continue
                orig_er, orig_mid, orig_aid, orig_sev = elim_witness_meta[wid]
                p_aid = proof_p.get("assumption_id")
                p_aid_str = p_aid if isinstance(p_aid, str) else ""
                p_entry = a_for_round.get(p_aid_str) if p_aid_str in a_for_round else None
                p_finite = (p_entry.get("finite_domain") is True) if isinstance(p_entry, dict) else False
                if not probe_admissible_for_certification(proof_p.get("evidence_tag"), p_finite):
                    errors.append("%s: retraction %r proof_probe_id %r uses inadmissible evidence_tag %r" % (rf.name, wid, ppid, proof_p.get("evidence_tag")))
                    continue
                p_sev = p_entry.get("severity") if isinstance(p_entry, dict) else proof_p.get("severity")
                p_mid = p_entry.get("mechanism_id") if isinstance(p_entry, dict) else None
                sev_ok = safe_sev_rank(p_sev, -1) >= safe_sev_rank(orig_sev, 2)
                orig_mid_c = canonical_id(orig_mid)
                p_mid_c = canonical_id(p_mid) if isinstance(p_mid, str) else ""
                bound_ok = sev_ok and (
                    (p_aid_str == orig_aid and p_mid_c == orig_mid_c)
                    or (p_mid_c != "" and p_mid_c == orig_mid_c)
                    or (p_aid_str == ("OMITTED-retract-%s" % wid))
                )
                if not bound_ok:
                    errors.append(
                        "%s: retraction %r proof_probe_id %r is unrelated to retracted witness"
                        % (rf.name, wid, ppid)
                    )
                    continue
                retracted_wids.add((orig_er, wid))

            # Monotonic elimination check
            active_elim_canon = {cm for cm, wset in eliminated_sets.items() if wset - retracted_wids}
            raw_mids = l_for_round.get("mechanism_ids", [])
            safe_mids = {m for m in raw_mids if isinstance(m, str)} if isinstance(raw_mids, list) else set()
            round_mechs = safe_mids | {
                a.get("mechanism_id") for a in a_for_round.values() if isinstance(a, dict) and isinstance(a.get("mechanism_id"), str)
            }
            for mid in sorted(m for m in round_mechs if canonical_id(m) in active_elim_canon):
                orig_name = elim_raw_names.get(canonical_id(mid), mid)
                errors.append(
                    "%s: monotonic_elimination_violation: eliminated mechanism '%s' returned as %r without retracting all eliminating witnesses"
                    % (rf.name, orig_name, mid)
                )

            # Cross-round ledger downgrade audit within epoch
            if idx >= 2 and (ep, idx - 1) in ledgers and (ep, idx) in ledgers:
                prev_l = ledgers[(ep, idx - 1)]
                curr_l = ledgers[(ep, idx)]
                prev_a = ledgers_assumptions[(ep, idx - 1)]
                curr_a = ledgers_assumptions[(ep, idx)]
                justified_downgrades = set()
                raw_djs = curr_l.get("downgrade_justifications")
                for dj in (raw_djs if isinstance(raw_djs, list) else []):
                    if isinstance(dj, dict):
                        ewid = dj.get("evidence_witness_id")
                        if non_empty_str(ewid) and ewid in primary_evidence_probes and primary_evidence_probes[ewid] < (ep, idx):
                            if non_empty_str(dj.get("assumption_id")) and non_empty_str(dj.get("field")):
                                justified_downgrades.add((dj["assumption_id"], dj["field"]))
                        elif non_empty_str(ewid):
                            errors.append(
                                "%s: downgrade_justification for %s cites invalid or non-primary evidence_witness_id %r"
                                % (_canonical_ledger_label(ep, idx), dj.get("assumption_id"), ewid)
                            )

                prev_cdecs = [d for d in (prev_l.get("collapsible_decisions") or []) if isinstance(d, str)] if isinstance(prev_l.get("collapsible_decisions"), list) else []
                curr_cdecs = {d for d in (curr_l.get("collapsible_decisions") or []) if isinstance(d, str)} if isinstance(curr_l.get("collapsible_decisions"), list) else set()
                for dec_id in prev_cdecs:
                    if dec_id not in curr_cdecs and dec_id not in collapsed_all:
                        errors.append("%s: uncollapsed collapsible_decision %r silently deleted" % (_canonical_ledger_label(ep, idx), dec_id))
                for aid, pa in prev_a.items():
                    pa_mid = pa.get("mechanism_id")
                    if isinstance(pa_mid, str) and canonical_id(pa_mid) in active_elim_canon:
                        continue
                    if aid not in curr_a:
                        if (aid, "deleted") not in justified_downgrades:
                            errors.append("%s: surviving assumption %s silently deleted" % (_canonical_ledger_label(ep, idx), aid))
                    else:
                        ca = curr_a[aid]
                        if safe_sev_rank(ca.get("severity"), 0) < safe_sev_rank(pa.get("severity"), 0):
                            if (aid, "severity") not in justified_downgrades:
                                errors.append("%s: assumption %s silently downgraded severity (%s -> %s)" % (_canonical_ledger_label(ep, idx), aid, pa.get("severity"), ca.get("severity")))
                        if in_set(pa.get("probeability"), RUNNABLE_PROBEABILITIES) and not in_set(ca.get("probeability"), RUNNABLE_PROBEABILITIES):
                            if (aid, "probeability") not in justified_downgrades:
                                errors.append("%s: assumption %s silently downgraded from runnable to %s" % (_canonical_ledger_label(ep, idx), aid, ca.get("probeability")))
                        if pa.get("finite_domain") is False and ca.get("finite_domain") is True:
                            if (aid, "finite_domain") not in justified_downgrades:
                                errors.append("%s: assumption %s silently flipped finite_domain false -> true" % (_canonical_ledger_label(ep, idx), aid))

            # Collapsed decisions validation
            raw_decs = l_for_round.get("collapsible_decisions", [])
            declared_decs = {d for d in raw_decs if isinstance(d, str)} if isinstance(raw_decs, list) else set()
            newly_collapsed = 0
            raw_cdec = w.get("collapsed_decisions")
            if not isinstance(raw_cdec, list):
                errors.append("%s: collapsed_decisions must be a list" % rf.name)
                raw_cdec = []
            for cd in raw_cdec:
                if (
                    not isinstance(cd, dict)
                    or set(cd.keys()) != {"decision_id", "outcome", "witness_id"}
                    or not non_empty_str(cd.get("decision_id"))
                    or not non_empty_str(cd.get("outcome"))
                    or not non_empty_str(cd.get("witness_id"))
                    or cd["witness_id"] not in probes_by_id
                ):
                    errors.append("%s: malformed collapsed_decisions entry %r" % (rf.name, cd))
                    continue
                if cd["decision_id"] not in declared_decs:
                    errors.append("%s: collapsed_decisions references undeclared decision_id %r" % (rf.name, cd["decision_id"]))
                    continue
                cp_p = probes_by_id[cd["witness_id"]]
                cp_aid = cp_p.get("assumption_id")
                cp_entry = a_for_round.get(cp_aid) if isinstance(cp_aid, str) and cp_aid in a_for_round else None
                cp_finite = (cp_entry.get("finite_domain") is True) if isinstance(cp_entry, dict) else False
                if cp_p.get("outcome") == "BLOCKED" or safe_dict(cp_p.get("negative_control")).get("passed") is not True or not probe_admissible_for_certification(cp_p.get("evidence_tag"), cp_finite):
                    errors.append("%s: collapsed_decisions entry %r references inadmissible probe %s" % (rf.name, cd["decision_id"], cd["witness_id"]))
                else:
                    if cd["decision_id"] not in collapsed_all:
                        newly_collapsed += 1
                    collapsed_all.add(cd["decision_id"])

            # Eliminated mechanisms
            round_eliminated_mechs = set()
            raw_elim = w.get("eliminated_mechanisms")
            if not isinstance(raw_elim, list):
                errors.append("%s: eliminated_mechanisms must be a list" % rf.name)
                raw_elim = []
            for em in raw_elim:
                if (
                    not isinstance(em, dict)
                    or set(em.keys()) != {"mechanism_id", "witness_id", "reason"}
                    or not non_empty_str(em.get("mechanism_id"))
                    or not non_empty_str(em.get("witness_id"))
                    or not non_empty_str(em.get("reason"))
                ):
                    errors.append("%s: malformed eliminated_mechanisms entry %r" % (rf.name, em))
                    continue
                mid = em["mechanism_id"]
                wid = em["witness_id"]
                if mid not in safe_mids:
                    errors.append("%s: eliminated_mechanisms references mechanism_id %r not in ledger" % (rf.name, mid))
                    continue
                ep_p = probes_by_id.get(wid)
                if not isinstance(ep_p, dict):
                    errors.append("%s: eliminated_mechanisms witness_id %r not in probes[]" % (rf.name, wid))
                    continue
                ep_aid = ep_p.get("assumption_id")
                if not isinstance(ep_aid, str) or ep_aid not in a_for_round:
                    errors.append("%s: eliminated_mechanisms witness_id %r must target a listed assumption on %r" % (rf.name, wid, mid))
                    continue
                ep_a = a_for_round[ep_aid]
                if ep_a.get("mechanism_id") != mid:
                    errors.append("%s: eliminated_mechanisms witness_id %r targets mechanism %r, not %r" % (rf.name, wid, ep_a.get("mechanism_id"), mid))
                    continue
                if not in_set(ep_a.get("severity"), {"blocking", "substantive"}):
                    errors.append("%s: eliminated_mechanisms witness_id %r targets minor assumption %r" % (rf.name, wid, ep_aid))
                    continue
                if ep_p.get("outcome") != "FALSIFIED" or safe_dict(ep_p.get("negative_control")).get("passed") is not True:
                    errors.append("%s: eliminated_mechanisms witness_id %r must be FALSIFIED with passed negative control" % (rf.name, wid))
                    continue
                if not probe_admissible_for_certification(ep_p.get("evidence_tag"), ep_a.get("finite_domain")):
                    errors.append("%s: eliminated_mechanisms witness_id %r uses inadmissible evidence_tag %r" % (rf.name, wid, ep_p.get("evidence_tag")))
                    continue
                cmid = canonical_id(mid)
                eliminated_sets.setdefault(cmid, set()).add(((ep, idx), wid))
                elim_raw_names.setdefault(cmid, mid)
                elim_witness_meta[wid] = ((ep, idx), mid, ep_aid, ep_a.get("severity"))
                round_eliminated_mechs.add(cmid)

            # Non-Thrash & strict-decrease R3 gate (allowing recorded human_round_extension override_non_decreasing_r3)
            cur_blocking_sigs = {sig for sig, _ in blocking_sigs_with_mech}
            repeated_sigs = sorted(cur_blocking_sigs & prev_unelim_blocking_sigs) if idx >= 2 else []
            if in_set(verdict, ROUTING_VERDICTS):
                if any_falsified == 0 and newly_collapsed == 0:
                    errors.append("%s: non_thrash_violation: %s requires >= 1 FALSIFIED probe or newly collapsed decision" % (rf.name, verdict))
            if repeated_sigs:
                if verdict != "TERMINAL_HALT_ESCALATE" or halt_reason != "non_thrash_triggered":
                    errors.append(
                        "%s: non_thrash_violation: repeated uneliminated blocking failure_signature %s requires TERMINAL_HALT_ESCALATE with halt_reason='non_thrash_triggered'"
                        % (rf.name, repeated_sigs)
                    )
            has_plateau_override = any(
                ext["epoch"] == ep and ext["after_round"] == 2 and ext["override_non_decreasing_r3"] is True and ext["new_max_rounds"] == 3
                for ext in round_extensions
            )
            if idx == 2 and eff_tier == "full" and in_set(verdict, ROUTING_VERDICTS):
                if not (0 < blocking_falsified < prev_blocking_falsified_counts[0]) and not has_plateau_override:
                    errors.append(
                        "%s: round_3_gate_violation: Round 2 cannot route %s without strict blocking FALSIFIED decrease R1(%d)->R2(%d) or recorded human_round_extension(override_non_decreasing_r3=true)"
                        % (rf.name, verdict, prev_blocking_falsified_counts[0], blocking_falsified)
                    )
            if idx == 3 and eff_tier == "full" and len(prev_blocking_falsified_counts) >= 2:
                has_std_r3_ext = any(
                    ext["epoch"] == ep and ext["after_round"] == 2 and ext["new_max_rounds"] == 3
                    for ext in round_extensions
                )
                if not (0 < prev_blocking_falsified_counts[1] < prev_blocking_falsified_counts[0]) and not (has_plateau_override or (eff_track == "standard" and has_std_r3_ext)):
                    errors.append(
                        "%s: round_3_gate_violation: Round 3 unlocked without strict blocking FALSIFIED decrease R1(%d)->R2(%d) or recorded human_round_extension"
                        % (rf.name, prev_blocking_falsified_counts[0], prev_blocking_falsified_counts[1])
                    )

            prev_unelim_blocking_sigs = {
                sig for sig, mid in blocking_sigs_with_mech
                if mid is None or canonical_id(mid) not in round_eliminated_mechs
            }
            prev_blocking_falsified_counts.append(blocking_falsified)

            # Confirmed coverage
            carried_ids = set()
            if carried_from is not None and is_strict_int(carried_from):
                if (ep, carried_from) in confirmed_by_er and (ep, carried_from) in ledgers and (ep, idx) in ledgers:
                    for aid, (c_hash_prev, c_fp_prev) in confirmed_by_er[(ep, carried_from)].items():
                        if aid in a_for_round and c_hash_prev == exp_h and assumption_fingerprint(a_for_round[aid]) == c_fp_prev:
                            cm = canonical_id(a_for_round[aid].get("mechanism_id"))
                            if cm not in active_elim_canon:
                                carried_ids.add(aid)
                elif in_set(verdict, {"CONVERGED", "INLINE_CALIBRATION"}):
                    errors.append("%s: invalid delta_carried_from_round %r" % (rf.name, carried_from))

            confirmed_all = set(confirmed_this_round.keys()) | carried_ids
            req_blocking_round = {
                aid for aid, a in a_for_round.items()
                if a.get("severity") == "blocking" and in_set(a.get("probeability"), RUNNABLE_PROBEABILITIES)
            }
            all_round_blocking_confirmed = (
                blocking_falsified == 0
                and blocking_blocked == 0
                and len(req_blocking_round - confirmed_all) == 0
                and len(declared_decs - collapsed_all) == 0
                and (eff_tier == "skip" or bool(probes_by_id))
            )

            confirmed_only_later = any(
                g.get("gate") == "human_contract_confirmation" and (ev_ep, ev_ar) >= (ep, idx)
                for ev_ep, ev_ar, _ph, _nh, g in hash_events
            )
            is_confirmed_at_round = (contract_source == "human_confirmed") and not confirmed_only_later

            if verdict == "TERMINAL_HALT_ESCALATE" and all_round_blocking_confirmed:
                if iso == "degraded_single_context" and halt_reason != "single_context_cap":
                    errors.append("%s: degraded_single_context all-pass halt requires halt_reason='single_context_cap'" % rf.name)
                elif iso != "degraded_single_context" and not is_confirmed_at_round and halt_reason != "unconfirmed_contract":
                    errors.append("%s: unconfirmed contract all-pass halt requires halt_reason='unconfirmed_contract'" % rf.name)

            if in_set(verdict, {"CONVERGED", "INLINE_CALIBRATION"}):
                if not is_confirmed_at_round:
                    errors.append("%s: %s forbidden under unconfirmed contract_source at epoch %d round %d" % (rf.name, verdict, ep, idx))
                if blocking_falsified > 0 or blocking_blocked > 0:
                    errors.append("%s: %s invalid with %d blocking FALSIFIED and %d blocking BLOCKED probes" % (rf.name, verdict, blocking_falsified, blocking_blocked))
                if eff_tier != "skip" and not probes_by_id:
                    errors.append("%s: %s on %s tier requires >= 1 executed probe" % (rf.name, verdict, eff_tier))
                missing = sorted(req_blocking_round - confirmed_all)
                if missing:
                    errors.append("%s: %s invalid; unconfirmed runnable blocking assumptions: %s" % (rf.name, verdict, ", ".join(missing)))
                remaining_dec_round = sorted(declared_decs - collapsed_all)
                if remaining_dec_round:
                    errors.append("%s: %s invalid with remaining collapsible decisions: %s" % (rf.name, verdict, ", ".join(remaining_dec_round)))

        rounds_by_epoch[ep] = ep_rounds

    # Latest witness evaluation
    latest_ep, latest_rnum, latest_w, _ = all_rounds_list[-1] if all_rounds_list else (current_epoch, 0, None, None)
    latest_verdict = latest_w.get("verdict") if latest_w else None
    latest_halt = latest_w.get("halt_reason") if latest_w else None
    post_contract_revised = bool(latest_w and latest_w.get("contract_hash") != chash)
    latest_raw_decs = latest_ledger.get("collapsible_decisions", [])
    latest_decs_set = {d for d in latest_raw_decs if isinstance(d, str)} if isinstance(latest_raw_decs, list) else set()
    remaining_collapsible = sorted(latest_decs_set - collapsed_all)
    stale_ledger = bool(latest_w and latest_ledger_key > (latest_ep, latest_rnum))

    if in_set(latest_verdict, {"CONVERGED", "INLINE_CALIBRATION"}):
        if stale_ledger:
            errors.append(
                "Convergence invalid: latest ledger %s is newer than last witness epoch %d round %d"
                % (_canonical_ledger_label(*latest_ledger_key), latest_ep, latest_rnum)
            )
        if remaining_collapsible:
            errors.append(
                "Convergence invalid against latest ledger %s: remaining collapsible decisions: %s"
                % (_canonical_ledger_label(*latest_ledger_key), ", ".join(remaining_collapsible))
            )
        latest_req_blocking = {
            aid for aid, a in latest_assumptions.items()
            if a.get("severity") == "blocking" and in_set(a.get("probeability"), RUNNABLE_PROBEABILITIES)
        }
        last_round_confirmed = set(confirmed_by_er.get((latest_ep, latest_rnum), {}).keys())
        if latest_w and not stale_ledger:
            lcf = latest_w.get("delta_carried_from_round")
            if is_strict_int(lcf) and (latest_ep, lcf) in confirmed_by_er and lcf < latest_rnum:
                lw_exp_h = expected_hash_for_epoch_round(latest_ep, latest_rnum, chash, he_tuples)
                active_elim_end = {cm for cm, wset in eliminated_sets.items() if wset - retracted_wids}
                for aid, (c_hash_prev, c_fp_prev) in confirmed_by_er[(latest_ep, lcf)].items():
                    if aid in latest_assumptions and c_hash_prev == lw_exp_h and assumption_fingerprint(latest_assumptions[aid]) == c_fp_prev:
                        if canonical_id(latest_assumptions[aid].get("mechanism_id")) not in active_elim_end:
                            last_round_confirmed.add(aid)
        missing_latest = sorted(latest_req_blocking - last_round_confirmed)
        if missing_latest:
            errors.append(
                "Convergence invalid against latest ledger %s: unconfirmed runnable blocking assumptions: %s"
                % (_canonical_ledger_label(*latest_ledger_key), ", ".join(missing_latest))
            )

    # FP condition 5: design_sha256 & post-convergence digest bridge
    if latest_w and in_set(latest_verdict, {"CONVERGED", "INLINE_CALIBRATION"}):
        if design_disk_sha is None:
            errors.append(
                "Cannot verify FP condition 5 (design_sha256 matches spec on disk): pass --design <path>, place STAGE2_DESIGN.md in <run-dir>, or set design_path in GATES.json/STATE.json"
            )
        else:
            cur_sha = latest_w.get("design_sha256")
            bridge_gates = [g for g in gates if in_set(g.get("gate"), POST_CONVERGENCE_DIGEST_GATES)]
            bridge_names = [g.get("gate") for g in bridge_gates]
            allowed_seqs = (
                [],
                ["inline_calibration"],
                ["polish_r1"],
                ["polish_r1", "polish_r2"],
                ["inline_calibration", "polish_r1"],
                ["inline_calibration", "polish_r1", "polish_r2"],
            )
            if bridge_names not in allowed_seqs:
                errors.append(
                    "Invalid post-convergence polish/calibration gate order or duplication: %r"
                    % (bridge_names,)
                )
            if latest_verdict == "INLINE_CALIBRATION":
                if not bridge_gates or bridge_gates[0].get("gate") != "inline_calibration":
                    if cur_sha != design_disk_sha or any(g.get("gate") in {"polish_r1", "polish_r2"} for g in bridge_gates):
                        errors.append("INLINE_CALIBRATION requires an inline_calibration gate before polish or document edits")
            elif latest_verdict == "CONVERGED":
                if any(g.get("gate") == "inline_calibration" for g in bridge_gates):
                    errors.append("inline_calibration gate is forbidden after CONVERGED verdict")
            # Enforce stage2_sealed.session_id != polish_r1.session_id (unless degraded_single_context)
            iso_state = state_obj.get("isolation_mode") if isinstance(state_obj, dict) else None
            if iso_state != "degraded_single_context" and stage2_sealed_gates:
                s2_sess = canonical_session_id(stage2_sealed_gates[-1].get("session_id"))
                for bg in bridge_gates:
                    if bg.get("gate") == "polish_r1":
                        p1_sess = canonical_session_id(bg.get("session_id"))
                        if s2_sess and p1_sess and s2_sess == p1_sess:
                            errors.append("polish_r1.session_id must be distinct from stage2_sealed.session_id")
            if cur_sha != design_disk_sha:
                bridged = False
                if bridge_gates and bridge_names in allowed_seqs:
                    chain_sha = cur_sha
                    ok_chain = True
                    for bg in bridge_gates:
                        p_sha = bg.get("prior_design_sha256")
                        n_sha = bg.get("new_design_sha256") if bg.get("gate") == "inline_calibration" else bg.get("design_sha256")
                        if p_sha != chain_sha or not is_sha256(n_sha):
                            ok_chain = False
                            break
                        chain_sha = n_sha
                    if ok_chain and chain_sha == design_disk_sha:
                        bridged = True
                if not bridged:
                    errors.append(
                        "Latest witness design_sha256 (%s) != current spec on disk (%s) with no contiguous post-convergence digest chain"
                        % (cur_sha, design_disk_sha)
                    )

    # Derive effective_falsification_state
    if eff_tier != "skip" and not all_rounds_list:
        eff_state = "draft-unprobed" if has_skip_waiver else "in-progress"
    elif eff_tier == "skip":
        eff_state = "not-applicable" if (valid_clean_spot and not errors) else ("draft-unprobed" if has_skip_waiver else "in-progress")
    elif post_contract_revised or stale_ledger:
        eff_state = "in-progress"
    elif in_set(latest_verdict, {"CONVERGED", "INLINE_CALIBRATION"}) and not errors and not remaining_collapsible:
        eff_state = "converged-%s" % eff_tier
    elif latest_verdict == "TERMINAL_HALT_ESCALATE":
        eff_state = "blocked" if in_set(latest_halt, {"env_blocked", "no_execution_surface", "budget_cap"}) else "bounded-stop"
    else:
        eff_state = "in-progress"

    override_route = None
    if latest_w and not errors:
        override_route = _compute_override_route(
            latest_ep, latest_rnum, latest_verdict, latest_halt, round_extensions
        )

    derived = {
        "contract_hash": chash,
        "contract_epoch": current_epoch,
        "effective_track": eff_track,
        "effective_threat": eff_threat,
        "effective_tier": eff_tier,
        "polish_mode": polish_mode,
        "effective_falsification_state": eff_state,
        "rounds_completed": len(rounds_by_epoch.get(current_epoch, [])),
        "total_rounds_all_epochs": len(all_rounds_list),
        "latest_epoch": latest_ep,
        "latest_round": latest_rnum,
        "latest_verdict": latest_verdict,
        "latest_halt_reason": latest_halt,
        "override_route": override_route,
        "counts": latest_counts,
        "remaining_collapsible_decisions": remaining_collapsible,
        "active_eliminated_mechanisms": sorted(
            elim_raw_names.get(cm, cm) for cm, wset in eliminated_sets.items() if wset - retracted_wids
        ),
    }

    if write_verdict:
        verdict_payload = {
            "schema_version": "stage3-verdict/2",
            "doc_slug": contract_slug,
            "contract_hash": chash,
            "epoch": latest_ep,
            "round": latest_rnum,
            "verdict": latest_verdict,
            "halt_reason": latest_halt,
            "override_route": override_route,
            "counts": latest_counts,
            "witness_sha256": latest_witness_sha,
            "effective_track": eff_track,
            "effective_threat": eff_threat,
            "effective_tier": eff_tier,
            "effective_falsification_state": eff_state,
        }
        _write_json_atomic(write_verdict, verdict_payload)

    return errors, warnings, derived


def check_resume(run_dir, expected_stage="stage2", binding_path=None):
    """Validate post-halt resume readiness (human_round_extension + replay-bound pipeline_resume)."""
    run_path = Path(run_dir)
    errors = []
    warnings = []
    if not run_path.is_dir():
        return ["Run directory does not exist: %s" % run_dir], warnings, {}

    contract_file = run_path / "CONTRACT_NORMALIZED.json"
    if not (contract_file.exists() or contract_file.is_symlink()):
        return ["Missing CONTRACT_NORMALIZED.json"], warnings, {}
    try:
        contract_obj = strict_json_loads(
            read_regular_text(contract_file, "CONTRACT_NORMALIZED.json", confine_root=run_path),
            "CONTRACT_NORMALIZED.json",
        )
        chash = canonical_contract_hash(contract_obj)
    except ValueError as exc:
        return [str(exc)], warnings, {}

    _load_binding_if_given(binding_path, contract_obj, errors)
    state_obj, state_name, gates = _load_and_validate_state(run_path, contract_obj["doc_slug"], errors)
    _, backed_epochs, current_epoch, round_extensions, _ = _validate_gate_semantics(
        gates, state_obj, state_name or "STATE.json", chash, errors
    )

    _, witnesses_by_er = cp.scan_eval_guard(
        run_path / "eval", run_path, current_epoch, backed_epochs, GLOBAL_HARD_CAP_ROUNDS, errors
    )
    ep_witnesses = sorted((r, p) for (e, r), p in witnesses_by_er.items() if e == current_epoch)
    if not ep_witnesses:
        errors.append("RESUME_DENIED: no witness found in current epoch %d" % current_epoch)
        return errors, warnings, {}

    halted_round, wf = ep_witnesses[-1]
    try:
        w = strict_json_loads(read_regular_text(wf, wf.name, confine_root=run_path), wf.name)
    except ValueError as exc:
        return errors + [str(exc)], warnings, {}

    verdict = w.get("verdict")
    halt_reason = w.get("halt_reason")
    next_round = halted_round + 1

    if next_round > GLOBAL_HARD_CAP_ROUNDS:
        errors.append(
            "RESUME_DENIED: next_round (%d) exceeds unconditional Global Hard Cap (%d)"
            % (next_round, GLOBAL_HARD_CAP_ROUNDS)
        )

    override_route = _compute_override_route(current_epoch, halted_round, verdict, halt_reason, round_extensions)
    if override_route != expected_stage:
        errors.append(
            "RESUME_DENIED: no valid 4-clause human_round_extension authorizes resuming epoch %d round %d (verdict=%r, halt_reason=%r) to %r"
            % (current_epoch, halted_round, verdict, halt_reason, expected_stage)
        )

    matching_resumes = [
        g for g in gates
        if g.get("gate") == "pipeline_resume"
        and g.get("epoch") == current_epoch
        and g.get("round") == halted_round
        and g.get("contract_hash") == chash
        and non_empty_str(g.get("halt_id"))
        and is_sha256(g.get("prior_verdict_sha256"))
        and non_empty_str(g.get("nonce"))
        and non_empty_str(g.get("approved_by"))
        and non_empty_str(g.get("reason"))
        and parse_iso_utc(g.get("timestamp_utc")) is not None
    ]
    if not matching_resumes:
        errors.append(
            "RESUME_DENIED: missing matching replay-bound pipeline_resume gate for epoch %d round %d contract_hash %s"
            % (current_epoch, halted_round, chash)
        )

    derived = {
        "contract_hash": chash,
        "epoch": current_epoch,
        "halted_round": halted_round,
        "next_round": next_round,
        "expected_stage": expected_stage,
        "override_route": override_route,
        "ok": not errors,
    }
    return errors, warnings, derived


def check_reconcile(run_dir, design_path):
    """Claims-only mechanical reconciliation between embedded <!-- design-ledger:v2 --> and latest eval/LEDGER."""
    run_path = Path(run_dir)
    errors = []
    warnings = []
    if not run_path.is_dir():
        return ["Run directory does not exist: %s" % run_dir], warnings, {}
    if not design_path:
        return ["check-reconcile requires --design <spec.md>"], warnings, {}

    contract_file = run_path / "CONTRACT_NORMALIZED.json"
    if not (contract_file.exists() or contract_file.is_symlink()):
        return ["Missing CONTRACT_NORMALIZED.json"], warnings, {}
    try:
        contract_obj = strict_json_loads(
            read_regular_text(contract_file, "CONTRACT_NORMALIZED.json", confine_root=run_path),
            "CONTRACT_NORMALIZED.json",
        )
        chash = canonical_contract_hash(contract_obj)
    except ValueError as exc:
        return [str(exc)], warnings, {}

    state_obj, state_name, gates = _load_and_validate_state(run_path, contract_obj["doc_slug"], errors)
    hash_events, backed_epochs, current_epoch, _, _ = _validate_gate_semantics(
        gates, state_obj, state_name or "STATE.json", chash, errors
    )
    ledgers_by_er, witnesses_by_er = cp.scan_eval_guard(
        run_path / "eval", run_path, current_epoch, backed_epochs, GLOBAL_HARD_CAP_ROUNDS, errors
    )
    if not ledgers_by_er:
        return errors + ["RECONCILE_FAILED: no canonical eval/LEDGER_*.json found"], warnings, {}

    latest_key = max(ledgers_by_er)
    latest_path = ledgers_by_er[latest_key]
    try:
        disk_ledger = strict_json_loads(read_regular_text(latest_path, latest_path.name, confine_root=run_path), latest_path.name)
        doc_text = read_regular_text(design_path, str(design_path))
    except ValueError as exc:
        return errors + [str(exc)], warnings, {}

    emb_ledger = extract_embedded_ledger(doc_text, Path(design_path).name, errors)
    if not isinstance(emb_ledger, dict):
        errors.append("RECONCILE_FAILED: missing or invalid embedded <!-- design-ledger:v2 ... --> block in %s" % design_path)
        return errors, warnings, {}

    he_tuples = [(e, r, ph, nh) for e, r, ph, nh, _ in hash_events]
    exp_h = expected_hash_for_epoch_round(latest_key[0], latest_key[1], chash, he_tuples)
    validate_ledger(emb_ledger, latest_key[0], latest_key[1], "embedded design-ledger:v2", exp_h, contract_obj["doc_slug"], errors)

    # Exact structural claims-only parity
    for key in ("schema_version", "doc_slug", "contract_hash", "epoch", "round", "mechanism_ids", "collapsible_decisions"):
        if emb_ledger.get(key) != disk_ledger.get(key):
            errors.append(
                "RECONCILE_MISMATCH: embedded ledger %s (%r) != %s %s (%r)"
                % (key, emb_ledger.get(key), latest_path.name, key, disk_ledger.get(key))
            )

    def _index_assumptions(lobj):
        out = {}
        for a in lobj.get("assumptions", []) if isinstance(lobj.get("assumptions"), list) else []:
            if isinstance(a, dict) and non_empty_str(a.get("id")):
                out[a["id"]] = a
        return out

    emb_a = _index_assumptions(emb_ledger)
    disk_a = _index_assumptions(disk_ledger)
    if set(emb_a.keys()) != set(disk_a.keys()):
        errors.append(
            "RECONCILE_MISMATCH: assumption ID sets differ (embedded=%s vs disk=%s)"
            % (sorted(emb_a.keys()), sorted(disk_a.keys()))
        )
    compare_fields = ("mechanism_id", "severity", "probeability", "surface", "cost_class", "finite_domain", "claim")
    for aid in sorted(set(emb_a.keys()) & set(disk_a.keys())):
        for fld in compare_fields:
            if emb_a[aid].get(fld) != disk_a[aid].get(fld):
                errors.append(
                    "RECONCILE_MISMATCH: assumption %s.%s (%r) != %s (%r)"
                    % (aid, fld, emb_a[aid].get(fld), latest_path.name, disk_a[aid].get(fld))
                )

    # Check Stage-3 settlement in STATE.json / witnesses
    has_clean_spot = any(g.get("gate") == "skip_spot_check" and g.get("live_surfaces_found") is False for g in gates)
    has_waiver = any(g.get("gate") == "skip_falsification_waiver" and g.get("contract_hash") == chash for g in gates)
    settled_verdict = None
    if witnesses_by_er:
        lw_path = witnesses_by_er[max(witnesses_by_er)]
        try:
            lw = strict_json_loads(read_regular_text(lw_path, lw_path.name, confine_root=run_path), lw_path.name)
            if isinstance(lw, dict) and lw.get("verdict") in {"CONVERGED", "INLINE_CALIBRATION", "TERMINAL_HALT_ESCALATE"}:
                settled_verdict = lw.get("verdict")
        except ValueError as exc:
            errors.append(str(exc))
    if not (settled_verdict or has_clean_spot or has_waiver):
        errors.append("RECONCILE_UNSETTLED: Stage-3 verdict is not settled (no settled witness, clean skip_spot_check, or waiver)")

    derived = {
        "reconciled_ledger": latest_path.name,
        "epoch": latest_key[0],
        "round": latest_key[1],
        "assumptions_checked": len(disk_a),
        "settled_verdict": settled_verdict,
        "ok": not errors,
    }
    return errors, warnings, derived


def main():
    parser = argparse.ArgumentParser(description="Validate verification-contracts/2 artifacts.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_hash = sub.add_parser("hash-contract", help="Compute uniform 9-field contract_hash")
    p_hash.add_argument("contract")

    p_triage = sub.add_parser("triage", help="Resolve track/threat/tier, Option-E1 gate, and binding parity")
    p_triage.add_argument("run_dir")
    p_triage.add_argument("--ledger", default=None)
    p_triage.add_argument("--design", default=None)
    p_triage.add_argument("--binding", default=None)
    p_triage.add_argument("--write-triage", default=None)

    p_run = sub.add_parser("check-run", help="Validate run directory artifacts and derive state")
    p_run.add_argument("run_dir")
    p_run.add_argument("--ledger", default=None)
    p_run.add_argument("--design", default=None)
    p_run.add_argument("--binding", default=None)
    p_run.add_argument("--max-rounds", type=int, default=None)
    p_run.add_argument("--write-verdict", default=None)

    p_res = sub.add_parser("check-resume", help="Verify post-halt resume authorization")
    p_res.add_argument("run_dir")
    p_res.add_argument("--expected-stage", default="stage2")
    p_res.add_argument("--binding", default=None)

    p_rec = sub.add_parser("check-reconcile", help="Verify claims-only embedded design-ledger:v2 parity")
    p_rec.add_argument("run_dir")
    p_rec.add_argument("--design", required=True)

    args = parser.parse_args()
    if args.cmd == "hash-contract":
        try:
            raw = read_regular_text(args.contract, args.contract)
            obj = strict_json_loads(raw, args.contract)
            print(canonical_contract_hash(obj))
            return 0
        except (ValueError, OSError, UnicodeDecodeError, RecursionError) as exc:
            print("ERROR: %s" % exc, file=sys.stderr)
            return 1
    if args.cmd == "triage":
        try:
            errs, warns, out = triage_run(args.run_dir, args.ledger, args.design, args.binding, args.write_triage)
        except (ValueError, OSError, UnicodeDecodeError, RecursionError) as exc:
            errs, warns, out = ["Malformed input error: %s" % exc], [], {}
        print(json.dumps({"ok": not errs, "errors": errs, "warnings": warns, "triage": out}, indent=2, sort_keys=True))
        return 1 if errs else 0
    if args.cmd == "check-run":
        try:
            errs, warns, derived = check_run(
                args.run_dir,
                args.ledger,
                args.design,
                args.max_rounds,
                args.binding,
                args.write_verdict,
            )
        except (ValueError, OSError, UnicodeDecodeError, RecursionError) as exc:
            errs, warns, derived = ["Malformed input error: %s" % exc], [], {}
        print(json.dumps({"ok": not errs, "errors": errs, "warnings": warns, "derived": derived}, indent=2, sort_keys=True))
        return 1 if errs else 0
    if args.cmd == "check-resume":
        try:
            errs, warns, derived = check_resume(args.run_dir, args.expected_stage, args.binding)
        except (ValueError, OSError, UnicodeDecodeError, RecursionError) as exc:
            errs, warns, derived = ["Malformed input error: %s" % exc], [], {}
        print(json.dumps({"ok": not errs, "errors": errs, "warnings": warns, "derived": derived}, indent=2, sort_keys=True))
        return 1 if errs else 0
    if args.cmd == "check-reconcile":
        try:
            errs, warns, derived = check_reconcile(args.run_dir, args.design)
        except (ValueError, OSError, UnicodeDecodeError, RecursionError) as exc:
            errs, warns, derived = ["Malformed input error: %s" % exc], [], {}
        print(json.dumps({"ok": not errs, "errors": errs, "warnings": warns, "derived": derived}, indent=2, sort_keys=True))
        return 1 if errs else 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
