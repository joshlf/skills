#!/usr/bin/env python3
"""Optional stdlib validator for verification-contracts/1 (Python 3.8+ only).

Validates strict RFC-8259 JSON (zero duplicate keys, zero NaN/Infinity, zero BOM),
canonical CONTRACT_NORMALIZED.json hashing, immutable initial seal +
human_contract_confirmation/human_contract_revision hash chains, immutable
per-round LEDGER_R<r>.json diffs, EVAL_WITNESS_R<r>.json fixed-point entailment,
monotonic elimination, post-convergence digest chains, and GATES.json/STATE.json
gate integrity without third-party dependencies.
"""

import argparse
from datetime import datetime
import hashlib
import json
import math
import os
import re
import stat
import sys
import unicodedata
from pathlib import Path, PurePosixPath

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z", re.ASCII)
ISO_UTC_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]00:00)\Z",
    re.ASCII,
)
ASCII_WS_RE = re.compile(r"[ \t\r\n]+")

VERDICTS = {
    "CONVERGED",
    "INLINE_CALIBRATION",
    "ROUTE_STAGE1_DELTA",
    "ROUTE_STAGE2_REVISION",
    "TERMINAL_HALT_ESCALATE",
}
ROUTING_VERDICTS = {"ROUTE_STAGE1_DELTA", "ROUTE_STAGE2_REVISION"}
HALT_REASONS = {
    "contract_drift",
    "contract_contradiction",
    "unconfirmed_contract",
    "round_cap_reached",
    "non_thrash_triggered",
    "single_context_cap",
    "env_blocked",
    "budget_cap",
    "no_execution_surface",
}
VALID_MODES = {"pipeline", "standalone"}
VALID_ISOLATION_MODES = {
    "cross_family_fresh",
    "same_family_fresh",
    "human_brokered_fresh",
    "degraded_single_context",
}
VALID_SURFACES = {
    "cli_flags",
    "config_schema",
    "filesystem_or_db",
    "network_or_rpc",
    "process_or_os",
    "compiler_or_toolchain",
    "external_service",
    "concurrency_or_locking",
    "security_boundary",
    "none",
}
HIGH_RISK_SURFACES = {
    "network_or_rpc",
    "concurrency_or_locking",
    "security_boundary",
}
RUNNABLE_PROBEABILITIES = {
    "runnable_local",
    "runnable_remote_readonly",
    "synthetic_adversarial",
}
VALID_PROBEABILITIES = RUNNABLE_PROBEABILITIES | {
    "unprobeable_no_target",
    "policy_only",
}
VALID_SEVERITIES = {"blocking", "substantive", "minor"}
SEVERITY_RANK = {"minor": 0, "substantive": 1, "blocking": 2}
TIER_RANK = {"skip": 0, "micro": 1, "full": 2}
VALID_COST_CLASSES = {"micro", "suite"}
VALID_WITNESS_CLASSES = {
    "missing_baseline",
    "falsified_mechanism",
    "plumbing_trap",
    "threshold_calibration",
    "collapsible_decision",
    "contract_drift",
    "blocked_env",
}
VALID_OUTCOMES = {"CONFIRMED", "FALSIFIED", "BLOCKED"}
VALID_EVIDENCE_TAGS = {
    "real_measurement",
    "replay_simulation",
    "bounded_search",
    "toy_model",
    "not_run",
}
VALID_CONTRACT_SOURCES = {
    "human_confirmed",
    "extracted_unconfirmed",
    "provisional_partial",
}
CONTRACT_ALLOWED_KEYS = {
    "schema_version",
    "doc_slug",
    "contract_source",
    "baselines",
    "obligations",
    "exclusions",
}
LEDGER_ALLOWED_KEYS = {
    "schema_version",
    "round",
    "doc_slug",
    "contract_hash",
    "mechanism_ids",
    "skip_justification",
    "assumptions",
    "collapsible_decisions",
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
}
WITNESS_REQUIRED_KEYS = {
    "schema_version",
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
PROBE_ALLOWED_KEYS = PROBE_REQUIRED_KEYS | {"failure_signature", "severity"}
FORBIDDEN_LEDGER_KEYS = {
    "status",
    "verdict",
    "tier",
    "falsification_state",
    "rounds_completed",
}
FORBIDDEN_STATE_KEYS = {
    "round",
    "rounds_completed",
    "tier",
    "effective_tier",
    "verdict",
    "eliminated_set",
    "open_decisions",
    "falsification_state",
}
STATE_ALLOWED_TOP_KEYS = {
    "schema_version",
    "doc_slug",
    "binding_path",
    "design_path",
    "sealed_contract_hash",
    "isolation_mode",
    "gates",
}
GATE_ALLOWED_KEYS = {
    "skip_spot_check": {"gate", "reviewer", "timestamp_utc", "live_surfaces_found"},
    "skip_override": {"gate", "reviewer", "timestamp_utc", "override_tier", "reason"},
    "human_contract_confirmation": {
        "gate",
        "after_round",
        "prior_hash",
        "new_hash",
        "approved_by",
        "reason",
        "timestamp_utc",
    },
    "human_contract_revision": {
        "gate",
        "after_round",
        "prior_hash",
        "new_hash",
        "approved_by",
        "reason",
        "timestamp_utc",
    },
    "missing_peers": {"gate", "peers", "timestamp_utc", "fallback_used"},
    "stage_handoff": {"gate", "completed_stage", "next_stage", "timestamp_utc"},
    "stage2_non_spec_exit": {"gate", "outcome", "reason", "timestamp_utc"},
    "pipeline_halt": {"gate", "reason", "detail", "timestamp_utc"},
    "pipeline_resume": {"gate", "approved_by", "reason", "timestamp_utc"},
    "inline_calibration": {
        "gate",
        "round",
        "prior_design_sha256",
        "new_design_sha256",
        "timestamp_utc",
    },
    "skip_falsification_waiver": {"gate", "approved_by", "reason", "timestamp_utc"},
    "skip_polish_waiver": {"gate", "approved_by", "reason", "timestamp_utc"},
    "polish_r1": {
        "gate",
        "session_id",
        "prior_design_sha256",
        "design_sha256",
        "timestamp_utc",
        "single_context",
    },
    "polish_r2": {
        "gate",
        "session_id",
        "prior_design_sha256",
        "design_sha256",
        "timestamp_utc",
        "single_context",
    },
}
POST_CONVERGENCE_DIGEST_GATES = {"inline_calibration", "polish_r1", "polish_r2"}
ADVISORY_SURFACE_RE = re.compile(
    r"\b(CLI|SQLite|Postgres|Redis|WAL|POSIX|socket|TCP|UDP|HTTP|gRPC|TLS|"
    r"mutex|lock|syscall|IPC|Kubernetes|Docker|compiler|toolchain|proxy|unsafe)\b",
    re.IGNORECASE,
)


def is_strict_int(val):
    return isinstance(val, int) and not isinstance(val, bool)


def is_finite_number(val):
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val)


def non_empty_str(val):
    return isinstance(val, str) and bool(val.strip())


def in_set(val, valid_set):
    return isinstance(val, str) and val in valid_set


def safe_dict(val):
    return val if isinstance(val, dict) else {}


def safe_sev_rank(val, default=-1):
    return SEVERITY_RANK.get(val, default) if isinstance(val, str) else default


def canonical_id(val):
    """Canonicalize mechanism/entity identifiers against case, whitespace, NFKC, and Cf tricks."""
    if not isinstance(val, str):
        return ""
    stripped = "".join(ch for ch in val if unicodedata.category(ch) != "Cf")
    return unicodedata.normalize("NFKC", stripped).strip().casefold()


def is_sha256(val):
    return isinstance(val, str) and bool(SHA256_RE.fullmatch(val))


def parse_iso_utc(val):
    """Python 3.8-safe strict ISO-8601 UTC timestamp parser with calendar validation."""
    if not isinstance(val, str):
        return None
    m = ISO_UTC_RE.fullmatch(val)
    if not m:
        return None
    base, frac, _tz = m.groups()
    if frac:
        # Normalize fractional seconds to exactly 6 digits for Python 3.8-3.10 fromisoformat compatibility
        frac_norm = (frac + "000000")[:6]
        s = "%s.%s+00:00" % (base, frac_norm)
    else:
        s = "%s+00:00" % base
    try:
        return datetime.fromisoformat(s)
    except ValueError:
        return None


INVISIBLE_FILLER_CHARS = {
    "\u115f",      # Hangul Choseong Filler
    "\u1160",      # Hangul Jungseong Filler
    "\u2800",      # Braille Pattern Blank
    "\u3164",      # Hangul Filler
    "\uffa0",      # Halfwidth Hangul Filler
    "\u17b4",      # Khmer Vowel Inherent Aq
    "\u17b5",      # Khmer Vowel Inherent Aa
    "\u180e",      # Mongolian Vowel Separator
    "\U0001d159",  # Musical Symbol Null Notehead
    "\ufffc",      # Object Replacement Character
}


def is_valid_what_was_not_exercised(val):
    """Require non-empty list of descriptive strings with >= 10 visible non-ws chars and >= 2 distinct words."""
    if not isinstance(val, list) or len(val) == 0:
        return False
    for s in val:
        if not isinstance(s, str):
            return False
        nfc = unicodedata.normalize("NFC", s)
        no_comments = re.sub(r"<!--.*?-->", "", nfc, flags=re.DOTALL)
        no_comments = re.sub(r"<!--.*", "", no_comments, flags=re.DOTALL)
        cleaned = "".join(
            ch
            for ch in no_comments
            if ch not in INVISIBLE_FILLER_CHARS
            and unicodedata.category(ch) not in {"Cf", "Cc", "Cs", "Co", "Cn", "Mn", "Me"}
        )
        visible = "".join(
            ch for ch in cleaned if not (ch.isspace() or unicodedata.category(ch).startswith("Z"))
        )
        if len(visible) < 10:
            return False
        words = {w.casefold() for w in re.findall(r"[A-Za-z0-9]{2,}", cleaned)}
        if len(words) < 2:
            return False
    return True


def _reject_lone_surrogates(node, source):
    if isinstance(node, str):
        try:
            node.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("%s: lone UTF-16 surrogate is not permitted in RFC-8259 UTF-8 JSON" % source)
    elif isinstance(node, list):
        for item in node:
            _reject_lone_surrogates(item, source)
    elif isinstance(node, dict):
        for k, v in node.items():
            _reject_lone_surrogates(k, source)
            _reject_lone_surrogates(v, source)


def strict_json_loads(text, source="<json>"):
    """Strict RFC-8259 JSON parser rejecting BOM, NaN/Infinity/1e400, surrogates, and duplicate keys."""
    if not isinstance(text, str):
        raise ValueError("%s: expected UTF-8 text" % source)
    if text.startswith("\ufeff"):
        raise ValueError("%s: UTF-8 BOM is not permitted in RFC-8259 JSON" % source)

    def reject_dup_pairs(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("%s: duplicate JSON key %r" % (source, k))
            out[k] = v
        return out

    def reject_constant(tok):
        raise ValueError("%s: non-RFC-8259 JSON constant %r" % (source, tok))

    def reject_nonfinite_float(tok):
        val = float(tok)
        if not math.isfinite(val):
            raise ValueError("%s: non-RFC-8259 non-finite JSON float %r" % (source, tok))
        return val

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=reject_dup_pairs,
            parse_constant=reject_constant,
            parse_float=reject_nonfinite_float,
        )
    except RecursionError:
        raise ValueError("%s: JSON nesting depth exceeded limit" % source)
    except json.JSONDecodeError as exc:
        raise ValueError("%s: invalid JSON (%s)" % (source, exc))
    except ValueError as exc:
        msg = str(exc)
        if msg.startswith(source + ":"):
            raise
        raise ValueError("%s: invalid JSON (%s)" % (source, msg))
    _reject_lone_surrogates(parsed, source)
    return parsed


def is_path_within(child_path, parent_path):
    """Python 3.8-compatible containment check using resolved real paths."""
    try:
        child = os.path.realpath(str(child_path))
        parent = os.path.realpath(str(parent_path))
        return os.path.commonpath([child, parent]) == parent
    except ValueError:
        return False


def read_regular_text(path, label, confine_root=None):
    """Safely read a regular UTF-8 file, rejecting directories, FIFOs, and escaping symlinks."""
    p = Path(path)
    try:
        st = p.stat()
    except OSError as exc:
        raise ValueError("%s: cannot access file (%s)" % (label, exc))
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("%s: path is not a regular file" % label)
    if confine_root is not None and not is_path_within(p, confine_root):
        raise ValueError("%s: path escapes run directory via symlink or traversal" % label)
    try:
        raw = p.read_bytes()
    except OSError as exc:
        raise ValueError("%s: failed to read file (%s)" % (label, exc))
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError("%s: UTF-8 BOM is not permitted" % label)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("%s: invalid UTF-8 (%s)" % (label, exc))


def read_regular_bytes(path, label, confine_root=None):
    p = Path(path)
    try:
        st = p.stat()
    except OSError as exc:
        raise ValueError("%s: cannot access file (%s)" % (label, exc))
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("%s: path is not a regular file" % label)
    if confine_root is not None and not is_path_within(p, confine_root):
        raise ValueError("%s: path escapes run directory via symlink or traversal" % label)
    try:
        return p.read_bytes()
    except OSError as exc:
        raise ValueError("%s: failed to read file (%s)" % (label, exc))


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


def norm_text(value):
    if not isinstance(value, str):
        raise ValueError("Expected string for normalized contract text")
    nfc = unicodedata.normalize("NFC", value)
    return ASCII_WS_RE.sub(" ", nfc).strip(" \t\r\n")


def normalize_contract_node(node):
    """Recursively normalize every string value AND object key using NFC + ASCII whitespace."""
    if isinstance(node, str):
        return norm_text(node)
    if isinstance(node, list):
        return [normalize_contract_node(item) for item in node]
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            nk = norm_text(k)
            if nk in out:
                raise ValueError("Normalized contract object has colliding keys for %r" % (nk,))
            out[nk] = normalize_contract_node(v)
        return out
    if isinstance(node, float) and not math.isfinite(node):
        raise ValueError("Non-finite float not permitted in contract")
    return node


def canonical_contract_hash(contract_obj):
    if not isinstance(contract_obj, dict):
        raise ValueError("CONTRACT_NORMALIZED.json root must be a JSON object")
    unknown = sorted(set(contract_obj.keys()) - CONTRACT_ALLOWED_KEYS)
    if unknown:
        raise ValueError("CONTRACT_NORMALIZED.json contains unknown top-level key(s): %s" % ", ".join(unknown))
    if contract_obj.get("schema_version") != "design-contract/1":
        raise ValueError("CONTRACT_NORMALIZED.json schema_version must be 'design-contract/1'")
    if not non_empty_str(contract_obj.get("doc_slug")):
        raise ValueError("CONTRACT_NORMALIZED.json requires non-empty string doc_slug")
    csource = contract_obj.get("contract_source")
    if not in_set(csource, VALID_CONTRACT_SOURCES):
        raise ValueError("Invalid contract_source: %r" % (csource,))
    payload = {"contract_source": csource}
    for section in ("baselines", "exclusions", "obligations"):
        if section not in contract_obj:
            raise ValueError("CONTRACT_NORMALIZED.json missing required section '%s'" % section)
        items = contract_obj[section]
        if not isinstance(items, list):
            raise ValueError("Contract section '%s' must be a list" % section)
        seen_ids = set()
        normalized_items = []
        for entry in items:
            if not isinstance(entry, dict) or "id" not in entry:
                raise ValueError("Each item in '%s' must be an object with 'id'" % section)
            norm_entry = normalize_contract_node(entry)
            cid = norm_entry.get("id")
            if not non_empty_str(cid) or cid in seen_ids:
                raise ValueError("Missing or duplicate id %r in '%s'" % (cid, section))
            seen_ids.add(cid)
            normalized_items.append(norm_entry)
        normalized_items.sort(key=lambda x: x["id"])
        payload[section] = normalized_items
    raw = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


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


def scan_round_files(eval_dir, prefix, run_path, errors):
    """Strict ASCII round-file scanner rejecting zero-padded, non-ASCII, trailing-newline, or shadow files."""
    canonical_re = re.compile(r"^%s([1-9][0-9]*)\.json\Z" % re.escape(prefix), re.ASCII)
    prefix_upper = prefix.upper()
    found = {}
    if not eval_dir.is_dir():
        return found
    try:
        entries = sorted(eval_dir.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        errors.append("Failed to list eval/: %s" % exc)
        return found
    for p in entries:
        name = p.name
        if not name.upper().startswith(prefix_upper):
            continue
        m = canonical_re.fullmatch(name)
        if not m:
            errors.append(
                "Invalid or shadow round filename %r in eval/ (expected canonical ASCII %s[1-9][0-9]*.json)"
                % (name, prefix)
            )
            continue
        rnum = int(m.group(1))
        if rnum in found:
            errors.append("Duplicate round file for %s%d in eval/" % (prefix, rnum))
            continue
        if not is_path_within(p, run_path):
            errors.append("%s: symlink escapes run directory" % name)
            continue
        found[rnum] = p
    return found


def extract_embedded_ledger(text, label, errors):
    """Linear-time extractor for <!-- design-ledger:v1 ... --> outside fenced/indented/inline code."""
    no_fence = strip_fenced_blocks(text)
    masked = mask_inline_code_spans(mask_indented_code_lines(no_fence))
    marker_re = re.compile(r"<!--\s*design-ledger:v1\b", re.IGNORECASE)
    matches = list(marker_re.finditer(masked))
    if not matches:
        return None
    if len(matches) > 1:
        errors.append("%s: multiple <!-- design-ledger:v1 ... --> blocks found (expected at most 1)" % label)
        return None
    start = matches[0].end()
    end = no_fence.find("-->", start)
    if end == -1:
        errors.append("%s: unterminated <!-- design-ledger:v1 comment" % label)
        return None
    body = no_fence[start:end].strip()
    try:
        return strict_json_loads(body, "%s embedded design-ledger:v1" % label)
    except ValueError as exc:
        errors.append(str(exc))
        return None


def load_round_ledgers(run_path, ledger_path, design_path, errors):
    eval_dir = run_path / "eval"
    ledgers = {}
    ledger_files = scan_round_files(eval_dir, "LEDGER_R", run_path, errors)
    for rnum in sorted(ledger_files):
        p = ledger_files[rnum]
        try:
            raw = read_regular_text(p, p.name, confine_root=run_path)
            obj = strict_json_loads(raw, p.name)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if not isinstance(obj, dict):
            errors.append("%s: ledger root must be a JSON object" % p.name)
            continue
        ledgers[rnum] = obj

    if ledger_path:
        try:
            raw = read_regular_text(ledger_path, str(ledger_path))
            obj = strict_json_loads(raw, str(ledger_path))
        except ValueError as exc:
            errors.append(str(exc))
            return ledgers
        if not isinstance(obj, dict):
            errors.append("%s: ledger root must be a JSON object" % ledger_path)
            return ledgers
        r_field = obj.get("round", max(ledgers) if ledgers else 1)
        if not is_strict_int(r_field) or r_field < 1:
            errors.append("%s: ledger round must be a positive integer, got %r" % (ledger_path, r_field))
            return ledgers
        ledgers[r_field] = obj
    elif not ledgers:
        fallback = eval_dir / "ledger.json"
        if fallback.exists() or fallback.is_symlink():
            try:
                raw = read_regular_text(fallback, "eval/ledger.json", confine_root=run_path)
                obj = strict_json_loads(raw, "eval/ledger.json")
            except ValueError as exc:
                errors.append(str(exc))
                return ledgers
            if not isinstance(obj, dict):
                errors.append("eval/ledger.json: ledger root must be a JSON object")
                return ledgers
            r_field = obj.get("round", 1)
            if not is_strict_int(r_field) or r_field < 1:
                errors.append("eval/ledger.json: round must be a positive integer, got %r" % (r_field,))
                return ledgers
            ledgers[r_field] = obj
        elif design_path:
            try:
                text = read_regular_text(design_path, str(design_path))
            except ValueError as exc:
                errors.append(str(exc))
                return ledgers
            obj = extract_embedded_ledger(text, Path(design_path).name, errors)
            if isinstance(obj, dict):
                r_field = obj.get("round", 1)
                if not is_strict_int(r_field) or r_field < 1:
                    errors.append("Embedded design-ledger:v1: round must be a positive integer, got %r" % (r_field,))
                else:
                    ledgers[r_field] = obj
            elif obj is not None:
                errors.append("Embedded design-ledger:v1 root must be a JSON object")
    return ledgers


def check_forbidden_keys_recursive(node, forbidden, label, errors, path=""):
    if isinstance(node, dict):
        for k, v in node.items():
            full = "%s.%s" % (path, k) if path else k
            if k in forbidden:
                # Allow 'round' strictly on inline_calibration gate where it is schema-defined
                if not (k == "round" and node.get("gate") == "inline_calibration"):
                    errors.append("%s: contains forbidden duplicated key %r at %s" % (label, k, full))
            check_forbidden_keys_recursive(v, forbidden, label, errors, full)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            check_forbidden_keys_recursive(item, forbidden, label, errors, "%s[%d]" % (path, idx))


def expected_hash_for_round(round_num, current_hash, revisions):
    if not revisions:
        return current_hash
    revs = sorted(revisions, key=lambda g: g["after_round"])
    for rev in revs:
        if round_num <= rev["after_round"]:
            return rev["prior_hash"]
    return revs[-1]["new_hash"]


def ledger_base_tier(ledger):
    assumptions = ledger.get("assumptions", [])
    if not isinstance(assumptions, list):
        assumptions = []
    runnable = [
        a for a in assumptions
        if isinstance(a, dict) and in_set(a.get("probeability"), RUNNABLE_PROBEABILITIES)
    ]
    collapsible = ledger.get("collapsible_decisions", [])
    if not isinstance(collapsible, list):
        collapsible = []
    if not runnable and not collapsible:
        return "skip"
    if (
        1 <= len(runnable) <= 3
        and all(a.get("cost_class") == "micro" for a in runnable)
        and all(a.get("probeability") != "synthetic_adversarial" for a in runnable)
        and all(not in_set(a.get("surface"), HIGH_RISK_SURFACES) for a in runnable)
        and not collapsible
    ):
        return "micro"
    return "full"


def compute_monotonic_tier(ledgers, gates, errors):
    best = "skip"
    for rnum in sorted(ledgers):
        t = ledger_base_tier(ledgers[rnum])
        if TIER_RANK[t] > TIER_RANK[best]:
            best = t
    for g in gates:
        if isinstance(g, dict) and g.get("gate") == "skip_override":
            target = g.get("override_tier")
            if not in_set(target, {"micro", "full"}) or not non_empty_str(g.get("reviewer")) or not non_empty_str(g.get("reason")):
                errors.append("Malformed skip_override gate entry: %r" % (g,))
            elif TIER_RANK[target] > TIER_RANK[best]:
                best = target
    return best


def validate_ledger(ledger, rnum, label, expected_hash, contract_slug, errors):
    if not isinstance(ledger, dict):
        errors.append("%s: ledger must be a JSON object" % label)
        return {}
    if ledger.get("schema_version") != "design-ledger/1":
        errors.append("%s: schema_version must be 'design-ledger/1'" % label)
    bad_keys = sorted(FORBIDDEN_LEDGER_KEYS & set(ledger.keys()))
    if bad_keys:
        errors.append("%s: contains forbidden mutable keys: %s" % (label, ", ".join(bad_keys)))
    unk_keys = sorted(set(ledger.keys()) - LEDGER_ALLOWED_KEYS - FORBIDDEN_LEDGER_KEYS)
    if unk_keys:
        errors.append("%s: contains unknown keys: %s" % (label, ", ".join(unk_keys)))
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
        if not in_set(a.get("surface"), VALID_SURFACES):
            errors.append("%s: invalid surface on %s: %r" % (label, aid, a.get("surface")))
        if not isinstance(a.get("finite_domain"), bool):
            errors.append("%s: assumption %s requires boolean finite_domain" % (label, aid))
        if a.get("probeability") == "policy_only" and a.get("surface") != "none":
            errors.append("%s: assumption %s marks live surface '%s' as policy_only" % (label, aid, a.get("surface")))
        if "skip_justification" in a and a["skip_justification"] is not None and not non_empty_str(a["skip_justification"]):
            errors.append("%s: assumption %s skip_justification must be null or non-empty string" % (label, aid))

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


def check_run(run_dir, ledger_path=None, design_path=None, max_rounds_override=None):
    run_path = Path(run_dir)
    errors = []
    warnings = []

    if not run_path.is_dir():
        return ["Run directory does not exist or is not a directory: %s" % run_dir], warnings, {}
    if max_rounds_override is not None and (not is_strict_int(max_rounds_override) or max_rounds_override < 1 or max_rounds_override > 3):
        return ["--max-rounds must be a strict integer in 1..3 (got %r)" % (max_rounds_override,)], warnings, {}

    contract_file = run_path / "CONTRACT_NORMALIZED.json"
    if not (contract_file.exists() or contract_file.is_symlink()):
        return ["Missing CONTRACT_NORMALIZED.json"], warnings, {}
    try:
        contract_raw = read_regular_text(contract_file, "CONTRACT_NORMALIZED.json", confine_root=run_path)
        contract_obj = strict_json_loads(contract_raw, "CONTRACT_NORMALIZED.json")
        chash = canonical_contract_hash(contract_obj)
    except ValueError as exc:
        return [str(exc)], warnings, {}

    contract_source = contract_obj.get("contract_source")
    contract_slug = contract_obj.get("doc_slug")
    contract_baseline_ids = {
        norm_text(b["id"]) for b in contract_obj.get("baselines", []) if isinstance(b, dict) and non_empty_str(b.get("id"))
    }

    # Reject ambiguous coexistence OR complete absence of STATE.json / GATES.json (VC-15, N-12)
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
        if not in_set(state_obj.get("schema_version"), {"design-gates/1", "pipeline-state/1"}):
            errors.append("%s: schema_version must be 'design-gates/1' or 'pipeline-state/1'" % gname)
        check_forbidden_keys_recursive(state_obj, FORBIDDEN_STATE_KEYS, gname, errors)
        unk_sk = sorted(set(state_obj.keys()) - STATE_ALLOWED_TOP_KEYS - FORBIDDEN_STATE_KEYS)
        if unk_sk:
            errors.append("%s: unknown top-level keys: %s" % (gname, ", ".join(unk_sk)))
        if not non_empty_str(state_obj.get("doc_slug")) or state_obj.get("doc_slug") != contract_slug:
            errors.append("%s: doc_slug (%r) != contract doc_slug (%r)" % (gname, state_obj.get("doc_slug"), contract_slug))
        if not in_set(state_obj.get("isolation_mode"), VALID_ISOLATION_MODES):
            errors.append("%s: invalid or missing isolation_mode %r" % (gname, state_obj.get("isolation_mode")))
        if "design_path" in state_obj and state_obj["design_path"] is not None:
            if not non_empty_str(state_obj["design_path"]) or "\x00" in state_obj["design_path"]:
                errors.append("%s: design_path must be a non-empty string without NUL bytes (got %r)" % (gname, state_obj["design_path"]))
        raw_gates = state_obj.get("gates", [])
        if not isinstance(raw_gates, list):
            errors.append("%s: gates must be a list" % gname)
        else:
            for g in raw_gates:
                if not isinstance(g, dict):
                    errors.append("%s: gate entry must be a JSON object" % gname)
                    continue
                gtype = g.get("gate")
                if not in_set(gtype, GATE_ALLOWED_KEYS):
                    errors.append("%s: unknown gate type %r" % (gname, gtype))
                    continue
                unk_g = sorted(set(g.keys()) - GATE_ALLOWED_KEYS[gtype])
                if unk_g:
                    errors.append("%s: gate %r contains disallowed keys: %s" % (gname, gtype, ", ".join(unk_g)))
                if "timestamp_utc" in g and parse_iso_utc(g.get("timestamp_utc")) is None:
                    errors.append("%s: gate %r requires valid ISO-8601 UTC timestamp_utc (got %r)" % (gname, gtype, g.get("timestamp_utc")))
                gates.append(g)
        break

    # Resolve design_path from explicit CLI flag, GATES.json/STATE.json design_path, or STAGE2_DESIGN.md
    design_confine_root = None
    if design_path is None:
        if isinstance(state_obj, dict) and non_empty_str(state_obj.get("design_path")) and "\x00" not in state_obj["design_path"]:
            dp_raw = state_obj["design_path"]
            dp = Path(dp_raw)
            if not dp.is_absolute():
                dp = run_path / dp
            design_path = str(dp)
        else:
            candidate_doc = run_path / "STAGE2_DESIGN.md"
            if candidate_doc.exists() or candidate_doc.is_symlink():
                design_path = str(candidate_doc)
                design_confine_root = run_path

    # Validate human_contract_revision & human_contract_confirmation transitions
    revisions = []
    for g in gates:
        if g.get("gate") in {"human_contract_revision", "human_contract_confirmation"}:
            if not (
                is_strict_int(g.get("after_round"))
                and g["after_round"] >= 0
                and is_sha256(g.get("prior_hash"))
                and is_sha256(g.get("new_hash"))
                and non_empty_str(g.get("approved_by"))
                and non_empty_str(g.get("reason"))
            ):
                errors.append("Malformed %s gate entry" % g.get("gate"))
            elif g["prior_hash"] == g["new_hash"]:
                errors.append("%s: no-op hash transition (prior_hash == new_hash) is forbidden" % g.get("gate"))
            else:
                revisions.append(g)

    if revisions:
        revs_sorted = sorted(revisions, key=lambda x: x["after_round"])
        for i in range(1, len(revs_sorted)):
            if revs_sorted[i]["prior_hash"] != revs_sorted[i - 1]["new_hash"]:
                errors.append("Contract hash transition chain broken between revisions")
            if revs_sorted[i]["after_round"] < revs_sorted[i - 1]["after_round"]:
                errors.append("Contract revision after_round not monotonic")
        if revs_sorted[-1]["new_hash"] != chash:
            errors.append("Contract revision final new_hash != current CONTRACT_NORMALIZED.json hash")

    # Anchor sealed_contract_hash strictly to initial seal H0
    if state_obj is not None:
        sealed = state_obj.get("sealed_contract_hash")
        expected_initial = expected_hash_for_round(0, chash, revisions)
        if not is_sha256(sealed):
            errors.append("%s: missing or invalid sealed_contract_hash" % state_name)
        elif sealed != expected_initial:
            errors.append("%s: contract_drift (sealed_contract_hash %s != initial sealed hash %s)" % (state_name, sealed, expected_initial))

    ledgers = load_round_ledgers(run_path, ledger_path, design_path, errors)
    if not ledgers:
        return errors + ["No ledger found (expected eval/LEDGER_R<r>.json, eval/ledger.json, or embedded design-ledger:v1)"], warnings, {}

    eval_dir = run_path / "eval"
    witness_map = scan_round_files(eval_dir, "EVAL_WITNESS_R", run_path, errors)
    raw_witnesses = [(rnum, witness_map[rnum]) for rnum in sorted(witness_map)]

    for rev in revisions:
        if rev["after_round"] > len(raw_witnesses):
            errors.append(
                "%s: after_round (%d) exceeds completed witness count (%d)"
                % (rev.get("gate"), rev["after_round"], len(raw_witnesses))
            )

    if len(raw_witnesses) >= 2:
        for rnum, _ in raw_witnesses:
            if rnum not in ledgers:
                errors.append("Missing immutable per-round ledger eval/LEDGER_R%d.json required for cross-round diff" % rnum)

    ledgers_assumptions = {}
    for rnum in sorted(ledgers):
        exp_h = expected_hash_for_round(rnum, chash, revisions)
        ledgers_assumptions[rnum] = validate_ledger(
            ledgers[rnum], rnum, "LEDGER_R%d" % rnum, exp_h, contract_slug, errors
        )

    latest_ledger_round = max(ledgers)
    latest_ledger = ledgers[latest_ledger_round]
    latest_assumptions = ledgers_assumptions.get(latest_ledger_round, {})

    effective_tier = compute_monotonic_tier(ledgers, gates, errors)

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
            if effective_tier != "skip":
                errors.append(
                    "skip_spot_check(live_surfaces_found=false) rejected on runnable tier '%s' (cannot bypass Stage 3 without human skip_falsification_waiver)"
                    % effective_tier
                )
            else:
                valid_clean_spot = True

    has_skip_waiver = any(
        g.get("gate") == "skip_falsification_waiver"
        and non_empty_str(g.get("approved_by"))
        and non_empty_str(g.get("reason"))
        and parse_iso_utc(g.get("timestamp_utc")) is not None
        for g in gates
    )

    # Reject runnable tier with 0 rounds and no human skip_falsification_waiver
    if effective_tier != "skip" and not raw_witnesses and not has_skip_waiver:
        errors.append(
            "Runnable tier '%s' has 0 witness rounds and no human skip_falsification_waiver"
            % effective_tier
        )

    # Check skip-tier per-surface skip_justification
    if effective_tier == "skip":
        for aid, a in latest_assumptions.items():
            if a.get("surface") != "none" and not non_empty_str(a.get("skip_justification")):
                errors.append(
                    "LEDGER_R%d: skip-tier assumption %s declares live surface '%s' without per-assumption skip_justification"
                    % (latest_ledger_round, aid, a.get("surface"))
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

    eliminated_sets = {}  # canon_mid -> set((round, witness_id))
    elim_raw_names = {}  # canon_mid -> original mechanism_id
    elim_witness_meta = {}  # witness_id -> (round, mechanism_id, assumption_id, severity)
    retracted_wids = set()  # set((round, witness_id))
    global_probe_ids = set()
    primary_evidence_probes = {}  # probe_id -> round (real_measurement/replay_simulation + passed NC)
    confirmed_by_round = {}
    prev_unelim_blocking_sigs = set()
    prev_blocking_falsified_counts = []
    collapsed_all = set()
    rounds = []
    first_mode = None

    for idx, (rnum, rf) in enumerate(raw_witnesses, 1):
        try:
            w_raw = read_regular_text(rf, rf.name, confine_root=run_path)
            w = strict_json_loads(w_raw, rf.name)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if not isinstance(w, dict):
            errors.append("%s: witness root must be a JSON object" % rf.name)
            continue
        rounds.append(w)

        # Strict witness key allowlist + required keys (VC-08)
        missing_wk = sorted(WITNESS_REQUIRED_KEYS - set(w.keys()))
        if missing_wk:
            errors.append("%s: missing required witness key(s): %s" % (rf.name, ", ".join(missing_wk)))
        extra_wk = sorted(set(w.keys()) - WITNESS_REQUIRED_KEYS)
        if extra_wk:
            errors.append("%s: disallowed witness key(s): %s" % (rf.name, ", ".join(extra_wk)))

        if idx >= 2 and not in_set(rounds[idx - 2].get("verdict"), ROUTING_VERDICTS):
            has_rev_after_prev = any(rev["after_round"] == idx - 1 for rev in revisions)
            if not has_rev_after_prev:
                errors.append(
                    "%s: witness round %d appeared after non-routing round %d verdict %r without contract revision(after_round=%d)"
                    % (rf.name, idx, idx - 1, rounds[idx - 2].get("verdict"), idx - 1)
                )
        wr = w.get("round")
        if rnum != idx or not is_strict_int(wr) or wr != idx:
            errors.append("%s: expected contiguous strict-int round %d, got filename=%d field=%r" % (rf.name, idx, rnum, wr))
        if w.get("schema_version") != "design-witness/1":
            errors.append("%s: schema_version must be 'design-witness/1'" % rf.name)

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

        # baseline_refs & budget_declared & design_sha256 format (VC-08, VC-07, N-16)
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

        exp_h = expected_hash_for_round(idx, chash, revisions)
        if w.get("contract_hash") != exp_h:
            errors.append("%s: contract_drift (witness contract_hash != expected %s)" % (rf.name, exp_h))

        # delta_carried_from_round typed on ALL verdicts (VC-13)
        carried_from = w.get("delta_carried_from_round")
        if carried_from is not None:
            if not (is_strict_int(carried_from) and 1 <= carried_from < idx):
                errors.append("%s: delta_carried_from_round must be null or strict integer in 1..%d (got %r)" % (rf.name, idx - 1, carried_from))

        # Validate what_was_not_exercised format on every witness (VC-02, N-03)
        if not is_valid_what_was_not_exercised(w.get("what_was_not_exercised")):
            errors.append("%s: what_was_not_exercised must be a non-empty list of descriptive strings (>= 10 visible non-whitespace chars and >= 2 distinct words each)" % rf.name)

        verdict = w.get("verdict")
        if not in_set(verdict, VERDICTS):
            errors.append("%s: invalid verdict %r" % (rf.name, verdict))
        halt_reason = w.get("halt_reason")
        if verdict == "TERMINAL_HALT_ESCALATE":
            if not in_set(halt_reason, HALT_REASONS):
                errors.append("%s: TERMINAL_HALT_ESCALATE requires valid halt_reason, got %r" % (rf.name, halt_reason))
        elif halt_reason is not None:
            errors.append("%s: halt_reason must be null when verdict != TERMINAL_HALT_ESCALATE" % rf.name)

        tier_cap = 0 if effective_tier == "skip" else (2 if effective_tier == "micro" else 3)
        if max_rounds_override is not None:
            tier_cap = min(tier_cap, max_rounds_override)
        if iso == "degraded_single_context":
            tier_cap = min(tier_cap, 1)
        if idx > tier_cap:
            errors.append("%s: round %d exceeds cap %d (tier=%s, isolation=%s)" % (rf.name, idx, tier_cap, effective_tier, iso))
        if idx == tier_cap and in_set(verdict, ROUTING_VERDICTS):
            errors.append("%s: round cap %d reached; routing %s forbidden (must TERMINAL_HALT_ESCALATE)" % (rf.name, tier_cap, verdict))
        if iso == "degraded_single_context" and in_set(verdict, {"CONVERGED", "INLINE_CALIBRATION"}):
            errors.append("%s: degraded_single_context cannot emit %s (must cap at TERMINAL_HALT_ESCALATE with single_context_cap)" % (rf.name, verdict))

        l_for_round = ledgers.get(idx) if idx in ledgers else (latest_ledger if len(raw_witnesses) == 1 else {})
        a_for_round = ledgers_assumptions.get(idx) if idx in ledgers_assumptions else (ledgers_assumptions[latest_ledger_round] if len(raw_witnesses) == 1 else {})

        # Validate probes FIRST so retractions can be verified before cross-round diff
        raw_probes = w.get("probes")
        if not isinstance(raw_probes, list):
            errors.append("%s: probes must be a list" % rf.name)
            raw_probes = []

        probes_by_id = {}
        blocking_sigs_with_mech = []  # list of (norm_sig, mechanism_id_or_None)
        blocking_falsified = 0
        blocking_blocked = 0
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

            if not in_set(p.get("witness_class"), VALID_WITNESS_CLASSES):
                errors.append("%s: probe %s invalid witness_class %r" % (rf.name, pid, p.get("witness_class")))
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

            if in_set(etag, {"real_measurement", "replay_simulation"}) and nc.get("passed") is True and outcome != "BLOCKED":
                primary_evidence_probes[pid] = idx

            if outcome == "FALSIFIED":
                any_falsified += 1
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

        confirmed_by_round[idx] = confirmed_this_round

        # Process retractions BEFORE cross-round diff & monotonic elimination check (VC-03, E2E-06, N-07)
        raw_retr = w.get("retractions")
        if not isinstance(raw_retr, list):
            errors.append("%s: retractions must be a list" % rf.name)
            raw_retr = []
        for ret in raw_retr:
            if not isinstance(ret, dict) or set(ret.keys()) != {"retracted_witness_id", "proof_probe_id", "reason"}:
                errors.append("%s: malformed retraction entry %r (requires exact keys retracted_witness_id, proof_probe_id, reason)" % (rf.name, ret))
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
            orig_round, orig_mid, orig_aid, orig_sev = elim_witness_meta[wid]
            p_aid = proof_p.get("assumption_id")
            p_aid_str = p_aid if isinstance(p_aid, str) else ""
            p_entry = a_for_round.get(p_aid_str) if p_aid_str in a_for_round else None
            p_finite = (p_entry.get("finite_domain") is True) if isinstance(p_entry, dict) else False
            if not probe_admissible_for_certification(proof_p.get("evidence_tag"), p_finite):
                errors.append("%s: retraction %r proof_probe_id %r uses inadmissible evidence_tag %r" % (rf.name, wid, ppid, proof_p.get("evidence_tag")))
                continue
            # Bind proof probe strictly to (assumption_id, mechanism_id), same mechanism_id, or OMITTED-retract-<wid> at >= orig_sev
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
                    "%s: retraction %r proof_probe_id %r is unrelated to retracted witness (must target (assumption %r, mechanism %r), mechanism %r at >= %s severity, or 'OMITTED-retract-%s')"
                    % (rf.name, wid, ppid, orig_aid, orig_mid, orig_mid, orig_sev, wid)
                )
                continue
            retracted_wids.add((orig_round, wid))

        # Monotonic elimination check on BOTH mechanism_ids and assumptions[].mechanism_id (canonicalized: N-14)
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

        # Cross-round ledger downgrade audit aligned strictly with spec + primary-evidence channel (VC-20)
        if idx >= 2 and (idx - 1) in ledgers and idx in ledgers:
            prev_l = ledgers[idx - 1]
            curr_l = ledgers[idx]
            prev_a = ledgers_assumptions[idx - 1]
            curr_a = ledgers_assumptions[idx]
            # Collect valid downgrade_justifications backed by prior-round primary evidence
            justified_downgrades = set()
            raw_djs = curr_l.get("downgrade_justifications")
            for dj in (raw_djs if isinstance(raw_djs, list) else []):
                if isinstance(dj, dict):
                    ewid = dj.get("evidence_witness_id")
                    if non_empty_str(ewid) and ewid in primary_evidence_probes and primary_evidence_probes[ewid] < idx:
                        if non_empty_str(dj.get("assumption_id")) and non_empty_str(dj.get("field")):
                            justified_downgrades.add((dj["assumption_id"], dj["field"]))
                    elif non_empty_str(ewid):
                        errors.append(
                            "LEDGER_R%d: downgrade_justification for %s cites invalid or non-primary evidence_witness_id %r"
                            % (idx, dj.get("assumption_id"), ewid)
                        )

            prev_cdecs = [d for d in (prev_l.get("collapsible_decisions") or []) if isinstance(d, str)] if isinstance(prev_l.get("collapsible_decisions"), list) else []
            curr_cdecs = {d for d in (curr_l.get("collapsible_decisions") or []) if isinstance(d, str)} if isinstance(curr_l.get("collapsible_decisions"), list) else set()
            for dec_id in prev_cdecs:
                if dec_id not in curr_cdecs and dec_id not in collapsed_all:
                    errors.append("LEDGER_R%d: uncollapsed collapsible_decision %r silently deleted from LEDGER_R%d" % (idx, dec_id, idx - 1))
            for aid, pa in prev_a.items():
                pa_mid = pa.get("mechanism_id")
                if isinstance(pa_mid, str) and canonical_id(pa_mid) in active_elim_canon:
                    continue
                if aid not in curr_a:
                    if (aid, "deleted") not in justified_downgrades:
                        errors.append("LEDGER_R%d: surviving assumption %s silently deleted from LEDGER_R%d" % (idx, aid, idx - 1))
                else:
                    ca = curr_a[aid]
                    if safe_sev_rank(ca.get("severity"), 0) < safe_sev_rank(pa.get("severity"), 0):
                        if (aid, "severity") not in justified_downgrades:
                            errors.append("LEDGER_R%d: assumption %s silently downgraded severity (%s -> %s)" % (idx, aid, pa.get("severity"), ca.get("severity")))
                    if in_set(pa.get("probeability"), RUNNABLE_PROBEABILITIES) and not in_set(ca.get("probeability"), RUNNABLE_PROBEABILITIES):
                        if (aid, "probeability") not in justified_downgrades:
                            errors.append("LEDGER_R%d: assumption %s silently downgraded from runnable to %s" % (idx, aid, ca.get("probeability")))
                    if pa.get("finite_domain") is False and ca.get("finite_domain") is True:
                        if (aid, "finite_domain") not in justified_downgrades:
                            errors.append("LEDGER_R%d: assumption %s silently flipped finite_domain false -> true" % (idx, aid))

        # Collapsed decisions validation (VC-13: decision_id must exist in ledger!)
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
            cp = probes_by_id[cd["witness_id"]]
            cp_aid = cp.get("assumption_id")
            cp_entry = a_for_round.get(cp_aid) if isinstance(cp_aid, str) and cp_aid in a_for_round else None
            cp_finite = (cp_entry.get("finite_domain") is True) if isinstance(cp_entry, dict) else False
            if cp.get("outcome") == "BLOCKED" or safe_dict(cp.get("negative_control")).get("passed") is not True or not probe_admissible_for_certification(cp.get("evidence_tag"), cp_finite):
                errors.append("%s: collapsed_decisions entry %r references inadmissible probe %s (requires non-BLOCKED, passed negative control, and admissible non-toy evidence_tag)" % (rf.name, cd["decision_id"], cd["witness_id"]))
            else:
                if cd["decision_id"] not in collapsed_all:
                    newly_collapsed += 1
                collapsed_all.add(cd["decision_id"])

        # Process eliminated_mechanisms strictly (VC-12)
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
            ep = probes_by_id.get(wid)
            if not isinstance(ep, dict):
                errors.append("%s: eliminated_mechanisms witness_id %r not in probes[]" % (rf.name, wid))
                continue
            ep_aid = ep.get("assumption_id")
            if not isinstance(ep_aid, str) or ep_aid not in a_for_round:
                errors.append("%s: eliminated_mechanisms witness_id %r must target a listed assumption on %r (not %r)" % (rf.name, wid, mid, ep_aid))
                continue
            ep_a = a_for_round[ep_aid]
            if ep_a.get("mechanism_id") != mid:
                errors.append("%s: eliminated_mechanisms witness_id %r targets mechanism %r, not %r" % (rf.name, wid, ep_a.get("mechanism_id"), mid))
                continue
            if not in_set(ep_a.get("severity"), {"blocking", "substantive"}):
                errors.append("%s: eliminated_mechanisms witness_id %r targets minor assumption %r (requires blocking or substantive)" % (rf.name, wid, ep_aid))
                continue
            if ep.get("outcome") != "FALSIFIED" or safe_dict(ep.get("negative_control")).get("passed") is not True:
                errors.append("%s: eliminated_mechanisms witness_id %r must be FALSIFIED with passed negative control" % (rf.name, wid))
                continue
            if not probe_admissible_for_certification(ep.get("evidence_tag"), ep_a.get("finite_domain")):
                errors.append("%s: eliminated_mechanisms witness_id %r uses inadmissible evidence_tag %r (permanent elimination forbids toy_model/not_run)" % (rf.name, wid, ep.get("evidence_tag")))
                continue
            cmid = canonical_id(mid)
            eliminated_sets.setdefault(cmid, set()).add((idx, wid))
            elim_raw_names.setdefault(cmid, mid)
            elim_witness_meta[wid] = (idx, mid, ep_aid, ep_a.get("severity"))
            round_eliminated_mechs.add(cmid)

        # Non-Thrash (VC-10, VC-21, VC-11) & Round-2/3 full-tier decrease gates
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
        if idx == 2 and effective_tier == "full" and in_set(verdict, ROUTING_VERDICTS):
            if not (0 < blocking_falsified < prev_blocking_falsified_counts[0]):
                errors.append("%s: round_3_gate_violation: Round 2 cannot route %s without strict blocking FALSIFIED decrease R1(%d)->R2(%d)" % (rf.name, verdict, prev_blocking_falsified_counts[0], blocking_falsified))
        if idx == 3 and effective_tier == "full" and len(prev_blocking_falsified_counts) >= 2:
            if not (0 < prev_blocking_falsified_counts[1] < prev_blocking_falsified_counts[0]):
                errors.append("%s: round_3_gate_violation: Round 3 unlocked without strict blocking FALSIFIED decrease R1(%d)->R2(%d)" % (rf.name, prev_blocking_falsified_counts[0], prev_blocking_falsified_counts[1]))

        # Retain ONLY signatures from UNELIMINATED mechanisms for next round's Non-Thrash (VC-21)
        prev_unelim_blocking_sigs = {
            sig for sig, mid in blocking_sigs_with_mech
            if mid is None or canonical_id(mid) not in round_eliminated_mechs
        }
        prev_blocking_falsified_counts.append(blocking_falsified)

        # Compute confirmed coverage for this round (used by CONVERGED/INLINE_CALIBRATION and VC-11 halt_reason check)
        carried_ids = set()
        if carried_from is not None and is_strict_int(carried_from):
            if carried_from in confirmed_by_round and carried_from in ledgers and idx in ledgers:
                for aid, (c_hash_prev, c_fp_prev) in confirmed_by_round[carried_from].items():
                    if aid in a_for_round and c_hash_prev == exp_h and assumption_fingerprint(a_for_round[aid]) == c_fp_prev:
                        cm = canonical_id(a_for_round[aid].get("mechanism_id"))
                        if cm not in active_elim_canon:
                            carried_ids.add(aid)
            elif in_set(verdict, {"CONVERGED", "INLINE_CALIBRATION"}):
                errors.append("%s: invalid delta_carried_from_round %r (requires earlier round with immutable ledger)" % (rf.name, carried_from))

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
            and (effective_tier == "skip" or bool(probes_by_id))
        )

        # Contract confirmation status IN FORCE AT ROUND idx (N-06: later confirmation cannot retroactively validate earlier round)
        confirmed_only_later = any(
            g.get("gate") == "human_contract_confirmation" and g["after_round"] >= idx
            for g in revisions
        )
        is_confirmed_at_round = (contract_source == "human_confirmed") and not confirmed_only_later

        # Mandated halt_reason checks on all-pass capped halts (VC-11)
        if verdict == "TERMINAL_HALT_ESCALATE" and all_round_blocking_confirmed:
            if iso == "degraded_single_context" and halt_reason != "single_context_cap":
                errors.append(
                    "%s: degraded_single_context all-pass halt requires halt_reason='single_context_cap' (got %r)"
                    % (rf.name, halt_reason)
                )
            elif iso != "degraded_single_context" and not is_confirmed_at_round and halt_reason != "unconfirmed_contract":
                errors.append(
                    "%s: unconfirmed contract all-pass halt requires halt_reason='unconfirmed_contract' (got %r)"
                    % (rf.name, halt_reason)
                )

        if in_set(verdict, {"CONVERGED", "INLINE_CALIBRATION"}):
            if not is_confirmed_at_round:
                errors.append(
                    "%s: %s forbidden under unconfirmed contract_source at round %d (must TERMINAL_HALT_ESCALATE with unconfirmed_contract)"
                    % (rf.name, verdict, idx)
                )
            if blocking_falsified > 0 or blocking_blocked > 0:
                errors.append("%s: %s invalid with %d blocking FALSIFIED and %d blocking BLOCKED probes" % (rf.name, verdict, blocking_falsified, blocking_blocked))
            if effective_tier != "skip" and not probes_by_id:
                errors.append("%s: %s on %s tier requires >= 1 executed probe" % (rf.name, verdict, effective_tier))
            missing = sorted(req_blocking_round - confirmed_all)
            if missing:
                errors.append("%s: %s invalid; unconfirmed runnable blocking assumptions: %s" % (rf.name, verdict, ", ".join(missing)))
            remaining_dec_round = sorted(declared_decs - collapsed_all)
            if remaining_dec_round:
                errors.append("%s: %s invalid with remaining collapsible decisions: %s" % (rf.name, verdict, ", ".join(remaining_dec_round)))

    # Evaluate convergence strictly against latest_ledger
    latest_verdict = rounds[-1].get("verdict") if rounds else None
    latest_halt = rounds[-1].get("halt_reason") if rounds else None
    post_contract_revised = bool(rounds and rounds[-1].get("contract_hash") != chash)
    latest_raw_decs = latest_ledger.get("collapsible_decisions", [])
    latest_decs_set = {d for d in latest_raw_decs if isinstance(d, str)} if isinstance(latest_raw_decs, list) else set()
    remaining_collapsible = sorted(latest_decs_set - collapsed_all)
    stale_ledger = bool(rounds and latest_ledger_round > len(rounds))

    if in_set(latest_verdict, {"CONVERGED", "INLINE_CALIBRATION"}):
        if stale_ledger:
            errors.append(
                "Convergence invalid: latest ledger LEDGER_R%d is newer than last witness EVAL_WITNESS_R%d"
                % (latest_ledger_round, len(rounds))
            )
        if remaining_collapsible:
            errors.append(
                "Convergence invalid against latest ledger LEDGER_R%d: remaining collapsible decisions: %s"
                % (latest_ledger_round, ", ".join(remaining_collapsible))
            )
        latest_req_blocking = {
            aid for aid, a in latest_assumptions.items()
            if a.get("severity") == "blocking" and in_set(a.get("probeability"), RUNNABLE_PROBEABILITIES)
        }
        last_round_confirmed = set(confirmed_by_round.get(len(rounds), {}).keys())
        # Include valid delta carry from latest witness if applicable
        if rounds and not stale_ledger:
            lw = rounds[-1]
            lcf = lw.get("delta_carried_from_round")
            if is_strict_int(lcf) and lcf in confirmed_by_round and lcf < len(rounds):
                lw_exp_h = expected_hash_for_round(len(rounds), chash, revisions)
                active_elim_end = {cm for cm, wset in eliminated_sets.items() if wset - retracted_wids}
                for aid, (c_hash_prev, c_fp_prev) in confirmed_by_round[lcf].items():
                    if aid in latest_assumptions and c_hash_prev == lw_exp_h and assumption_fingerprint(latest_assumptions[aid]) == c_fp_prev:
                        if canonical_id(latest_assumptions[aid].get("mechanism_id")) not in active_elim_end:
                            last_round_confirmed.add(aid)
        missing_latest = sorted(latest_req_blocking - last_round_confirmed)
        if missing_latest:
            errors.append(
                "Convergence invalid against latest ledger LEDGER_R%d: unconfirmed runnable blocking assumptions: %s"
                % (latest_ledger_round, ", ".join(missing_latest))
            )

    # FP condition 5: design_sha256 verification applies strictly at convergence (E2E-05 / VC-07 / N-10 / N-13)
    if rounds and in_set(latest_verdict, {"CONVERGED", "INLINE_CALIBRATION"}):
        if design_disk_sha is None:
            errors.append(
                "Cannot verify FP condition 5 (design_sha256 matches spec on disk): pass --design <path>, place STAGE2_DESIGN.md in <run-dir>, or set design_path in GATES.json/STATE.json"
            )
        else:
            cur_sha = rounds[-1].get("design_sha256")
            bridge_gates = [g for g in gates if in_set(g.get("gate"), POST_CONVERGENCE_DIGEST_GATES)]
            # Validate strict non-duplicate ordering: [inline_calibration] -> [polish_r1] -> [polish_r2] (N-13)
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
                    "Invalid post-convergence polish/calibration gate order or duplication: %r (expected subset of [inline_calibration, polish_r1, polish_r2] in order)"
                    % (bridge_names,)
                )
            if latest_verdict == "INLINE_CALIBRATION":
                if not bridge_gates or bridge_gates[0].get("gate") != "inline_calibration":
                    if cur_sha != design_disk_sha or any(g.get("gate") in {"polish_r1", "polish_r2"} for g in bridge_gates):
                        errors.append("INLINE_CALIBRATION requires an inline_calibration gate before polish or document edits")
            elif latest_verdict == "CONVERGED":
                if any(g.get("gate") == "inline_calibration" for g in bridge_gates):
                    errors.append("inline_calibration gate is forbidden after CONVERGED verdict")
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

    # Derive effective_falsification_state in strict precedence order
    if effective_tier != "skip" and not rounds:
        eff_state = "draft-unprobed" if has_skip_waiver else "in-progress"
    elif effective_tier == "skip":
        eff_state = "not-applicable" if (valid_clean_spot and not errors) else ("draft-unprobed" if has_skip_waiver else "in-progress")
    elif post_contract_revised or stale_ledger:
        eff_state = "in-progress"
    elif in_set(latest_verdict, {"CONVERGED", "INLINE_CALIBRATION"}) and not errors and not remaining_collapsible:
        eff_state = "converged-%s" % effective_tier
    elif latest_verdict == "TERMINAL_HALT_ESCALATE":
        eff_state = "blocked" if in_set(latest_halt, {"env_blocked", "no_execution_surface", "budget_cap"}) else "bounded-stop"
    else:
        eff_state = "in-progress"

    derived = {
        "contract_hash": chash,
        "effective_tier": effective_tier,
        "effective_falsification_state": eff_state,
        "rounds_completed": len(rounds),
        "latest_verdict": latest_verdict,
        "remaining_collapsible_decisions": remaining_collapsible,
        "active_eliminated_mechanisms": sorted(
            elim_raw_names.get(cm, cm) for cm, wset in eliminated_sets.items() if wset - retracted_wids
        ),
    }
    return errors, warnings, derived


def main():
    parser = argparse.ArgumentParser(description="Validate verification-contracts/1 artifacts.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_hash = sub.add_parser("hash-contract", help="Compute canonical contract_hash")
    p_hash.add_argument("contract")

    p_run = sub.add_parser("check-run", help="Validate run directory artifacts and derive state")
    p_run.add_argument("run_dir")
    p_run.add_argument("--ledger", default=None)
    p_run.add_argument("--design", default=None)
    p_run.add_argument("--max-rounds", type=int, default=None)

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
    if args.cmd == "check-run":
        try:
            errs, warns, derived = check_run(args.run_dir, args.ledger, args.design, args.max_rounds)
        except (ValueError, OSError, UnicodeDecodeError, RecursionError) as exc:
            errs, warns, derived = ["Malformed input error: %s" % exc], [], {}
        print(json.dumps({"ok": not errs, "errors": errs, "warnings": warns, "derived": derived}, indent=2, sort_keys=True))
        return 1 if errs else 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
