#!/usr/bin/env python3
"""Shared pure-stdlib contract, surface, gate, binding, and eval-guard policy (Python 3.8+).

Single source of truth copied byte-identical into both:
  - design-falsification/scripts/_contract_policy.py
  - research-design-pipeline/scripts/_contract_policy.py

Implements the clean-break v2 declarative schemas (zero v1/1.1 compatibility shims,
zero executable command fields in public bindings, 2-track standard|rigorous policy,
9-value precedence-governed surface enum, uniform 9-field contract hashing,
exhaustive human-authority gate registry, and epoch-aware bounded eval/ guard).
"""

from datetime import datetime
import hashlib
import html
import json
import math
import os
from pathlib import Path
import re
import stat
import unicodedata

CONTRACT_SCHEMA_VERSION = "design-contract/2"
LEDGER_SCHEMA_VERSION = "design-ledger/2"
WITNESS_SCHEMA_VERSION = "design-witness/2"
GATES_SCHEMA_VERSION = "design-gates/2"
STATE_SCHEMA_VERSION = "pipeline-state/2"
BINDING_SCHEMA_VERSION = "pipeline-binding/2"
PROBE_MANIFEST_SCHEMA_VERSION = "probe-manifest/1"

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z", re.ASCII)
ISO_UTC_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]00:00)\Z",
    re.ASCII,
)
ASCII_WS_RE = re.compile(r"[ \t\r\n]+")

GLOBAL_HARD_CAP_ROUNDS = 3
MAX_COST_CAP_USD = 10000.0
MAX_SURFACE_PATTERNS = 64
MAX_SURFACE_PATTERN_LEN = 64
EVAL_GUARD_MAX_DEPTH = 4
EVAL_JSON_SIZE_CAP = 1_000_000

# Two-track policy: standard | rigorous (strictly monotonic)
VALID_TRACKS = ("standard", "rigorous")
TRACK_RANK = {"standard": 0, "rigorous": 1}

VALID_THREAT_MODELS = ("benign_bugs", "agent_shortcuts", "hostile_untrusted_code")
THREAT_RANK = {
    "benign_bugs": 0,
    "agent_shortcuts": 1,
    "hostile_untrusted_code": 2,
}

VALID_POLISH_MODES = {"single_pass_validated", "two_pass_fresh"}
VALID_ISOLATION_MODES = {
    "cross_family_fresh",
    "same_family_fresh",
    "human_brokered_fresh",
    "degraded_single_context",
}
VALID_MODES = {"pipeline", "standalone"}
VALID_CONTRACT_SOURCES = {
    "human_confirmed",
    "extracted_unconfirmed",
    "provisional_partial",
}
VALID_LIFECYCLE_STATES = {
    "ACTIVE",
    "PARKED_AWAITING_HUMAN",
    "TERMINAL_COMPLETE",
    "TERMINAL_HALT",
    "TERMINAL_ABANDONED",
}

# 9-value orthogonal surface enum with normative highest-risk precedence:
# H_HOSTILE > H_NONHOSTILE > NON_H
H_HOSTILE_SURFACES = {
    "isolation_and_authz",
    "memory_and_soundness",
    "cryptography",
}
H_NONHOSTILE_SURFACES = {
    "concurrency_and_state",
    "network_and_rpc",
}
NON_H_SURFACES = {
    "interface_and_schema",
    "storage_and_runtime",
    "external_integration",
    "policy_only",
}
HIGH_RISK_SURFACES = H_HOSTILE_SURFACES | H_NONHOSTILE_SURFACES
VALID_SURFACES = HIGH_RISK_SURFACES | NON_H_SURFACES
SURFACE_PRECEDENCE = {"NON_H": 0, "H_NONHOSTILE": 1, "H_HOSTILE": 2}

# Conditional NON_H domain terms requiring non-empty non_h_surface_justification
NON_H_CONDITIONAL_SURFACES = {"storage_and_runtime", "interface_and_schema"}
NON_H_CONDITIONAL_DOMAIN_RE = re.compile(
    r"\b(?:compiler|codegen|toolchain|rustc|llvm|kernel|syscall|filesystem|sqlite|database|postgres)\b",
    re.IGNORECASE,
)

# Built-in universal public hostile tokens (linear-time path:/word: matcher)
BUILTIN_HOSTILE_TOKENS = (
    "path:trusted/",
    "path:/tcb/",
    "word:tcb",
    "word:kernel",
    "word:sandbox",
    "word:bwrap",
    "word:vmex",
    "word:vmm",
    "word:jit",
    "word:crypto",
    "word:pentest",
    "word:soundness",
    "word:opsem",
    "word:miri",
    "word:unsafe",
    "word:benchmark-gaming",
)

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
    "style_or_formatting",
}
VALID_OUTCOMES = {"CONFIRMED", "FALSIFIED", "BLOCKED"}
VALID_EVIDENCE_TAGS = {
    "real_measurement",
    "replay_simulation",
    "bounded_search",
    "toy_model",
    "not_run",
}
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
    "track_round_cap_reached",
    "non_decreasing_blocking_plateau",
    "non_thrash_triggered",
    "single_context_cap",
    "env_blocked",
    "budget_cap",
    "no_execution_surface",
}
RECOVERABLE_ROUND_HALT_REASONS = {
    "track_round_cap_reached",
    "non_decreasing_blocking_plateau",
}

# Closed 11-key design-contract/2 schema and unambiguous 9-field hash domain
CONTRACT_REQUIRED_KEYS = {
    "schema_version",
    "doc_slug",
    "contract_source",
    "risk_track",
    "threat_model",
    "threat_model_exclusions",
    "rigorous_surface_patterns",
    "track_profiles_sealed",
    "baselines",
    "obligations",
    "exclusions",
}
CONTRACT_ALLOWED_KEYS = CONTRACT_REQUIRED_KEYS
CONTRACT_HASH_FIELDS = (
    "baselines",
    "contract_source",
    "exclusions",
    "obligations",
    "rigorous_surface_patterns",
    "risk_track",
    "threat_model",
    "threat_model_exclusions",
    "track_profiles_sealed",
)

TRACK_PROFILE_SEALED_KEYS = {
    "max_rounds",
    "micro_max_runnable",
    "micro_wall_cap_min",
    "polish_mode",
}
TRACK_PROFILE_BINDING_KEYS = TRACK_PROFILE_SEALED_KEYS | {
    "falsifier_model_role",
    "defer_layer1_until_stage4",
}

# Closed top-level and nested keys for pipeline-binding/2 (Option C: 0 executable keys)
BINDING_TOP_ALLOWLIST = {
    "schema_version",
    "project_name",
    "scratch_root",
    "authority_policy",
    "models",
    "probe_constraints",
    "pre_stage1_hooks",
    "extra_banned_layer1_patterns",
    "post_delivery_handoff",
    "rigorous_surface_patterns",
    "track_profiles",
    "parallel_probes",
    "shared_ground",
}
AUTHORITY_POLICY_REQUIRED = {
    "allow_production_code_edits": False,
    "allow_git_push_or_pr": False,
    "allow_external_issue_creation": False,
    "allow_waive_negative_controls": False,
    "allow_toy_certifies_real": False,
    "allow_skip_polish": False,
}
MODELS_ALLOWLIST = {
    "researcher",
    "architect",
    "falsifier_micro",
    "falsifier_full",
    "polish_r1",
    "polish_r2",
}
PROBE_CONSTRAINTS_ALLOWLIST = {
    "max_rounds",
    "max_synthetic_cases",
    "estimated_cost_cap_usd",
    "excluded_paths",
}
PRE_STAGE1_ALLOWLIST = {"corpus_binding"}
HANDOFF_ALLOWLIST = {
    "target_doc_dir",
    "stakeholder_review_hook",
    "persistence_notes",
}
PARALLEL_PROBES_ALLOWLIST = {
    "enabled",
    "max_concurrency",
    "max_shared_cli_concurrency",
    "per_probe_timeout_sec",
}
SHARED_GROUND_ALLOWLIST = {
    "enabled",
    "default_ttl_hours",
    "require_dep_cone_sha",
    "require_binary_sha",
}
FORBIDDEN_EXECUTABLE_KEYS = {
    "readonly_commands",
    "execution_wrapper",
    "post_polish_validators",
    "command_execution_trust",
    "commands",
    "command",
    "hooks",
    "shell",
    "exec",
    "exec_cmd",
    "scripts",
    "validators",
}
FORBIDDEN_UNHASHED_BINDING_KEYS = {
    "default_track",
    "default_threat_model",
}

# Closed gate registry synchronized identically across both validators.
# Zero skip_polish_waiver and zero polish_author_validated.
GATE_ALLOWED_KEYS = {
    # 6 Human-Authority Gates (every gate carrying approved_by)
    "human_track_confirmation": {
        "gate",
        "approved_by",
        "declared_track",
        "declared_threat",
        "contract_hash",
        "reason",
        "timestamp_utc",
    },
    "human_round_extension": {
        "gate",
        "epoch",
        "after_round",
        "new_max_rounds",
        "override_non_decreasing_r3",
        "approved_by",
        "reason",
        "timestamp_utc",
    },
    "human_contract_revision": {
        "gate",
        "epoch",
        "after_round",
        "prior_hash",
        "new_hash",
        "approved_by",
        "reason",
        "timestamp_utc",
    },
    "human_contract_confirmation": {
        "gate",
        "after_round",
        "prior_hash",
        "new_hash",
        "approved_by",
        "reason",
        "timestamp_utc",
    },
    "skip_falsification_waiver": {
        "gate",
        "epoch",
        "round",
        "contract_hash",
        "nonce",
        "approved_by",
        "reason",
        "timestamp_utc",
    },
    "pipeline_resume": {
        "gate",
        "epoch",
        "round",
        "halt_id",
        "prior_verdict_sha256",
        "contract_hash",
        "nonce",
        "approved_by",
        "reason",
        "timestamp_utc",
    },
    # Worker-writable non-authority gates
    "stage2_sealed": {
        "gate",
        "stage",
        "epoch",
        "session_id",
        "design_sha256",
        "timestamp_utc",
    },
    "track_escalation": {
        "gate",
        "epoch",
        "round",
        "from_track",
        "to_track",
        "trigger_reason",
        "timestamp_utc",
    },
    "skip_spot_check": {
        "gate",
        "reviewer",
        "timestamp_utc",
        "live_surfaces_found",
    },
    "skip_override": {
        "gate",
        "reviewer",
        "timestamp_utc",
        "override_tier",
        "reason",
    },
    "missing_peers": {
        "gate",
        "peers",
        "timestamp_utc",
        "fallback_used",
    },
    "stage_handoff": {
        "gate",
        "completed_stage",
        "next_stage",
        "timestamp_utc",
    },
    "stage2_non_spec_exit": {
        "gate",
        "outcome",
        "reason",
        "timestamp_utc",
    },
    "pipeline_halt": {
        "gate",
        "reason",
        "detail",
        "timestamp_utc",
    },
    "inline_calibration": {
        "gate",
        "epoch",
        "round",
        "prior_design_sha256",
        "new_design_sha256",
        "timestamp_utc",
    },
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

# Mechanically derived exhaustive set of every gate carrying approved_by
HUMAN_AUTHORITY_GATES = frozenset(
    gname for gname, keys in GATE_ALLOWED_KEYS.items() if "approved_by" in keys
)
GATES_WITH_ROUND_KEY = frozenset(
    gname for gname, keys in GATE_ALLOWED_KEYS.items() if "round" in keys
)
POST_CONVERGENCE_DIGEST_GATES = {"inline_calibration", "polish_r1", "polish_r2"}

STATE_ALLOWED_TOP_KEYS = {
    "schema_version",
    "doc_slug",
    "schema_epoch",
    "contract_epoch",
    "lifecycle_state",
    "binding_path",
    "design_path",
    "sealed_contract_hash",
    "isolation_mode",
    "gates",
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
FORBIDDEN_LEDGER_KEYS = {
    "status",
    "verdict",
    "tier",
    "falsification_state",
    "rounds_completed",
}

EVAL_PRUNE_DIRS = {
    ".git",
    "target",
    ".lake",
    "node_modules",
    "__pycache__",
    ".venv",
    ".cargo",
    "build",
    "dist",
}
EVAL_EXEMPT_SUBDIRS = {"fixtures", "testdata"}
EVAL_TOP_NAME_RE = re.compile(
    r"^(?:EVAL_WITNESS|LEDGER)_(?!.*_RESULTS\.json$).*\.json\Z",
    re.IGNORECASE,
)
EVAL_PREFIX_RE = re.compile(r"^(?:EVAL_WITNESS|LEDGER)_", re.IGNORECASE)
CANONICAL_E1_RE = re.compile(r"^(EVAL_WITNESS|LEDGER)_R([1-9][0-9]*)\.json\Z", re.ASCII)
CANONICAL_EN_RE = re.compile(
    r"^(EVAL_WITNESS|LEDGER)_E([2-9]|[1-9][0-9]+)_R([1-9][0-9]*)\.json\Z",
    re.ASCII,
)
DISGUISED_SCHEMA_PREFIXES = ("design-witness/", "design-ledger/")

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


def is_sha256(val):
    return isinstance(val, str) and bool(SHA256_RE.fullmatch(val))


def canonical_id(val):
    if not isinstance(val, str):
        return ""
    stripped = "".join(ch for ch in val if unicodedata.category(ch) != "Cf")
    return unicodedata.normalize("NFKC", stripped).strip().casefold()


def canonical_session_id(val):
    if not isinstance(val, str):
        return ""
    stripped = "".join(ch for ch in val if unicodedata.category(ch) != "Cf")
    return unicodedata.normalize("NFKC", stripped).strip()


def parse_iso_utc(val):
    """Python 3.8-safe strict ISO-8601 UTC timestamp parser with calendar validation."""
    if not isinstance(val, str):
        return None
    m = ISO_UTC_RE.fullmatch(val)
    if not m:
        return None
    base, frac, _tz = m.groups()
    if frac:
        frac_norm = (frac + "000000")[:6]
        s = "%s.%s+00:00" % (base, frac_norm)
    else:
        s = "%s+00:00" % base
    try:
        return datetime.fromisoformat(s)
    except ValueError:
        return None


def is_valid_what_was_not_exercised(val):
    """Require non-empty list of descriptive strings (>= 10 visible non-ws chars, >= 2 distinct words)."""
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
            raise ValueError(
                "%s: lone UTF-16 surrogate is not permitted in RFC-8259 UTF-8 JSON" % source
            )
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


def read_regular_text(path, label, confine_root=None, allow_bom=False):
    raw = read_regular_bytes(path, label, confine_root=confine_root)
    if not allow_bom and raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError("%s: UTF-8 BOM is not permitted" % label)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("%s: invalid UTF-8 (%s)" % (label, exc))
    return text.replace("\r\n", "\n").replace("\r", "\n")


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


def surface_class(surface):
    if not isinstance(surface, str):
        return None
    if surface in H_HOSTILE_SURFACES:
        return "H_HOSTILE"
    if surface in H_NONHOSTILE_SURFACES:
        return "H_NONHOSTILE"
    if surface in NON_H_SURFACES:
        return "NON_H"
    return None


def validate_surface_pattern(pat):
    if not isinstance(pat, str) or "\x00" in pat:
        return "surface pattern must be a string without NUL bytes"
    if len(pat) > MAX_SURFACE_PATTERN_LEN:
        return "surface pattern %r exceeds %d chars" % (pat, MAX_SURFACE_PATTERN_LEN)
    if pat.startswith("path:"):
        if not pat[5:].strip():
            return "surface pattern %r requires non-empty path segment" % (pat,)
        return None
    if pat.startswith("word:"):
        if not pat[5:].strip():
            return "surface pattern %r requires non-empty word token" % (pat,)
        return None
    return "surface pattern %r must start with 'path:' or 'word:' (arbitrary regexes forbidden)" % (pat,)


def validate_surface_patterns_list(pats, label):
    errs = []
    if not isinstance(pats, list):
        return ["%s must be a list of path:/word: tokens" % label]
    if len(pats) > MAX_SURFACE_PATTERNS:
        errs.append("%s exceeds maximum of %d entries (got %d)" % (label, MAX_SURFACE_PATTERNS, len(pats)))
    for item in pats:
        perr = validate_surface_pattern(item)
        if perr:
            errs.append("%s: %s" % (label, perr))
    return errs


def match_surface_token(token, text):
    """Linear-time ASCII case-insensitive matcher for path:<seg> and word:<tok>."""
    if not isinstance(token, str) or not isinstance(text, str) or not text:
        return False
    low = text.lower()
    if token.startswith("path:"):
        seg = token[5:].lower()
        return bool(seg) and seg in low
    if token.startswith("word:"):
        tok = token[5:].lower()
        if not tok:
            return False
        pat = r"(?<![a-z0-9])" + re.escape(tok) + r"(?![a-z0-9])"
        return bool(re.search(pat, low, re.ASCII))
    return False


def scan_hostile_tokens(doc_slug, baselines, assumptions, extra_patterns=None):
    """Scan structured scope fields (doc_slug, baselines[].ref, assumption.locus) for hostile tokens."""
    texts = []
    if isinstance(doc_slug, str) and doc_slug.strip():
        texts.append(doc_slug)
    if isinstance(baselines, list):
        for b in baselines:
            if isinstance(b, dict) and isinstance(b.get("ref"), str) and b["ref"].strip():
                texts.append(b["ref"])
    if isinstance(assumptions, list):
        for a in assumptions:
            if isinstance(a, dict) and isinstance(a.get("locus"), str) and a["locus"].strip():
                texts.append(a["locus"])

    tokens = list(BUILTIN_HOSTILE_TOKENS)
    if isinstance(extra_patterns, list):
        for p in extra_patterns:
            if isinstance(p, str) and p not in tokens:
                tokens.append(p)

    hits = []
    for tok in tokens:
        if any(match_surface_token(tok, t) for t in texts):
            hits.append(tok)
    return hits


def validate_track_profile_entry(track, profile, label, allow_binding_keys=False):
    """Validate a track profile entry against closed keys and TRACK_PROFILE_FLOOR."""
    errs = []
    if not isinstance(profile, dict):
        return ["%s.%s must be a JSON object" % (label, track)]
    allowed = TRACK_PROFILE_BINDING_KEYS if allow_binding_keys else TRACK_PROFILE_SEALED_KEYS
    required = TRACK_PROFILE_SEALED_KEYS
    missing = sorted(required - set(profile.keys()))
    extra = sorted(set(profile.keys()) - allowed)
    if missing:
        errs.append("%s.%s missing required key(s): %s" % (label, track, ", ".join(missing)))
    if extra:
        errs.append("%s.%s contains disallowed key(s): %s" % (label, track, ", ".join(extra)))

    mr = profile.get("max_rounds")
    mmr = profile.get("micro_max_runnable")
    mwc = profile.get("micro_wall_cap_min")
    pm = profile.get("polish_mode")

    if track == "rigorous":
        if not is_strict_int(mr) or mr != 3:
            errs.append("%s.rigorous.max_rounds must be 3 (TRACK_PROFILE_FLOOR, got %r)" % (label, mr))
        if not is_strict_int(mmr) or mmr != 3:
            errs.append("%s.rigorous.micro_max_runnable must be 3 (TRACK_PROFILE_FLOOR, got %r)" % (label, mmr))
        if pm != "two_pass_fresh":
            errs.append("%s.rigorous.polish_mode must be 'two_pass_fresh' (TRACK_PROFILE_FLOOR, got %r)" % (label, pm))
    elif track == "standard":
        if not is_strict_int(mr) or mr not in (1, 2):
            errs.append("%s.standard.max_rounds must be 1 or 2 (TRACK_PROFILE_FLOOR, got %r)" % (label, mr))
        if not is_strict_int(mmr) or not (4 <= mmr <= 12):
            errs.append("%s.standard.micro_max_runnable must be integer in 4..12 (got %r)" % (label, mmr))
        if not in_set(pm, VALID_POLISH_MODES):
            errs.append("%s.standard.polish_mode must be in %s (got %r)" % (label, sorted(VALID_POLISH_MODES), pm))

    if not is_strict_int(mwc) or not (10 <= mwc <= 30):
        errs.append("%s.%s.micro_wall_cap_min must be integer in 10..30 (got %r)" % (label, track, mwc))

    if allow_binding_keys:
        if "falsifier_model_role" in profile and not non_empty_str(profile.get("falsifier_model_role")):
            errs.append("%s.%s.falsifier_model_role must be non-empty string" % (label, track))
        if "defer_layer1_until_stage4" in profile and not isinstance(profile.get("defer_layer1_until_stage4"), bool):
            errs.append("%s.%s.defer_layer1_until_stage4 must be boolean" % (label, track))
    return errs


def validate_track_profiles_map(profiles, label, allow_binding_keys=False):
    errs = []
    if not isinstance(profiles, dict):
        return ["%s must be a JSON object with exact keys %s" % (label, sorted(VALID_TRACKS))]
    expected = set(VALID_TRACKS)
    actual = set(profiles.keys())
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        if missing:
            errs.append("%s missing required track(s): %s" % (label, ", ".join(missing)))
        if extra:
            errs.append("%s contains disallowed track(s): %s" % (label, ", ".join(extra)))
    for track in VALID_TRACKS:
        if track in profiles:
            errs.extend(
                validate_track_profile_entry(
                    track,
                    profiles[track],
                    label,
                    allow_binding_keys=allow_binding_keys,
                )
            )
    return errs


def canonical_contract_hash(contract_obj):
    """Validate closed 11-key design-contract/2 and compute uniform 9-field SHA-256 contract_hash."""
    if not isinstance(contract_obj, dict):
        raise ValueError("CONTRACT_NORMALIZED.json root must be a JSON object")
    missing = sorted(CONTRACT_REQUIRED_KEYS - set(contract_obj.keys()))
    if missing:
        raise ValueError("MISSING_CONTRACT_KEY: CONTRACT_NORMALIZED.json missing required key(s): %s" % ", ".join(missing))
    unknown = sorted(set(contract_obj.keys()) - CONTRACT_ALLOWED_KEYS)
    if unknown:
        raise ValueError("UNKNOWN_CONTRACT_KEY: CONTRACT_NORMALIZED.json contains unknown top-level key(s): %s" % ", ".join(unknown))

    if contract_obj.get("schema_version") != CONTRACT_SCHEMA_VERSION:
        raise ValueError(
            "CONTRACT_NORMALIZED.json schema_version must be %r (got %r)"
            % (CONTRACT_SCHEMA_VERSION, contract_obj.get("schema_version"))
        )
    if not non_empty_str(contract_obj.get("doc_slug")):
        raise ValueError("CONTRACT_NORMALIZED.json requires non-empty string doc_slug")

    csource = contract_obj.get("contract_source")
    if not in_set(csource, VALID_CONTRACT_SOURCES):
        raise ValueError("Invalid contract_source: %r" % (csource,))
    rtrack = contract_obj.get("risk_track")
    if not in_set(rtrack, VALID_TRACKS):
        raise ValueError("Invalid risk_track: %r (expected one of %s)" % (rtrack, list(VALID_TRACKS)))
    tmodel = contract_obj.get("threat_model")
    if not in_set(tmodel, VALID_THREAT_MODELS):
        raise ValueError("Invalid threat_model: %r (expected one of %s)" % (tmodel, list(VALID_THREAT_MODELS)))

    tm_excl = contract_obj.get("threat_model_exclusions")
    if not isinstance(tm_excl, list) or not all(non_empty_str(x) for x in tm_excl):
        raise ValueError("CONTRACT_NORMALIZED.json threat_model_exclusions must be a list of non-empty strings")

    rsp = contract_obj.get("rigorous_surface_patterns")
    rsp_errs = validate_surface_patterns_list(rsp, "CONTRACT_NORMALIZED.json rigorous_surface_patterns")
    if rsp_errs:
        raise ValueError("; ".join(rsp_errs))

    tps = contract_obj.get("track_profiles_sealed")
    tps_errs = validate_track_profiles_map(tps, "CONTRACT_NORMALIZED.json track_profiles_sealed", allow_binding_keys=False)
    if tps_errs:
        raise ValueError("; ".join(tps_errs))

    payload = {
        "contract_source": norm_text(csource),
        "risk_track": norm_text(rtrack),
        "threat_model": norm_text(tmodel),
        "threat_model_exclusions": normalize_contract_node(tm_excl),
        "rigorous_surface_patterns": normalize_contract_node(rsp),
        "track_profiles_sealed": normalize_contract_node(tps),
    }

    for section in ("baselines", "exclusions", "obligations"):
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


def resolve_round_policy(contract_obj, ledger, prev_track=None, prev_threat=None):
    """Deterministically resolve effective_track, effective_threat, and effective_tier for one round."""
    declared_track = contract_obj.get("risk_track")
    if not in_set(declared_track, VALID_TRACKS):
        declared_track = "rigorous"
    declared_threat = contract_obj.get("threat_model")
    if not in_set(declared_threat, VALID_THREAT_MODELS):
        declared_threat = "hostile_untrusted_code"

    min_track = "standard"
    min_threat = "benign_bugs"
    reasons = []
    invalid_surfaces = []

    assumptions = ledger.get("assumptions", []) if isinstance(ledger, dict) else []
    if not isinstance(assumptions, list):
        assumptions = []

    for a in assumptions:
        if not isinstance(a, dict):
            continue
        surf = a.get("surface")
        scls = surface_class(surf)
        if scls is None:
            invalid_surfaces.append((a.get("id"), surf))
            min_track = "rigorous"
            min_threat = "hostile_untrusted_code"
            reasons.append("INVALID_SURFACE:%s:%r" % (a.get("id"), surf))
        elif scls == "H_HOSTILE":
            min_track = "rigorous"
            min_threat = "hostile_untrusted_code"
            reasons.append("H_HOSTILE:%s:%s" % (a.get("id"), surf))
        elif scls == "H_NONHOSTILE":
            min_track = "rigorous"
            if THREAT_RANK["agent_shortcuts"] > THREAT_RANK[min_threat]:
                min_threat = "agent_shortcuts"
            reasons.append("H_NONHOSTILE:%s:%s" % (a.get("id"), surf))
        elif surf in NON_H_CONDITIONAL_SURFACES:
            text_blob = "%s %s" % (a.get("claim", ""), a.get("locus", ""))
            if NON_H_CONDITIONAL_DOMAIN_RE.search(text_blob) and not non_empty_str(a.get("non_h_surface_justification")):
                min_track = "rigorous"
                if THREAT_RANK["agent_shortcuts"] > THREAT_RANK[min_threat]:
                    min_threat = "agent_shortcuts"
                reasons.append("MISSING_NON_H_SURFACE_JUSTIFICATION:%s:%s" % (a.get("id"), surf))

    token_hits = scan_hostile_tokens(
        contract_obj.get("doc_slug", ""),
        contract_obj.get("baselines", []),
        assumptions,
        contract_obj.get("rigorous_surface_patterns", []),
    )
    if token_hits:
        min_track = "rigorous"
        if any(tok != "word:benchmark-gaming" for tok in token_hits):
            min_threat = "hostile_untrusted_code"
        for tok in token_hits:
            reasons.append("token:%s" % tok)

    eff_track = declared_track
    if prev_track in TRACK_RANK and TRACK_RANK[prev_track] > TRACK_RANK[eff_track]:
        eff_track = prev_track
    if TRACK_RANK[min_track] > TRACK_RANK[eff_track]:
        eff_track = min_track

    eff_threat = declared_threat
    if prev_threat in THREAT_RANK and THREAT_RANK[prev_threat] > THREAT_RANK[eff_threat]:
        eff_threat = prev_threat
    if THREAT_RANK[min_threat] > THREAT_RANK[eff_threat]:
        eff_threat = min_threat

    tps = contract_obj.get("track_profiles_sealed", {})
    profile = tps.get(eff_track) if isinstance(tps, dict) else None
    micro_max = profile.get("micro_max_runnable", 3) if isinstance(profile, dict) else 3
    if not is_strict_int(micro_max):
        micro_max = 3
    if eff_track == "rigorous":
        micro_max = 3

    runnable = [
        a for a in assumptions
        if isinstance(a, dict) and in_set(a.get("probeability"), RUNNABLE_PROBEABILITIES)
    ]
    collapsible = ledger.get("collapsible_decisions", []) if isinstance(ledger, dict) else []
    if not isinstance(collapsible, list):
        collapsible = []

    if not runnable and not collapsible:
        tier = "skip"
    elif (
        1 <= len(runnable) <= micro_max
        and all(a.get("cost_class") == "micro" for a in runnable)
        and all(a.get("probeability") != "synthetic_adversarial" for a in runnable)
        and all(surface_class(a.get("surface")) == "NON_H" for a in runnable)
        and not collapsible
    ):
        tier = "micro"
    else:
        tier = "full"

    return {
        "effective_track": eff_track,
        "effective_threat": eff_threat,
        "min_track": min_track,
        "min_threat": min_threat,
        "effective_tier": tier,
        "token_hits": token_hits,
        "invalid_surfaces": invalid_surfaces,
        "reasons": reasons,
    }


def has_matching_track_confirmation(gates, contract_obj, chash):
    """Option-E1 check: require matching human_track_confirmation for sub-rigorous track."""
    d_track = contract_obj.get("risk_track")
    d_threat = contract_obj.get("threat_model")
    for g in gates:
        if not isinstance(g, dict) or g.get("gate") != "human_track_confirmation":
            continue
        if (
            g.get("contract_hash") == chash
            and g.get("declared_track") == d_track
            and g.get("declared_threat") == d_threat
            and non_empty_str(g.get("approved_by"))
            and non_empty_str(g.get("reason"))
            and parse_iso_utc(g.get("timestamp_utc")) is not None
        ):
            return True
    return False


def find_forbidden_keys_recursive(node, forbidden, path=""):
    """Recursively locate any forbidden key anywhere inside nested dicts/lists."""
    hits = []
    if isinstance(node, dict):
        for k, v in node.items():
            full = "%s.%s" % (path, k) if path else str(k)
            if k in forbidden:
                hits.append((full, k))
            hits.extend(find_forbidden_keys_recursive(v, forbidden, full))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            hits.extend(find_forbidden_keys_recursive(item, forbidden, "%s[%d]" % (path, idx)))
    return hits


def check_forbidden_state_keys_recursive(node, label, errors, path=""):
    """Reject duplicated derived state keys in STATE.json/GATES.json while permitting schema-defined gate.round."""
    if isinstance(node, dict):
        gate_type = node.get("gate")
        for k, v in node.items():
            full = "%s.%s" % (path, k) if path else k
            if k in FORBIDDEN_STATE_KEYS:
                if not (k == "round" and in_set(gate_type, GATES_WITH_ROUND_KEY)):
                    errors.append("%s: contains forbidden duplicated key %r at %s" % (label, k, full))
            check_forbidden_state_keys_recursive(v, label, errors, full)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            check_forbidden_state_keys_recursive(item, label, errors, "%s[%d]" % (path, idx))


def extract_binding_v2(binding_path):
    """Strict single-block-anywhere extractor for <!-- pipeline-binding:v2 ... -->."""
    raw = read_regular_text(binding_path, str(binding_path), allow_bom=True)
    if raw.startswith("\ufeff"):
        raw = raw[1:]

    any_marker = re.compile(r"<!--\s*pipeline[-_]?bindings?(?:\b|:)", re.IGNORECASE)
    raw_markers = list(any_marker.finditer(raw))
    norm_raw = unicodedata.normalize(
        "NFKC",
        "".join(ch for ch in html.unescape(raw) if unicodedata.category(ch) != "Cf"),
    )
    norm_markers = list(any_marker.finditer(norm_raw))
    if not raw_markers and not norm_markers:
        raise ValueError("No <!-- pipeline-binding:v2 ... --> JSON block found")
    if len(raw_markers) > 1 or len(norm_markers) > 1:
        raise ValueError(
            "Multiple pipeline-binding / shadow_binding comment blocks found (found %d; expected exactly 1)"
            % max(len(raw_markers), len(norm_markers))
        )

    # Strip fenced blocks to confirm sole marker is outside code fences
    no_fence_lines = []
    in_fence = False
    fchar = None
    flen = 0
    for ln in raw.split("\n"):
        if not in_fence:
            m_open = re.match(r"^\s{0,3}(`{3,}|~{3,})(.*)$", ln)
            if m_open and not (m_open.group(1)[0] == "`" and "`" in m_open.group(2)):
                in_fence, fchar, flen = True, m_open.group(1)[0], len(m_open.group(1))
                continue
            no_fence_lines.append(ln)
        else:
            if re.match(r"^\s{0,3}%s{%d,}\s*$" % (re.escape(fchar), flen), ln):
                in_fence, fchar, flen = False, None, 0
    no_fence = "\n".join(no_fence_lines)

    if not re.search(r"<!--\s*pipeline-binding:v2\b", no_fence):
        raise ValueError(
            "BINDING_POLICY_CONFLICT (shadow_binding): binding block must be outside code fences and use exact lowercase '<!-- pipeline-binding:v2'"
        )
    m_raw = re.search(r"<!--\s*pipeline-binding:v2\b", raw)
    if not m_raw:
        raise ValueError(
            "BINDING_POLICY_CONFLICT (shadow_binding): binding block must use exact lowercase '<!-- pipeline-binding:v2'"
        )
    end_pos = raw.find("-->", m_raw.end())
    if end_pos == -1:
        raise ValueError("Unterminated <!-- pipeline-binding:v2 comment block")
    json_body = raw[m_raw.end() : end_pos].strip()
    obj = strict_json_loads(json_body, "%s pipeline-binding:v2" % Path(binding_path).name)
    raw_without_json = raw[: m_raw.start()] + raw[end_pos + 3 :]

    norm_rem = unicodedata.normalize(
        "NFKC",
        "".join(ch for ch in html.unescape(raw_without_json) if unicodedata.category(ch) != "Cf"),
    )
    if re.search(r'"schema_version"\s*:\s*"pipeline-binding/', norm_rem, re.IGNORECASE):
        raise ValueError(
            "BINDING_POLICY_CONFLICT (shadow_binding): document contains a shadow pipeline-binding JSON object outside the single binding block"
        )
    return obj, raw_without_json


def validate_binding_structure(obj, errors):
    """Validate declarative-only pipeline-binding/2 JSON structure (Option C recursive check)."""
    if not isinstance(obj, dict):
        errors.append("Binding JSON root must be an object")
        return
    if obj.get("schema_version") != BINDING_SCHEMA_VERSION:
        errors.append("schema_version must be %r" % (BINDING_SCHEMA_VERSION,))

    # Recursive Option-C executable-key ban across the entire nested JSON tree
    exec_hits = find_forbidden_keys_recursive(obj, FORBIDDEN_EXECUTABLE_KEYS)
    for fpath, fkey in exec_hits:
        errors.append(
            "BINDING_POLICY_CONFLICT (declarative_only_binding) at %s: executable/command field %r forbidden in declarative-only pipeline-binding/2"
            % (fpath, fkey)
        )

    # Recursive ban on unhashed default_track / default_threat_model
    unhashed_hits = find_forbidden_keys_recursive(obj, FORBIDDEN_UNHASHED_BINDING_KEYS)
    for fpath, fkey in unhashed_hits:
        errors.append(
            "BINDING_POLICY_CONFLICT (unhashed_default_track_forbidden) at %s: %r must live in CONTRACT_NORMALIZED.json, not PIPELINE.md"
            % (fpath, fkey)
        )

    def report_unknown(unk, scope):
        other = [
            k for k in unk
            if k not in FORBIDDEN_EXECUTABLE_KEYS and k not in FORBIDDEN_UNHASHED_BINDING_KEYS
        ]
        if other:
            errors.append(
                "BINDING_POLICY_CONFLICT (unknown_keys) in %s: disallowed key(s) in declarative-only pipeline-binding/2: %s"
                % (scope, ", ".join(other))
            )

    report_unknown(sorted(set(obj.keys()) - BINDING_TOP_ALLOWLIST), "top-level")

    for req_s in ("project_name", "scratch_root"):
        if req_s in obj and not isinstance(obj[req_s], str):
            errors.append("'%s' must be a string" % req_s)

    def check_subdict(name, allowlist):
        sub = obj.get(name)
        if sub is None:
            return {}
        if not isinstance(sub, dict):
            errors.append("'%s' must be an object" % name)
            return {}
        report_unknown(sorted(set(sub.keys()) - allowlist), "'%s'" % name)
        return sub

    ap = check_subdict("authority_policy", set(AUTHORITY_POLICY_REQUIRED.keys()))
    for k, expected_val in AUTHORITY_POLICY_REQUIRED.items():
        if k in ap:
            val = ap[k]
            if type(val) is not type(expected_val) or val != expected_val:
                errors.append(
                    "BINDING_POLICY_CONFLICT (authority_policy): authority_policy.%s must be %r (got %r)"
                    % (k, expected_val, val)
                )

    models = check_subdict("models", MODELS_ALLOWLIST)
    for k, v in models.items():
        if v is not None and not isinstance(v, str):
            errors.append("models.%s must be string or null" % k)

    pc = check_subdict("probe_constraints", PROBE_CONSTRAINTS_ALLOWLIST)
    if "max_rounds" in pc:
        mr = pc["max_rounds"]
        if not is_strict_int(mr) or mr < 1 or mr > GLOBAL_HARD_CAP_ROUNDS:
            errors.append(
                "BINDING_POLICY_CONFLICT: probe_constraints.max_rounds must be strict integer in 1..%d (got %r)"
                % (GLOBAL_HARD_CAP_ROUNDS, mr)
            )
    if "max_synthetic_cases" in pc:
        msc = pc["max_synthetic_cases"]
        if not is_strict_int(msc) or msc < 0:
            errors.append("probe_constraints.max_synthetic_cases must be non-negative integer")
    if "estimated_cost_cap_usd" in pc:
        cap = pc["estimated_cost_cap_usd"]
        if not is_finite_number(cap) or cap < 0 or cap > MAX_COST_CAP_USD:
            errors.append(
                "BINDING_POLICY_CONFLICT: probe_constraints.estimated_cost_cap_usd must be finite number in 0..%g (got %r)"
                % (MAX_COST_CAP_USD, cap)
            )
    if "excluded_paths" in pc:
        ep = pc["excluded_paths"]
        if not isinstance(ep, list) or not all(isinstance(x, str) for x in ep):
            errors.append("probe_constraints.excluded_paths must be a list of strings")

    pre = check_subdict("pre_stage1_hooks", PRE_STAGE1_ALLOWLIST)
    if "corpus_binding" in pre and pre["corpus_binding"] is not None and not isinstance(pre["corpus_binding"], str):
        errors.append("pre_stage1_hooks.corpus_binding must be string or null")

    ho = check_subdict("post_delivery_handoff", HANDOFF_ALLOWLIST)
    for hk in ("target_doc_dir", "stakeholder_review_hook", "persistence_notes"):
        if hk in ho and ho[hk] is not None and not isinstance(ho[hk], str):
            errors.append("post_delivery_handoff.%s must be string or null" % hk)

    if "rigorous_surface_patterns" in obj:
        errors.extend(validate_surface_patterns_list(obj["rigorous_surface_patterns"], "rigorous_surface_patterns"))

    if "track_profiles" in obj:
        errors.extend(validate_track_profiles_map(obj["track_profiles"], "track_profiles", allow_binding_keys=True))

    pp = check_subdict("parallel_probes", PARALLEL_PROBES_ALLOWLIST)
    if "enabled" in pp and not isinstance(pp["enabled"], bool):
        errors.append("parallel_probes.enabled must be boolean")
    if "max_concurrency" in pp:
        mc = pp["max_concurrency"]
        if not is_strict_int(mc) or not (1 <= mc <= 16):
            errors.append("parallel_probes.max_concurrency must be strict integer in 1..16 (got %r)" % (mc,))
    if "max_shared_cli_concurrency" in pp:
        ms = pp["max_shared_cli_concurrency"]
        if not is_strict_int(ms) or not (1 <= ms <= 16):
            errors.append("parallel_probes.max_shared_cli_concurrency must be strict integer in 1..16 (got %r)" % (ms,))
        elif is_strict_int(pp.get("max_concurrency")) and ms > pp["max_concurrency"]:
            errors.append("parallel_probes.max_shared_cli_concurrency cannot exceed max_concurrency")
    if "per_probe_timeout_sec" in pp:
        pt = pp["per_probe_timeout_sec"]
        if not is_strict_int(pt) or not (30 <= pt <= 900):
            errors.append("parallel_probes.per_probe_timeout_sec must be strict integer in 30..900 (got %r)" % (pt,))

    sg = check_subdict("shared_ground", SHARED_GROUND_ALLOWLIST)
    if "enabled" in sg and not isinstance(sg["enabled"], bool):
        errors.append("shared_ground.enabled must be boolean")
    if "default_ttl_hours" in sg:
        ttl = sg["default_ttl_hours"]
        if not is_strict_int(ttl) or not (24 <= ttl <= 336):
            errors.append("shared_ground.default_ttl_hours must be strict integer in 24..336 (got %r)" % (ttl,))
    for bk in ("require_dep_cone_sha", "require_binary_sha"):
        if bk in sg and not isinstance(sg[bk], bool):
            errors.append("shared_ground.%s must be boolean" % bk)


def check_contract_binding_parity(contract_obj, binding_obj, errors):
    """Fail-closed parity check between CONTRACT_NORMALIZED.json and PIPELINE.md (--binding)."""
    if not isinstance(contract_obj, dict) or not isinstance(binding_obj, dict):
        return
    b_pats = binding_obj.get("rigorous_surface_patterns", [])
    c_pats = contract_obj.get("rigorous_surface_patterns", [])
    if isinstance(b_pats, list) and isinstance(c_pats, list):
        missing_pats = sorted(set(b_pats) - set(c_pats))
        if missing_pats:
            errors.append(
                "BINDING_PARITY_VIOLATION: contract.rigorous_surface_patterns missing binding pattern(s): %s"
                % ", ".join(missing_pats)
            )
    b_tp = binding_obj.get("track_profiles")
    c_tp = contract_obj.get("track_profiles_sealed")
    if isinstance(b_tp, dict) and isinstance(c_tp, dict):
        for track in VALID_TRACKS:
            if track in b_tp and isinstance(b_tp[track], dict) and track in c_tp and isinstance(c_tp[track], dict):
                b_subset = {k: b_tp[track].get(k) for k in TRACK_PROFILE_SEALED_KEYS}
                c_subset = {k: c_tp[track].get(k) for k in TRACK_PROFILE_SEALED_KEYS}
                if b_subset != c_subset:
                    errors.append(
                        "BINDING_PARITY_VIOLATION: contract.track_profiles_sealed.%s (%r) != binding.track_profiles.%s 4-knob subset (%r)"
                        % (track, c_subset, track, b_subset)
                    )


def _streaming_has_disguised_schema(path):
    """Bounded streaming scan for disguised design-witness/ or design-ledger/ schema_version in >= 1 MB outputs."""
    patterns = (b'"design-witness/', b'"design-ledger/')
    key_pat = b'"schema_version"'
    chunk_size = 65536
    overlap = 256
    try:
        st = path.stat()
        fsize = st.st_size
        with open(path, "rb") as fh:
            head = fh.read(chunk_size)
            if any(p in head for p in patterns) and key_pat in head:
                return True
            if fsize > chunk_size:
                fh.seek(max(0, fsize - chunk_size))
                tail = fh.read(chunk_size)
                if any(p in tail for p in patterns) and key_pat in tail:
                    return True
            # Full bounded chunk streaming scan checking for schema_version paired with witness/ledger prefix
            fh.seek(0)
            prev = b""
            saw_key = False
            saw_prefix = False
            while True:
                buf = fh.read(chunk_size)
                if not buf:
                    break
                window = prev + buf
                if key_pat in window:
                    saw_key = True
                if any(p in window for p in patterns):
                    saw_prefix = True
                if saw_key and saw_prefix:
                    if re.search(rb'"schema_version"\s*:\s*"(?:design-witness|design-ledger)/', window):
                        return True
                prev = buf[-overlap:]
            return saw_key and saw_prefix
    except OSError:
        return True  # fail closed on unreadable oversized file


def _is_registered_suite_output(rel_parts, registered_outputs):
    """Check whether a nested eval/ JSON file is a declared eval/suite/ probe runner output."""
    if len(rel_parts) >= 2 and rel_parts[0] == "suite":
        rel_posix = "/".join(rel_parts)
        if rel_posix in registered_outputs or ("eval/" + rel_posix) in registered_outputs:
            return True
        fname = rel_parts[-1]
        if re.fullmatch(r"RESULTS_.*\.json", fname):
            return True
    return False


def scan_eval_guard(
    eval_dir,
    run_path,
    current_epoch,
    backed_epochs,
    effective_max_rounds,
    errors,
    max_depth=EVAL_GUARD_MAX_DEPTH,
    size_cap=EVAL_JSON_SIZE_CAP,
):
    """Epoch-aware bounded eval/ rogue-witness guard shared by verify_contracts.py and pipeline_check.py.

    Returns (ledgers_by_er, witnesses_by_er) mapping (epoch, round) -> Path for valid canonical files.
    """
    ledgers_by_er = {}
    witnesses_by_er = {}
    if not eval_dir.is_dir():
        return ledgers_by_er, witnesses_by_er

    canonical_paths = []
    try:
        top_entries = sorted(eval_dir.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        errors.append("Failed to list eval/: %s" % exc)
        return ledgers_by_er, witnesses_by_er

    # 1. Top-level eval/ inspection
    for p in top_entries:
        name = p.name
        if p.is_dir() and not p.is_symlink():
            continue
        if not is_path_within(p, run_path):
            errors.append("eval/%s: symlink escapes run directory" % name)
            continue
        try:
            st = p.stat()
        except OSError as exc:
            errors.append("eval/%s: cannot stat file (%s)" % (name, exc))
            continue
        if not stat.S_ISREG(st.st_mode):
            continue

        m1 = CANONICAL_E1_RE.fullmatch(name)
        mn = CANONICAL_EN_RE.fullmatch(name)
        if m1:
            kind, rnum = m1.group(1), int(m1.group(2))
            if not (1 <= rnum <= effective_max_rounds):
                errors.append(
                    "NONCANONICAL_EVAL_ARTIFACT: eval/%s round %d exceeds effective_max_rounds %d"
                    % (name, rnum, effective_max_rounds)
                )
                continue
            target = ledgers_by_er if kind == "LEDGER" else witnesses_by_er
            target[(1, rnum)] = p
            canonical_paths.append(p)
            continue

        if mn:
            kind, ep, rnum = mn.group(1), int(mn.group(2)), int(mn.group(3))
            if ep not in backed_epochs or not (2 <= ep <= current_epoch):
                errors.append(
                    "UNBACKED_CONTRACT_EPOCH: eval/%s references unbacked contract epoch %d (current_epoch=%d)"
                    % (name, ep, current_epoch)
                )
                continue
            if not (1 <= rnum <= effective_max_rounds):
                errors.append(
                    "NONCANONICAL_EVAL_ARTIFACT: eval/%s round %d exceeds effective_max_rounds %d"
                    % (name, rnum, effective_max_rounds)
                )
                continue
            target = ledgers_by_er if kind == "LEDGER" else witnesses_by_er
            target[(ep, rnum)] = p
            canonical_paths.append(p)
            continue

        # Not a canonical E1/EN artifact
        is_json_ext = name.lower().endswith(".json")
        name_suspicious = bool(EVAL_TOP_NAME_RE.fullmatch(name)) or bool(
            EVAL_PREFIX_RE.match(name) and not name.lower().endswith("_results.json")
        )
        if is_json_ext:
            if st.st_size >= size_cap:
                errors.append(
                    "OVERSIZED_EVAL_JSON_FORBIDDEN: non-canonical top-level eval/%s is %d bytes (>= %d)"
                    % (name, st.st_size, size_cap)
                )
                continue
            schema_ver = None
            try:
                parsed = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(parsed, dict):
                    sv = parsed.get("schema_version")
                    if isinstance(sv, str):
                        schema_ver = sv
            except (ValueError, OSError, UnicodeDecodeError):
                schema_ver = None
            if schema_ver is not None and schema_ver.startswith(DISGUISED_SCHEMA_PREFIXES):
                errors.append(
                    "NONCANONICAL_EVAL_ARTIFACT: top-level eval/%s carries %r under non-canonical basename"
                    % (name, schema_ver)
                )
                continue
        if name_suspicious:
            errors.append(
                "NONCANONICAL_EVAL_ARTIFACT: invalid or shadow round filename %r in eval/" % (name,)
            )

    # Precompute SHA-256 of authorized canonical files for byte-identical mirror exemption
    canonical_shas = set()
    for cp in canonical_paths:
        try:
            canonical_shas.add(hashlib.sha256(cp.read_bytes()).hexdigest())
        except OSError:
            pass

    # Discover registered probe outputs from eval/suite/manifest.json if present
    registered_outputs = set()
    manifest_p = eval_dir / "suite" / "manifest.json"
    if manifest_p.is_file() and is_path_within(manifest_p, run_path):
        try:
            if manifest_p.stat().st_size < size_cap:
                m_obj = json.loads(manifest_p.read_text(encoding="utf-8"))
                if isinstance(m_obj, dict):
                    out_p = m_obj.get("out")
                    if isinstance(out_p, str):
                        registered_outputs.add(out_p.lstrip("./"))
                    for pr in m_obj.get("probes", []):
                        if isinstance(pr, dict) and isinstance(pr.get("output_path"), str):
                            registered_outputs.add(pr["output_path"].lstrip("./"))
        except (ValueError, OSError, UnicodeDecodeError):
            pass

    # 2. Bounded nested walk (depth <= max_depth, build-dir pruning)
    for root, dirs, files in os.walk(str(eval_dir)):
        rel = Path(root).relative_to(eval_dir)
        rel_parts = rel.parts
        depth = len(rel_parts)
        if depth == 0:
            dirs[:] = sorted(d for d in dirs if d not in EVAL_PRUNE_DIRS)
            continue
        if depth >= max_depth:
            dirs[:] = []
        else:
            dirs[:] = sorted(d for d in dirs if d not in EVAL_PRUNE_DIRS)

        if any(part in EVAL_EXEMPT_SUBDIRS for part in rel_parts):
            continue

        for fn in sorted(files):
            p = Path(root) / fn
            rel_file = "/".join(rel_parts + (fn,))
            if not is_path_within(p, run_path):
                errors.append("eval/%s: symlink escapes run directory" % rel_file)
                continue
            try:
                st = p.stat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue

            # Byte-identical mirror exemption for authorized canonical artifacts
            if st.st_size < size_cap and canonical_shas:
                try:
                    fsha = hashlib.sha256(p.read_bytes()).hexdigest()
                    if fsha in canonical_shas:
                        continue
                except OSError:
                    pass

            if EVAL_TOP_NAME_RE.fullmatch(fn):
                errors.append(
                    "UNEXPECTED_EVAL_WITNESS_SUBPATH: nested rogue witness/ledger filename eval/%s"
                    % rel_file
                )
                continue

            if fn.lower().endswith(".json"):
                if st.st_size >= size_cap:
                    if _is_registered_suite_output(rel_parts + (fn,), registered_outputs):
                        if _streaming_has_disguised_schema(p):
                            errors.append(
                                "UNEXPECTED_EVAL_WITNESS_SUBPATH: oversized registered suite output eval/%s contains disguised witness/ledger schema"
                                % rel_file
                            )
                    else:
                        errors.append(
                            "OVERSIZED_EVAL_JSON_FORBIDDEN: unregistered nested eval/%s is %d bytes (>= %d)"
                            % (rel_file, st.st_size, size_cap)
                        )
                    continue
                try:
                    parsed = json.loads(p.read_text(encoding="utf-8"))
                    if isinstance(parsed, dict):
                        sv = parsed.get("schema_version")
                        if isinstance(sv, str) and sv.startswith(DISGUISED_SCHEMA_PREFIXES):
                            errors.append(
                                "UNEXPECTED_EVAL_WITNESS_SUBPATH: nested eval/%s carries %r"
                                % (rel_file, sv)
                            )
                except (ValueError, OSError, UnicodeDecodeError):
                    pass

    return ledgers_by_er, witnesses_by_er
