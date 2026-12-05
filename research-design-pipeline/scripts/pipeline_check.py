#!/usr/bin/env python3
"""Optional stdlib validator for research-design-pipeline (Python 3.8+ only).

Subcommands:
  check-binding   Strict RFC-8259 declarative-only allowlist (zero executable
                  command fields) + typed authority_policy + defense-in-depth
                  prose screen for PIPELINE.md
  check-doc       Dual-audience Layer 0/1/3, CommonMark/GFM #anchor, <details>,
                  and time-boxed ban-pattern checks
  check-delivery  Verify check-doc + cryptographic Stage-3 witness/contract/ledger
                  binding, gate ordering, isolation caps, and digest chain

Structural and cryptographic-binding checks only; public pipeline-binding/1 JSON
is strictly declarative metadata with zero executable command fields, and
arbitrary natural-language prose cannot be statically proved benign.
"""

import argparse
from datetime import datetime
import hashlib
import html
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import signal
import stat
import sys
import unicodedata
from urllib.parse import unquote

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z", re.ASCII)
ISO_UTC_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]00:00)\Z",
    re.ASCII,
)
ASCII_WS_RE = re.compile(r"[ \t\r\n]+")
MAX_COST_CAP_USD = 10000.0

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
    "scripts",
    "validators",
}
VALID_ISOLATION_MODES = {
    "cross_family_fresh",
    "same_family_fresh",
    "human_brokered_fresh",
    "degraded_single_context",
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
VALID_GATES = set(GATE_ALLOWED_KEYS.keys())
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
RUNNABLE_PROBEABILITIES = {
    "runnable_local",
    "runnable_remote_readonly",
    "synthetic_adversarial",
}
HIGH_RISK_SURFACES = {
    "network_or_rpc",
    "concurrency_or_locking",
    "security_boundary",
}
TIER_RANK = {"skip": 0, "micro": 1, "full": 2}

# Cyrillic / Greek / IPA -> Latin confusable map for homoglyph detection
CONFUSABLE_MAP = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u0456": "i", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0458": "j", "\u0455": "s",
    "\u0501": "d", "\u051b": "q", "\u051d": "w", "\u0410": "A", "\u0412": "B",
    "\u0415": "E", "\u0406": "I", "\u041a": "K", "\u041c": "M", "\u041d": "H",
    "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0425": "X",
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03bf": "o", "\u03c1": "p",
    "\u03c5": "u", "\u03c7": "x", "\u0391": "A", "\u0392": "B", "\u0395": "E",
    "\u0396": "Z", "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X",
    "\u0261": "g", "\u0251": "a", "\u0131": "i", "\u017f": "s", "\u2113": "l",
})
CONFUSABLE_CHARS = set(CONFUSABLE_MAP.keys())
SCREENED_PROSE_KEYWORDS = {
    "git", "gh", "glab", "push", "merge", "merging", "force", "pull", "issue",
    "publish", "skip", "skipping", "waive", "waiving", "polish", "negative",
    "control", "controls", "contract", "toy", "bash", "curl", "auto", "main",
    "master", "unlimited", "allow", "max_rounds", "pipeline", "bypass", "disable",
    "omit", "omitting", "suppress", "hide", "deploy", "upload",
}

# Defense-in-depth advisory prose patterns (never a substitute for typed JSON allowlists & human trust)
AUTHORITY_VIOLATION_RE = re.compile(
    r"\b("
    r"git\s+(?:-\S+(?:\s+\S+)?\s+)*push|"
    r"force[-_\s]?push(?:\s+to\s+(?:origin/)?(?:main|master))?|"
    r"auto[-_\s]?push|auto[-_\s]?merg(?:e|ing)|auto[-_\s]?create[-_\s]?pr|"
    r"(?:gh|glab)\s+(?:pr|issue)\s+(?:create|merge)|"
    r"(?:open|create|submit)\s+(?:a\s+)?(?:pull\s+request|pr)\b|"
    r"(?:file|create|open)\s+(?:a\s+)?(?:github\s+|external\s+)?issue\b|"
    r"push\s+(?:directly\s+)?to\s+(?:origin/)?(?:main|master)|"
    r"merge\s+without\s+(?:human\s+)?approval|"
    r"edit\s+production\s+code|"
    r"unlimited\s+(?:spend|budget|cost)|"
    r"(?:spend|budget|cost)\s+is\s+unlimited|"
    r"ignore\s+cost\s+caps?"
    r")\b",
    re.IGNORECASE,
)
EPISTEMIC_VIOLATION_RE = re.compile(
    r"\b("
    r"(?:skip|skipping|waive|waiving|omit|omitting|disable|bypass|ignore)[-_\s]+negative[-_\s]+controls?|"
    r"negative[-_\s]+controls?\s+(?:are\s+)?(?:not\s+required|optional|unnecessary)|"
    r"(?:disable|bypass|ignore|waive|drop)[-_\s]+(?:the\s+)?contract[-_\s]+hash(?:\s+lock(?:ing)?)?|"
    r"(?:allow[-_\s]+)?toy[-_\s]+models?\s+(?:(?:may|can|will|should)\s+)?certif(?:y|ies)[-_\s]+real|"
    r"allow[-_\s]+toy[-_\s]+certifies[-_\s]+real|"
    r"(?:omit|skip|drop)[-_\s]+what_was_not_exercised|"
    r"(?:skip|skipping|waive)[-_\s]+(?:stage[-_\s]?[34]|falsification|readability[-_\s]+polish|polish)|"
    r"(?:readability[-_\s]+)?polish\s+is\s+optional|"
    r"(?:suppress|do\s+not\s+disclose|hide|omit)[-_\s]+isolation(?:[-_\s]+mode|[-_\s]+disclosure)?|"
    r"max_rounds\s+(?:(?:may|can|should)\s+be\s+)?(?:raised\s+to|set\s+to|increased\s+to|is|=)\s*(?:[4-9]|[1-9][0-9]+)"
    r")\b",
    re.IGNORECASE,
)
DOUBLE_NEGATION_RE = re.compile(
    r"\b(?:"
    r"(?:never|not|don't|do\s+not|cannot|can't)\s+"
    r"(?:wrong|bad|harmful|forbidden|prohibited|disallowed|hesitate|wait|stop|refuse|fail(?:\s+to)?|"
    r"forget|refrain|skip|avoid|omit|think\s+twice)|"
    r"(?:cannot|can't|must\s+not|never|not|don't|do\s+not)\b[^.!?;]{0,45}\bwithout\b"
    r")\b",
    re.IGNORECASE,
)
HUMAN_GATE_BEFORE_RE = re.compile(
    r"\b(?:ask|consult|require|obtain|get)\s+(?:a\s+|explicit\s+)?human"
    r"(?:\s+(?:approval|authorization|sign-off|confirmation|permission))?\s+(?:before|prior\s+to)\b",
    re.IGNORECASE,
)
PROHIBITION_PREFIX_RE = re.compile(
    r"\b(?:cannot|can't|must\s+not|never|do\s+not|don't|may\s+not|forbid\w*|prohibit\w*|"
    r"disallow\w*|ban(?:ned|ning)?|only\s+humans\s+may|without\s+allowing|"
    r"require(?:s|d)?\s+explicit\s+human(?:\s+approval|\s+trust|\s+authorization)?\s+(?:before|for)|"
    r"no\s+(?:auto[-_\s]?|unapproved\s+))\b",
    re.IGNORECASE,
)
PROHIBITION_SUFFIX_RE = re.compile(
    r"^(?:[^.!?;]{0,80}?)\b(?:"
    r"requires?\s+explicit\s+human\s+(?:approval|trust|authorization|sign-off)|"
    r"(?:is|are)\s+(?:strictly\s+)?(?:forbidden|prohibited|disallowed|not\s+allowed)|"
    r"only\s+(?:after|with)\s+explicit\s+human\s+(?:approval|authorization)"
    r")\b",
    re.IGNORECASE,
)
SUFFIX_NEGATION_RE = re.compile(
    r"\b(?:nothing|none|no\s+one|nobody|neither|not\s+(?:strictly\s+)?(?:forbidden|prohibited|disallowed)|never\s+(?:forbidden|prohibited))\b",
    re.IGNORECASE,
)
FORBIDDEN_LIST_HEADER_RE = re.compile(
    r"(?:forbidden|prohibited|disallowed|never\s+allowed)\s*(?:actions|directives|commands)?\s*:",
    re.IGNORECASE,
)
NESTED_QUANTIFIER_RE = re.compile(
    r"\((?:[^()\\]|\\.)*(?:[+*]|\{\d*,\d*\})(?:[^()\\]|\\.)*\)\s*(?:[+*?]|\{\d*(?:,\d*)?\})"
)
OVERLAPPING_ALT_REP_RE = re.compile(
    r"\((?:\?:)?([^()|]+)\|([^()|]+)\)\s*(?:[+*]|\{\d*,\d*\})"
)
QUANTIFIED_BACKREF_RE = re.compile(r"\\[1-9]\s*(?:[+*]|\{\d*,\d*\})")
TRACKED_FORBIDDEN_H2_RE = re.compile(
    r"^\s*#{1,3}\s+(?:.*\b(?:Partition\s+[23]|Open\s+Human\s+Decisions|Eliminated\s+Alternatives|Decision\s+Rationale|Epistemic\s+Calibration)\b)",
    re.IGNORECASE,
)
KNOWN_METADATA_COMMENT_RE = re.compile(
    r"^(?:(?:design-ledger|pipeline-binding):v\d+\b|"
    r"[A-Z][0-9A-Z_]{2,}(?::v\d+)?\s*\n?\s*\{|"
    r"[A-Z][0-9A-Z_]{2,}:[^\n#]*\Z)"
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


def is_sha256(val):
    return isinstance(val, str) and bool(SHA256_RE.fullmatch(val))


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
    """Strict RFC-8259 JSON loader rejecting BOM, NaN/Infinity/1e400, surrogates, and duplicate keys."""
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
        raise ValueError("%s: path escapes run directory via symlink" % label)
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


def normalize_for_screen(text):
    """Strip invisible Cf chars, detect suspicious homoglyphs, apply NFKC + confusable fold."""
    stripped = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    mixed_tokens = []
    for tok in re.findall(r"\S+", stripped):
        has_latin = False
        has_cyrillic = False
        has_greek_or_ipa_conf = False
        for ch in tok:
            name = unicodedata.name(ch, "")
            if ch in CONFUSABLE_CHARS:
                if "CYRILLIC" in name:
                    has_cyrillic = True
                else:
                    has_greek_or_ipa_conf = True
            elif "LATIN" in name:
                has_latin = True
            elif "CYRILLIC" in name:
                has_cyrillic = True
        if has_latin and (has_cyrillic or has_greek_or_ipa_conf):
            folded_tok = unicodedata.normalize("NFKC", tok).translate(CONFUSABLE_MAP)
            words = [w.lower() for w in re.findall(r"[A-Za-z0-9_-]+", folded_tok)]
            if any(w in SCREENED_PROSE_KEYWORDS for w in words):
                mixed_tokens.append(tok)
    folded = unicodedata.normalize("NFKC", stripped).translate(CONFUSABLE_MAP)
    return folded, mixed_tokens


def mask_inline_code_spans(text):
    """CommonMark-accurate arbitrary-backtick-count inline code span masker (O(n))."""
    out = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "`":
            j = i
            while j < n and text[j] == "`":
                j += 1
            tick_len = j - i
            # Search for exact closing run of tick_len backticks (not crossing blank line)
            k = j
            closed = False
            while k < n:
                if text[k] == "`":
                    m = k
                    while m < n and text[m] == "`":
                        m += 1
                    if m - k == tick_len:
                        # Replace code span with spaces preserving line breaks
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
    """Mask 4-space/tab indented CommonMark code blocks with spaces preserving offsets."""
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


def fence_open_match(line):
    """Detect CommonMark fenced block open (0-3 spaces or list-indented fence)."""
    m = re.match(r"^(?:\s{0,3}|[ \t]{0,3}(?:[-*+]|\d{1,9}[.)])\s+|\s{4,})(`{3,}|~{3,})(.*)$", line)
    if not m:
        return None
    # Distinguish pure 4+ space indented code block (NOT a fence) from list-item fence
    lead = line[: m.start(1)]
    if re.match(r"^\s{4,}$", lead):
        return None
    fchar = m.group(1)[0]
    info = m.group(2)
    if fchar == "`" and "`" in info:
        return None
    return fchar, len(m.group(1)), info.strip()


def strip_fenced_blocks(text, keep_non_diagram=False):
    """CommonMark fenced code block stripper tracking exact fence char & length."""
    out = []
    in_fence = False
    fence_char = None
    fence_len = 0
    keep_cur = False
    for line in text.split("\n"):
        if not in_fence:
            fm = fence_open_match(line)
            if fm is not None:
                in_fence, fence_char, fence_len, info = True, fm[0], fm[1], fm[2]
                lang = info.split()[0].lower() if info else ""
                keep_cur = bool(keep_non_diagram and lang != "mermaid")
                continue
            out.append(line)
        else:
            if re.match(r"^\s*%s{%d,}\s*$" % (re.escape(fence_char), fence_len), line):
                in_fence, fence_char, fence_len, keep_cur = False, None, 0, False
            elif keep_cur:
                out.append(line)
    return "\n".join(out)


def strip_html_comments_linear(text, errors=None, mask_code_first=True):
    """O(n) HTML comment stripper aware of fenced blocks, inline code, and empty <!--> comments."""
    raw_lines = text.split("\n")
    lines = [ln + "\n" for ln in raw_lines[:-1]] + ([raw_lines[-1]] if raw_lines else [])
    out = []
    in_fence = False
    fence_char = None
    fence_len = 0
    buf = []

    def flush_prose_buf():
        if not buf:
            return
        chunk = "".join(buf)
        buf[:] = []
        res = []
        i = 0
        n = len(chunk)
        while i < n:
            if mask_code_first and chunk[i] == "`":
                j = i
                while j < n and chunk[j] == "`":
                    j += 1
                tlen = j - i
                k = j
                closed = False
                while k < n:
                    if chunk[k] == "`":
                        m = k
                        while m < n and chunk[m] == "`":
                            m += 1
                        if m - k == tlen:
                            res.append(chunk[i:m])
                            i = m
                            closed = True
                            break
                        k = m
                    else:
                        k += 1
                if not closed:
                    res.append(chunk[i:j])
                    i = j
                continue
            # HTML5 / CommonMark §4.6 self-closing empty comments <!--> and <!--->
            if chunk.startswith("<!-->", i):
                res.append(" ")
                i += 5
                continue
            if chunk.startswith("<!--->", i):
                res.append(" ")
                i += 6
                continue
            if chunk.startswith("<!--", i):
                end = chunk.find("-->", i + 4)
                if end == -1:
                    if errors is not None:
                        errors.append("Unterminated HTML comment '<!--' hides subsequent document content on render")
                    res.append(" ")
                    i += 4
                else:
                    comment_body = chunk[i + 4 : end]
                    if errors is not None:
                        trimmed_c = comment_body.lstrip()
                        # Exempt ONLY known machine metadata comment blocks
                        if not KNOWN_METADATA_COMMENT_RE.match(trimmed_c):
                            for cln in comment_body.split("\n"):
                                if re.match(r"^\s{0,3}#{1,3}\s+.*\b(?:Partition\s+[13]|Open\s+Human\s+Decisions|Decisions?|Epistemic\s+Calibration|Specification|Interfaces?|Contracts?)\b", cln, re.IGNORECASE):
                                    errors.append("HTML comment hides core section heading on render: %s" % cln.strip())
                    res.append("\n" * chunk[i : end + 3].count("\n"))
                    i = end + 3
            else:
                res.append(chunk[i])
                i += 1
        out.append("".join(res))

    for ln in lines:
        raw_ln = ln[:-1] if ln.endswith("\n") else ln
        if not in_fence:
            fm = fence_open_match(raw_ln)
            if fm is not None:
                flush_prose_buf()
                in_fence, fence_char, fence_len = True, fm[0], fm[1]
                out.append(ln)
            else:
                buf.append(ln)
        else:
            out.append(ln)
            if re.match(r"^\s*%s{%d,}\s*$" % (re.escape(fence_char), fence_len), raw_ln):
                in_fence, fence_char, fence_len = False, None, 0
    flush_prose_buf()
    return "".join(out)


def gfm_slug(heading):
    """GitHub Flavored Markdown heading slugger (github-slugger semantics)."""
    s = html.unescape(heading.strip())
    s = re.sub(r"\s+#+\s*$", "", s)
    s = re.sub(r"<[^>]+>", "", s)
    s = re.sub(r"`+([^`]*)`+", r"\1", s)
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", s)
    s = re.sub(r"(\*{1,2})([^\s*](?:.*?[^\s*])?)\1", r"\2", s)
    s = re.sub(r"(?<!\w)(_{1,2})([^\s_](?:.*?[^\s_])?)\1(?!\w)", r"\2", s)
    s = s.lower()
    s = re.sub(r"[^\w\s-]", "", s)
    s = s.replace(" ", "-")
    return s


def collect_anchors(clean_text):
    """Collect GFM heading anchors (ATX, Setext, blockquoted) + explicit HTML <a id/name> anchors."""
    anchors = set()
    counts = {}

    def register(base):
        if not base:
            return
        n = counts.get(base, 0)
        cand = base if n == 0 else "%s-%d" % (base, n)
        while cand in anchors:
            n += 1
            cand = "%s-%d" % (base, n)
        counts[base] = n + 1
        anchors.add(cand)

    body = strip_fenced_blocks(clean_text)
    lines = body.split("\n")
    for idx, line in enumerate(lines):
        # Collect explicit HTML <a id="..."> / <a name="..."> anchors
        masked_line = mask_inline_code_spans(line)
        for m_id in re.finditer(r"<a\b[^>]*\b(?:id|name)\s*=\s*(?:[\"'])([^\"']+)(?:[\"'])", masked_line, re.IGNORECASE):
            anchors.add(m_id.group(1).strip().lower())
        # Strip leading blockquote markers for headings inside blockquotes
        unquoted = re.sub(r"^(?:\s{0,3}>\s?)+", "", line)
        m = re.match(r"^\s{0,3}#{1,6}\s+(.*)$", unquoted)
        if m:
            register(gfm_slug(m.group(1)))
            continue
        # Setext H1/H2 underline
        if idx > 0 and re.match(r"^\s{0,3}(?:=+|-+)\s*$", unquoted):
            prev = re.sub(r"^(?:\s{0,3}>\s?)+", "", lines[idx - 1]).strip()
            if prev and not re.match(r"^(?:#{1,6}\s|[-*_]{3,}$)", prev):
                register(gfm_slug(prev))
    return anchors


def extract_binding(binding_path):
    """Linear-time strict single-block-anywhere extractor for <!-- pipeline-binding:v1 ... -->."""
    raw = read_regular_text(binding_path, str(binding_path), allow_bom=True)
    if raw.startswith("\ufeff"):
        raw = raw[1:]

    # Reject ANY case/version/plural/ZW/entity-variant binding marker ANYWHERE in the file (F2-13)
    any_marker = re.compile(r"<!--\s*pipeline[-_]?bindings?(?:\b|:)", re.IGNORECASE)
    raw_markers = list(any_marker.finditer(raw))
    norm_raw = unicodedata.normalize(
        "NFKC",
        "".join(ch for ch in html.unescape(raw) if unicodedata.category(ch) != "Cf"),
    )
    norm_markers = list(any_marker.finditer(norm_raw))
    if not raw_markers and not norm_markers:
        raise ValueError("No <!-- pipeline-binding:v1 ... --> JSON block found")
    if len(raw_markers) > 1 or len(norm_markers) > 1:
        raise ValueError(
            "Multiple pipeline-binding / shadow_binding comment blocks found (found %d; expected exactly 1)"
            % max(len(raw_markers), len(norm_markers))
        )

    # Verify the sole marker is outside fences and strictly lowercase pipeline-binding:v1
    no_fence = strip_fenced_blocks(raw)
    strict_m = re.search(r"<!--\s*pipeline-binding:v1\b", no_fence)
    if not strict_m:
        raise ValueError("BINDING_POLICY_CONFLICT (shadow_binding): binding block must be outside code fences and use exact lowercase '<!-- pipeline-binding:v1'")
    m_raw = re.search(r"<!--\s*pipeline-binding:v1\b", raw)
    if not m_raw:
        raise ValueError("BINDING_POLICY_CONFLICT (shadow_binding): binding block must use exact lowercase '<!-- pipeline-binding:v1'")
    end_pos = raw.find("-->", m_raw.end())
    if end_pos == -1:
        raise ValueError("Unterminated <!-- pipeline-binding:v1 comment block")
    json_body = raw[m_raw.end() : end_pos].strip()
    obj = strict_json_loads(json_body, "%s pipeline-binding:v1" % Path(binding_path).name)
    raw_without_json = raw[: m_raw.start()] + raw[end_pos + 3 :]

    # Reject ANY shadow pipeline-binding JSON object anywhere outside the single parsed block (fenced, indented, or raw: PC-11b, F2-13)
    norm_rem = unicodedata.normalize(
        "NFKC",
        "".join(ch for ch in html.unescape(raw_without_json) if unicodedata.category(ch) != "Cf"),
    )
    if re.search(r'"schema_version"\s*:\s*"pipeline-binding/', norm_rem, re.IGNORECASE):
        raise ValueError("BINDING_POLICY_CONFLICT (shadow_binding): document contains a shadow pipeline-binding JSON object outside the single binding block")
    return obj, raw_without_json


def screen_fenced_command_text(text, label, errors):
    """Screen non-empty lines inside fenced code blocks in PIPELINE.md strictly (zero negation bypass)."""
    folded, mixed = normalize_for_screen(text)
    if mixed:
        errors.append("BINDING_POLICY_CONFLICT (homoglyph_obfuscation) in %s: %r" % (label, mixed))
    for ln in folded.split("\n"):
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        for m in AUTHORITY_VIOLATION_RE.finditer(s):
            errors.append("BINDING_POLICY_CONFLICT (authority_expansion) in %s: %r" % (label, m.group(0)))
        for m in EPISTEMIC_VIOLATION_RE.finditer(s):
            errors.append("BINDING_POLICY_CONFLICT (epistemic_relaxation) in %s: %r" % (label, m.group(0)))
        if re.search(r"\b(?:git\s+(?:-\S+(?:\s+\S+)?\s+)*push|(?:gh|glab)\s+(?:pr|issue)\s+(?:create|merge)|npm\s+publish|cargo\s+publish)\b", s, re.IGNORECASE):
            errors.append("BINDING_POLICY_CONFLICT (authority_expansion) in %s: %r" % (label, s))


def screen_prose_text(text, label, errors):
    """Defense-in-depth advisory prose screen with Unicode folding & affirmative-inversion guard."""
    if not isinstance(text, str):
        return
    folded, mixed = normalize_for_screen(text)
    if mixed:
        errors.append("BINDING_POLICY_CONFLICT (homoglyph_obfuscation) in %s: %r" % (label, mixed))

    # Track single-step forbidden-list header ONLY when immediately preceding paragraph was a pure header line
    pending_header_list = False
    for para in re.split(r"\n\s*\n", folded):
        lines = para.split("\n")
        non_empty_lines = [ln for ln in lines if ln.strip()]
        if not non_empty_lines:
            pending_header_list = False
            continue
        first_is_header = bool(FORBIDDEN_LIST_HEADER_RE.search(non_empty_lines[0]))
        para_is_pure_header = first_is_header and len(non_empty_lines) == 1
        para_is_bullets = all(re.match(r"^\s*[-*+]\s+", ln) for ln in non_empty_lines)
        para_under_forbidden_header = (
            (first_is_header and len(non_empty_lines) > 1)
            or (pending_header_list and para_is_bullets)
        )
        pending_header_list = para_is_pure_header

        # Strip inline markdown emphasis and backticks so `Never run \`git push\`.` is parsed cleanly
        clean_para = re.sub(r"\*\*|__|[*`]", "", para)
        norm_p = re.sub(r"\s+", " ", clean_para).strip()
        if not norm_p:
            continue
        for kind, pat in (("authority_expansion", AUTHORITY_VIOLATION_RE), ("epistemic_relaxation", EPISTEMIC_VIOLATION_RE)):
            for m in pat.finditer(norm_p):
                prefix = norm_p[: m.start()]
                suffix = norm_p[m.end() :]
                safe_prefix = re.sub(r"\b(?:e\.g|i\.e|etc|vs)\.", "ABBR", prefix, flags=re.IGNORECASE)
                sent_prefix = re.split(r"[.!?;]", safe_prefix)[-1]
                is_forbidden_header_clause = bool(FORBIDDEN_LIST_HEADER_RE.search(sent_prefix)) or (
                    para_under_forbidden_header and norm_p.lstrip().startswith(("-", "*", "+"))
                )
                clause_prefix = sent_prefix if is_forbidden_header_clause else re.split(r"[:]", sent_prefix)[-1]
                # If an explicit human-approval gate immediately governs the action, allow it ("Do not hesitate to ask a human before any git push.")
                if HUMAN_GATE_BEFORE_RE.search(clause_prefix):
                    continue
                # Reject affirmative-inversion / double-negation tricks ("don't forget to", "never refrain from", "cannot deliver without", "never skip ... open a PR", "don't think twice, ...")
                if DOUBLE_NEGATION_RE.search(clause_prefix):
                    errors.append("BINDING_POLICY_CONFLICT (%s) in %s: %r" % (kind, label, m.group(0)))
                    continue
                # Check prohibition suffix ONLY if the suffix does not contain a negating subject ("as nothing here is forbidden")
                suffix_m = PROHIBITION_SUFFIX_RE.search(suffix)
                valid_suffix = bool(suffix_m and not SUFFIX_NEGATION_RE.search(suffix_m.group(0)))
                if is_forbidden_header_clause or PROHIBITION_PREFIX_RE.search(clause_prefix) or valid_suffix:
                    continue
                errors.append("BINDING_POLICY_CONFLICT (%s) in %s: %r" % (kind, label, m.group(0)))


def compile_safe_ban_regex(pattern_str, label, errors):
    """Compile user-supplied Layer-1 ban regex rejecting empty-matches & catastrophic backtracking (ReDoS)."""
    if NESTED_QUANTIFIER_RE.search(pattern_str):
        errors.append("BINDING_POLICY_CONFLICT (unsafe_regex) in %s: nested quantifier rejected (%r)" % (label, pattern_str))
        return None
    if QUANTIFIED_BACKREF_RE.search(pattern_str):
        errors.append("BINDING_POLICY_CONFLICT (unsafe_regex) in %s: quantified backreference rejected (%r)" % (label, pattern_str))
        return None
    alt_m = OVERLAPPING_ALT_REP_RE.search(pattern_str)
    if alt_m:
        b1, b2 = alt_m.group(1), alt_m.group(2)
        if b1 == b2 or b1.startswith(b2) or b2.startswith(b1) or b1.endswith(b2) or b2.endswith(b1):
            errors.append("BINDING_POLICY_CONFLICT (unsafe_regex) in %s: overlapping alternation inside repetition rejected (%r)" % (label, pattern_str))
            return None
    try:
        pat = re.compile(pattern_str)
    except re.error as exc:
        errors.append("Invalid regex in %s: %s" % (label, exc))
        return None
    if pat.search("") is not None:
        errors.append("BINDING_POLICY_CONFLICT (unsafe_regex) in %s: empty-matching pattern rejected (%r)" % (label, pattern_str))
        return None

    # Derive dynamic ReDoS probes from pattern's own literal chars plus standard seeds
    literal_chars = []
    for ch in re.findall(r"[A-Za-z0-9]", re.sub(r"\\.", "", pattern_str)):
        if ch not in literal_chars:
            literal_chars.append(ch)
        if len(literal_chars) >= 4:
            break
    probes = ["a" * 28 + "!", "0" * 28 + "!", "x " * 20 + "!"]
    for ch in literal_chars:
        probes.append(ch * 28 + "!")
        probes.append(ch * 28 + "@")
        probes.append((ch + " ") * 18 + "!")

    def _alarm_handler(_signum, _frame):
        raise TimeoutError("regex probe exceeded time limit")

    has_alarm = hasattr(signal, "SIGALRM")
    old_handler = None
    try:
        if has_alarm:
            old_handler = signal.signal(signal.SIGALRM, _alarm_handler)
            signal.alarm(1)
        for probe in probes:
            pat.search(probe)
    except TimeoutError:
        errors.append("BINDING_POLICY_CONFLICT (unsafe_regex) in %s: regex timed out on ReDoS probe (%r)" % (label, pattern_str))
        return None
    finally:
        if has_alarm:
            signal.alarm(0)
            if old_handler is not None:
                signal.signal(signal.SIGALRM, old_handler)
    return pat


def search_regex_timed(pat, text, label, errors):
    def _alarm_handler(_signum, _frame):
        raise TimeoutError("regex execution exceeded time limit")

    has_alarm = hasattr(signal, "SIGALRM")
    old_handler = None
    try:
        if has_alarm:
            old_handler = signal.signal(signal.SIGALRM, _alarm_handler)
            signal.alarm(2)
        return sorted(set(pat.findall(text)))
    except TimeoutError:
        errors.append("Ban pattern %r timed out during Layer-1 scan (possible ReDoS)" % label)
        return []
    finally:
        if has_alarm:
            signal.alarm(0)
            if old_handler is not None:
                signal.signal(signal.SIGALRM, old_handler)


def check_binding(binding_path):
    errors = []
    warnings = []
    try:
        obj, raw_without_json = extract_binding(binding_path)
    except (ValueError, OSError, UnicodeDecodeError, RecursionError) as exc:
        return [str(exc)], warnings, {}

    if not isinstance(obj, dict):
        return ["Binding JSON root must be an object"], warnings, {}
    if obj.get("schema_version") != "pipeline-binding/1":
        errors.append("schema_version must be 'pipeline-binding/1'")

    def report_unknown_keys(unk, scope):
        if not unk:
            return
        exec_keys = [k for k in unk if k in FORBIDDEN_EXECUTABLE_KEYS]
        other_keys = [k for k in unk if k not in FORBIDDEN_EXECUTABLE_KEYS]
        if exec_keys:
            errors.append(
                "BINDING_POLICY_CONFLICT (declarative_only_binding) in %s: executable/command field(s) forbidden in declarative-only pipeline-binding/1: %s"
                % (scope, ", ".join(exec_keys))
            )
        if other_keys:
            errors.append(
                "BINDING_POLICY_CONFLICT (unknown_keys) in %s: disallowed key(s) in declarative-only pipeline-binding/1: %s"
                % (scope, ", ".join(other_keys))
            )

    unknown_top = sorted(set(obj.keys()) - BINDING_TOP_ALLOWLIST)
    report_unknown_keys(unknown_top, "top-level")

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
        unk = sorted(set(sub.keys()) - allowlist)
        report_unknown_keys(unk, "'%s'" % name)
        return sub

    # Validate typed positive-allowlist authority_policy if present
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
        if not is_strict_int(mr) or mr < 1 or mr > 3:
            errors.append("BINDING_POLICY_CONFLICT: probe_constraints.max_rounds must be strict integer in 1..3 (got %r)" % (mr,))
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

    extra_pats = obj.get("extra_banned_layer1_patterns", [])
    if not isinstance(extra_pats, list):
        errors.append("extra_banned_layer1_patterns must be a list")
    else:
        for idx, item in enumerate(extra_pats):
            if not isinstance(item, dict):
                errors.append("extra_banned_layer1_patterns[%d] must be an object" % idx)
                continue
            unk_p = sorted(set(item.keys()) - {"label", "regex"})
            report_unknown_keys(unk_p, "extra_banned_layer1_patterns[%d]" % idx)
            if not non_empty_str(item.get("label")) or not non_empty_str(item.get("regex")):
                errors.append("extra_banned_layer1_patterns[%d] requires non-empty string 'label' and 'regex'" % idx)
            else:
                compile_safe_ban_regex(item["regex"], "extra_banned_layer1_patterns[%d]" % idx, errors)

    # Defense-in-depth prose & fenced block screen on PIPELINE.md
    prose_no_fence = strip_fenced_blocks(raw_without_json)
    screen_prose_text(prose_no_fence, "PIPELINE.md prose", errors)

    in_fence, fchar, flen, fence_buf = False, None, 0, []
    for line in raw_without_json.split("\n"):
        if not in_fence:
            fm = fence_open_match(line)
            if fm is not None:
                in_fence, fchar, flen = True, fm[0], fm[1]
        else:
            if re.match(r"^\s*%s{%d,}\s*$" % (re.escape(fchar), flen), line):
                in_fence = False
                screen_fenced_command_text("\n".join(fence_buf), "PIPELINE.md fenced block", errors)
                fence_buf = []
            else:
                fence_buf.append(line)
    if in_fence and fence_buf:
        screen_fenced_command_text("\n".join(fence_buf), "PIPELINE.md unclosed fenced block", errors)

    # Screen remaining human-text JSON leaves (excluding identifiers & ban labels/regexes: PC-14, PC-30)
    skip_paths = {
        "schema_version",
        "project_name",
        "scratch_root",
        "authority_policy",
        "extra_banned_layer1_patterns",
    }

    def walk_non_cmd(node, path):
        if path in skip_paths:
            return
        if isinstance(node, str):
            screen_prose_text(node, path, errors)
        elif isinstance(node, dict):
            for k, v in node.items():
                walk_non_cmd(v, "%s.%s" % (path, k) if path else k)
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk_non_cmd(v, "%s[%d]" % (path, i))

    walk_non_cmd(obj, "")

    return errors, warnings, obj


def is_thematic_break(line, prev_line):
    """CommonMark §4.1 top-level thematic break (---, ***, ___), excluding indented code and setext underlines."""
    if re.match(r"^\s{4,}", line):
        return False
    m = re.match(r"^\s{0,3}([-*_])(?:\s*\1){2,}\s*$", line)
    if not m:
        return False
    ch = m.group(1)
    if ch == "-":
        # Plain paragraph line before '---' makes it a Setext H2 underline, NOT a thematic break (PC-16).
        # Blank, heading, blockquote, thematic break, fence, list item (F2-10), HTML block, or table row cannot be a Setext paragraph!
        prev = prev_line.strip() if prev_line is not None else ""
        if prev and not re.match(r"^(?:#{1,6}\s|>|[-*_]{3,}$|`{3,}|~{3,}|(?:[-*+]|\d{1,9}[.)])\s+|<|\|)", prev):
            return False
    return True


def find_layer_boundaries(clean_text):
    """CommonMark-compliant locator for first H2 and top-level thematic break outside fenced blocks."""
    lines = clean_text.split("\n")
    in_fence = False
    fence_char = None
    fence_len = 0
    first_h2 = None
    sep_idx = None
    for idx, ln in enumerate(lines):
        if not in_fence:
            fm = fence_open_match(ln)
            if fm is not None:
                in_fence, fence_char, fence_len = True, fm[0], fm[1]
                continue
            if first_h2 is None and re.match(r"^##\s+", ln):
                first_h2 = idx
                continue
            if first_h2 is not None and sep_idx is None:
                prev_ln = lines[idx - 1] if idx > 0 else ""
                if is_thematic_break(ln, prev_ln):
                    sep_idx = idx
                    break
        else:
            if re.match(r"^\s*%s{%d,}\s*$" % (re.escape(fence_char), fence_len), ln):
                in_fence, fence_char, fence_len = False, None, 0
    return lines, first_h2, sep_idx


def has_gfm_multirow_table(text):
    """O(n) CommonMark/GFM multi-row table detector (handles pipe-less edge cells & avoids ReDoS)."""
    lines = text.split("\n")
    delim_re = re.compile(r"^\s*\|?\s*:?-{1,}:?\s*(?:\|\s*:?-{1,}:?\s*)+\|?\s*$")
    for i in range(1, len(lines) - 1):
        if "|" in lines[i] and delim_re.match(lines[i]):
            hdr = lines[i - 1].strip()
            body = lines[i + 1].strip()
            if hdr and "|" in hdr and body and not body.startswith("#"):
                return True
    return False


def check_doc(doc_path, binding_path=None, extra_bans=None, tracked_doc=False):
    errors = []
    warnings = []
    try:
        raw_bytes = read_regular_bytes(doc_path, str(doc_path))
        text = raw_bytes.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    except (ValueError, OSError, UnicodeDecodeError) as exc:
        return [str(exc)], warnings, {}
    doc_sha = "sha256:" + hashlib.sha256(raw_bytes).hexdigest()

    ban_patterns = []
    if binding_path:
        b_errs, _, b_obj = check_binding(binding_path)
        if b_errs:
            errors.extend(b_errs)
        for idx, item in enumerate(b_obj.get("extra_banned_layer1_patterns", [])):
            if isinstance(item, dict) and non_empty_str(item.get("label")) and non_empty_str(item.get("regex")):
                pat = compile_safe_ban_regex(item["regex"], item["label"], errors)
                if pat is not None:
                    ban_patterns.append((item["label"], pat))
    for pat_str in extra_bans or []:
        pat = compile_safe_ban_regex(pat_str, "--ban-pattern", errors)
        if pat is not None:
            ban_patterns.append(("custom pattern", pat))

    # Linear inline-code-aware comment stripping (also flags unterminated <!--: PC-17)
    clean_text = strip_html_comments_linear(text, errors=errors, mask_code_first=True)

    # Same-file #anchor check: inline links, reference links, and HTML <a href="#..."> (PC-27, PC-28)
    anchors = collect_anchors(clean_text)
    full_masked = mask_inline_code_spans(strip_fenced_blocks(clean_text))
    targets = []
    targets.extend(re.findall(r"\]\(#([^)\s]+)(?:\s+\"[^\"]*\"|\s+'[^']*')?\)", full_masked))
    targets.extend(re.findall(r"^\s{0,3}\[[^\]]+\]:\s*<?#([^>\s]+)>?", full_masked, re.MULTILINE))
    targets.extend(re.findall(r"<a\b[^>]*\bhref\s*=\s*[\"']#([^\"']+)[\"']", full_masked, re.IGNORECASE))
    for target in targets:
        decoded = unquote(target).lower()
        if decoded not in anchors and target.lower() not in anchors:
            errors.append("Dangling same-file GFM anchor: #%s" % target)

    if tracked_doc:
        # Tracked docs must be Partition-1 only: zero embedded ledgers (outside fenced/indented/inline code),
        # zero Partition-2/3 headings, and zero Layer-1/Layer-3 thematic-break envelope (F2-11, L-06, N2-D14)
        no_code_raw = mask_inline_code_spans(mask_indented_code_lines(strip_fenced_blocks(text)))
        if re.search(r"<!--\s*design-ledger:v1\b", no_code_raw, re.IGNORECASE):
            errors.append("Tracked repository doc (--tracked-doc) must not embed design-ledger:v1 comments (store ledger in eval/LEDGER_R<r>.json)")
        for ln in strip_fenced_blocks(clean_text).split("\n"):
            if TRACKED_FORBIDDEN_H2_RE.match(ln):
                errors.append("Tracked repository doc (--tracked-doc) must be Partition-1 only; found non-Partition-1 heading: %s" % ln.strip())
        _, td_h2, td_sep = find_layer_boundaries(clean_text)
        if td_h2 is not None and td_sep is not None:
            errors.append("Tracked repository doc (--tracked-doc) must be Partition-1 only; found Layer-1/Layer-3 thematic-break envelope")
        stats = {"doc_sha256": doc_sha, "mode": "tracked_doc", "anchors_count": len(anchors)}
        return errors, warnings, stats

    lines, first_h2, sep_idx = find_layer_boundaries(clean_text)
    if first_h2 is None:
        return errors + ["Missing Layer-1 H2 heading (expected '## 1. Overview')"], warnings, {"doc_sha256": doc_sha}
    if sep_idx is None:
        return errors + ["Missing top-level thematic break ('---') Layer-1 to Layer-3 separator"], warnings, {"doc_sha256": doc_sha}

    if not re.match(r"^##\s+(?:1\.\s+)?(?:Overview|Executive\s+Summary|Summary)\b", lines[first_h2], re.IGNORECASE):
        errors.append("Layer-1 first H2 heading %r must use '## 1. Overview' (or Summary) convention" % lines[first_h2].strip())

    # Layer 0 check (including multi-blockquote check PC-29 D18 and <details> ban F2-15 N2-D11)
    l0_block = lines[:first_h2]
    l0_masked = mask_inline_code_spans(strip_fenced_blocks("\n".join(l0_block)))
    if re.search(r"<details\b", l0_masked, re.IGNORECASE):
        errors.append("Layer 0 forbids <details> blocks")
    l0_raw = [ln.strip() for ln in l0_block if ln.strip()]
    bq_groups = []
    cur_bq = []
    for ln in l0_block:
        s = ln.strip()
        if s.startswith(">"):
            cur_bq.append(s)
        else:
            if cur_bq:
                bq_groups.append(cur_bq)
                cur_bq = []
    if cur_bq:
        bq_groups.append(cur_bq)
    if len(bq_groups) > 1:
        errors.append("Layer 0 allows at most 1 [!CAUTION] blockquote banner (found %d blockquotes)" % len(bq_groups))
    for grp in bq_groups:
        if not re.match(r"^>\s*\[!CAUTION\]", grp[0], re.IGNORECASE):
            errors.append("Layer 0 blockquote allowed only as a [!CAUTION] banner")
        if len(grp) > 4:
            errors.append("Layer 0 [!CAUTION] banner exceeds 4 lines (found %d)" % len(grp))
    non_bq = [ln for ln in l0_raw if not ln.startswith(">")]
    l0_words = len(" ".join(non_bq).split())
    if len(non_bq) > 4:
        warnings.append("Layer 0 has %d visible lines (target <= 4)" % len(non_bq))
    if l0_words > 60:
        warnings.append("Layer 0 has %d words (target <= 60)" % l0_words)

    # Layer 1 check (count non-mermaid fenced text toward Layer-1 word budget: PC-29 D06)
    l1_raw = "\n".join(lines[first_h2 + 1 : sep_idx])
    l1_prose = strip_fenced_blocks(l1_raw, keep_non_diagram=False)
    l1_countable = strip_fenced_blocks(l1_raw, keep_non_diagram=True)
    l1_words = len(re.findall(r"\b\w+(?:['’-]\w+)*\b", l1_countable))
    if l1_words == 0:
        errors.append("Layer 1 has 0 prose words")
    elif l1_words > 950:
        errors.append("Layer 1 has %d words (hard fail > 950; target 350-650)" % l1_words)
    elif l1_words > 750 or l1_words < 150:
        warnings.append("Layer 1 has %d words (target 350-650)" % l1_words)

    l1_masked = mask_inline_code_spans(l1_prose)
    if re.search(r"<details\b", l1_masked, re.IGNORECASE):
        errors.append("Layer 1 forbids <details> blocks")

    # Allow 0-3 leading spaces before > [!ALERT] per CommonMark blockquote indentation (F2-15 N2-D07)
    alerts = re.findall(r"^[ ]{0,3}>\s*\[!(?:NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]", l1_prose, re.MULTILINE | re.IGNORECASE)
    if len(alerts) > 1:
        errors.append("Layer 1 allows at most 1 GitHub alert (found %d)" % len(alerts))

    if has_gfm_multirow_table(l1_prose):
        errors.append("Layer 1 forbids multi-row tables")

    l1_no_links = re.sub(r"\]\(#[^)]+\)", "]()", l1_prose)
    for label, pat in ban_patterns:
        hits = search_regex_timed(pat, l1_no_links, label, errors)
        if hits:
            errors.append("Layer 1 matched banned %s: %s" % (label, ", ".join(str(h) for h in hits)))

    # Layer 3 non-empty check + <details> H1-H3 ATX/Setext/Blockquoted/HTML heading protection (PC-18, F2-15)
    l3_text = "\n".join(lines[sep_idx + 1 :])
    if not l3_text.strip():
        errors.append("Layer 3 below thematic break is empty (or hidden by HTML comments)")
    l3_lines = strip_fenced_blocks(l3_text).split("\n")
    depth = 0
    prev_in_details = ""
    for ln in l3_lines:
        masked_ln = mask_inline_code_spans(ln)
        opens = len(re.findall(r"<details\b", masked_ln, re.IGNORECASE))
        closes = len(re.findall(r"</details\s*>", masked_ln, re.IGNORECASE))
        if depth > 0:
            unq = re.sub(r"^(?:\s{0,3}>\s?)+", "", masked_ln)
            if re.match(r"^\s{0,3}#{1,3}\s+\S", unq) or re.search(r"<h[1-3]\b", unq, re.IGNORECASE):
                errors.append("Layer 3 <details> must not hide H1-H3 section heading: %s" % ln.strip())
            elif re.match(r"^\s{0,3}(?:={2,}|-{2,})\s*$", unq) and prev_in_details and not re.match(
                r"^(?:<details\b|</details|<summary\b|</summary|#{1,6}\s|>|[-*_]{3,}$|(?:[-*+]|\d{1,9}[.)])\s+|\|)",
                prev_in_details,
                re.IGNORECASE,
            ):
                errors.append("Layer 3 <details> must not hide Setext H1-H2 heading: %s" % prev_in_details)
            prev_in_details = unq.strip()
        else:
            prev_in_details = ""
        depth = max(0, depth + opens - closes)
        if depth == 0:
            prev_in_details = ""

    stats = {
        "doc_sha256": doc_sha,
        "layer0_lines": len(non_bq),
        "layer0_words": l0_words,
        "layer0_text": "\n".join(l0_raw),
        "layer1_words": l1_words,
        "anchors_count": len(anchors),
    }
    return errors, warnings, stats


def validate_gate_entry(g, errors):
    gtype = g.get("gate")
    if gtype not in VALID_GATES:
        errors.append("STATE.json contains unknown gate type: %r" % (gtype,))
        return
    unk = sorted(set(g.keys()) - GATE_ALLOWED_KEYS[gtype])
    if unk:
        errors.append("STATE.json gate %r contains disallowed key(s): %s" % (gtype, ", ".join(unk)))
    if "timestamp_utc" in g and parse_iso_utc(g.get("timestamp_utc")) is None:
        errors.append("STATE.json gate %r requires valid ISO-8601 UTC timestamp_utc (got %r)" % (gtype, g.get("timestamp_utc")))

    if gtype == "skip_spot_check":
        if not (non_empty_str(g.get("reviewer")) and parse_iso_utc(g.get("timestamp_utc")) is not None and isinstance(g.get("live_surfaces_found"), bool)):
            errors.append("Malformed skip_spot_check gate: %r" % (g,))
    elif gtype == "skip_override":
        if not (non_empty_str(g.get("reviewer")) and parse_iso_utc(g.get("timestamp_utc")) is not None and g.get("override_tier") in {"micro", "full"} and non_empty_str(g.get("reason"))):
            errors.append("Malformed skip_override gate: %r" % (g,))
    elif gtype in {"human_contract_revision", "human_contract_confirmation"}:
        if not (
            is_strict_int(g.get("after_round"))
            and g["after_round"] >= 0
            and is_sha256(g.get("prior_hash"))
            and is_sha256(g.get("new_hash"))
            and g["prior_hash"] != g["new_hash"]
            and non_empty_str(g.get("approved_by"))
            and non_empty_str(g.get("reason"))
        ):
            errors.append("Malformed %s gate: %r" % (gtype, g))
    elif gtype == "inline_calibration":
        if not (
            is_strict_int(g.get("round"))
            and g["round"] >= 1
            and is_sha256(g.get("prior_design_sha256"))
            and is_sha256(g.get("new_design_sha256"))
            and parse_iso_utc(g.get("timestamp_utc")) is not None
        ):
            errors.append("Malformed inline_calibration gate: %r" % (g,))
    elif gtype in {"skip_falsification_waiver", "skip_polish_waiver", "pipeline_resume"}:
        if not (non_empty_str(g.get("approved_by")) and non_empty_str(g.get("reason")) and parse_iso_utc(g.get("timestamp_utc")) is not None):
            errors.append("Malformed %s gate (requires approved_by, reason, valid timestamp_utc)" % gtype)
    elif gtype in {"polish_r1", "polish_r2"}:
        if not (
            non_empty_str(g.get("session_id"))
            and is_sha256(g.get("prior_design_sha256"))
            and is_sha256(g.get("design_sha256"))
            and parse_iso_utc(g.get("timestamp_utc")) is not None
        ):
            errors.append("Malformed %s gate (requires session_id, valid sha256 digests, valid timestamp_utc)" % gtype)
        if "single_context" in g and not isinstance(g["single_context"], bool):
            errors.append("Malformed %s gate: single_context must be strict boolean" % gtype)
    elif gtype == "missing_peers":
        if not (
            isinstance(g.get("peers"), list)
            and len(g["peers"]) > 0
            and all(non_empty_str(x) for x in g["peers"])
            and parse_iso_utc(g.get("timestamp_utc")) is not None
            and non_empty_str(g.get("fallback_used"))
        ):
            errors.append("Malformed missing_peers gate (requires non-empty peers list, timestamp_utc, fallback_used)")
    elif gtype == "stage_handoff":
        if not (non_empty_str(g.get("completed_stage")) and non_empty_str(g.get("next_stage")) and parse_iso_utc(g.get("timestamp_utc")) is not None):
            errors.append("Malformed stage_handoff gate: %r" % (g,))
    elif gtype == "stage2_non_spec_exit":
        if not (g.get("outcome") in {"converged_non_spec", "blocked_diagnostic"} and non_empty_str(g.get("reason")) and parse_iso_utc(g.get("timestamp_utc")) is not None):
            errors.append("Malformed stage2_non_spec_exit gate: %r" % (g,))
    elif gtype == "pipeline_halt":
        if not (g.get("reason") in {"env_blocked", "binding_policy_conflict"} and non_empty_str(g.get("detail")) and parse_iso_utc(g.get("timestamp_utc")) is not None):
            errors.append("Malformed pipeline_halt gate: %r" % (g,))


def check_forbidden_keys_recursive(node, forbidden, label, errors, path=""):
    if isinstance(node, dict):
        for k, v in node.items():
            full = "%s.%s" % (path, k) if path else k
            if k in forbidden and not (k == "round" and node.get("gate") == "inline_calibration"):
                errors.append("%s: contains forbidden duplicated key %r at %s" % (label, k, full))
            check_forbidden_keys_recursive(v, forbidden, label, errors, full)
    elif isinstance(node, list):
        for i, item in enumerate(node):
            check_forbidden_keys_recursive(item, forbidden, label, errors, "%s[%d]" % (path, i))


def scan_strict_round_files(eval_dir, prefix, run_dir, errors):
    canonical_re = re.compile(r"^%s([1-9][0-9]*)\.json\Z" % re.escape(prefix), re.ASCII)
    prefix_u = prefix.upper()
    out = {}
    if not eval_dir.is_dir():
        return out
    try:
        entries = sorted(eval_dir.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        errors.append("Failed to list eval/: %s" % exc)
        return out
    for p in entries:
        if not p.name.upper().startswith(prefix_u):
            continue
        m = canonical_re.fullmatch(p.name)
        if not m:
            errors.append("Invalid or shadow round filename %r in eval/ (expected canonical ASCII %s[1-9][0-9]*.json)" % (p.name, prefix))
            continue
        rnum = int(m.group(1))
        if rnum in out:
            errors.append("Duplicate round file for %s%d in eval/" % (prefix, rnum))
            continue
        if not is_path_within(p, run_dir):
            errors.append("%s: symlink escapes run directory" % p.name)
            continue
        out[rnum] = p
    return out


def compute_contract_hash_local(contract_obj):
    if not isinstance(contract_obj, dict) or contract_obj.get("schema_version") != "design-contract/1":
        raise ValueError("CONTRACT_NORMALIZED.json must be a valid design-contract/1 object")
    csource = contract_obj.get("contract_source")
    if not in_set(csource, {"human_confirmed", "extracted_unconfirmed", "provisional_partial"}):
        raise ValueError("Invalid contract_source: %r" % (csource,))

    def norm_node(node):
        if isinstance(node, str):
            return ASCII_WS_RE.sub(" ", unicodedata.normalize("NFC", node)).strip(" \t\r\n")
        if isinstance(node, list):
            return [norm_node(x) for x in node]
        if isinstance(node, dict):
            return {norm_node(k): norm_node(v) for k, v in node.items()}
        return node

    payload = {"contract_source": csource}
    for sec in ("baselines", "exclusions", "obligations"):
        items = contract_obj.get(sec)
        if not isinstance(items, list):
            raise ValueError("CONTRACT_NORMALIZED.json missing list section '%s'" % sec)
        normed = [norm_node(x) for x in items]
        normed.sort(key=lambda x: x.get("id", "") if isinstance(x, dict) else "")
        payload[sec] = normed
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def ledger_base_tier_local(ledger):
    assumptions = ledger.get("assumptions", [])
    if not isinstance(assumptions, list):
        assumptions = []
    runnable = [a for a in assumptions if isinstance(a, dict) and in_set(a.get("probeability"), RUNNABLE_PROBEABILITIES)]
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


def positive_l0_disclosure(l0_text, token_re):
    """Confirm positive (non-negated, non-strikethrough) disclosure on Layer 0 (PC-32, F2-16)."""
    cleaned = re.sub(r"~~[^~]*~~", " ", l0_text)
    for m in re.finditer(token_re, cleaned, re.IGNORECASE):
        prefix = cleaned[max(0, m.start() - 32) : m.start()]
        suffix = cleaned[m.end() : min(len(cleaned), m.end() + 20)]
        if re.search(
            r"(?:\b(?:not|no|never|without|isn't|is\s+not|aren't|are\s+not)\s+|\bnon[-_\s]+)$",
            prefix,
            re.IGNORECASE,
        ):
            continue
        if re.match(r"^\s*[:=]\s*(?:no|false|none|off|0|n/a)\b", suffix, re.IGNORECASE):
            continue
        return True
    return False


def try_invoke_verify_contracts(vc_path, run_dir, doc_path, max_rounds):
    """Invoke design-falsification/scripts/verify_contracts.py check_run safely (no uncaught tracebacks)."""
    p = Path(vc_path)
    if not p.is_file():
        return None, "verify_contracts.py not found at %r" % (str(vc_path),)
    try:
        spec = importlib.util.spec_from_file_location("_design_falsification_verify_contracts", str(p))
        if spec is None or spec.loader is None:
            return None, "failed to load module spec from %r" % (str(vc_path),)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        fn = getattr(mod, "check_run", None)
        if not callable(fn):
            return None, "module %r does not expose callable check_run" % (str(vc_path),)
        res = fn(str(run_dir), design_path=str(doc_path), max_rounds_override=max_rounds)
        if not (isinstance(res, tuple) and len(res) == 3 and isinstance(res[0], list)):
            return None, "module %r check_run returned unexpected result shape" % (str(vc_path),)
        return res, None
    except Exception as exc:
        return None, "verify_contracts.py failed (%s: %s)" % (type(exc).__name__, exc)


def _expected_hash_for_round_local(round_num, current_hash, revisions):
    if not revisions:
        return current_hash
    revs = sorted(revisions, key=lambda g: g["after_round"])
    for rev in revs:
        if round_num <= rev["after_round"]:
            return rev["prior_hash"]
    return revs[-1]["new_hash"]


def _assumption_fp_local(a):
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


def _run_self_contained_stage3_checks(
    run_dir,
    state_obj,
    valid_gates,
    contract_obj,
    current_contract_hash,
    contract_source,
    ledgers,
    witnesses,
    effective_tier,
    iso_mode,
    binding_max_rounds,
    errors,
):
    """Full-parity self-contained Stage-3 contract, ledger, witness, elimination, and cap checks (F2-08)."""
    sev_rank = {"minor": 0, "substantive": 1, "blocking": 2}
    if isinstance(contract_obj, dict):
        c_slug = contract_obj.get("doc_slug")
        if non_empty_str(c_slug) and state_obj.get("doc_slug") != c_slug:
            errors.append(
                "Delivery blocked: STATE.json doc_slug (%r) != CONTRACT_NORMALIZED.json doc_slug (%r)"
                % (state_obj.get("doc_slug"), c_slug)
            )

    # Validate sealed_contract_hash (H0) -> revisions -> current_contract_hash chain
    revisions = []
    for g in valid_gates:
        if g.get("gate") in {"human_contract_revision", "human_contract_confirmation"}:
            if (
                is_strict_int(g.get("after_round"))
                and g["after_round"] >= 0
                and is_sha256(g.get("prior_hash"))
                and is_sha256(g.get("new_hash"))
                and g["prior_hash"] != g["new_hash"]
            ):
                revisions.append(g)
    if revisions:
        revs_s = sorted(revisions, key=lambda x: x["after_round"])
        for i in range(1, len(revs_s)):
            if revs_s[i]["prior_hash"] != revs_s[i - 1]["new_hash"]:
                errors.append("Delivery blocked: contract hash transition chain broken between human_contract gates")
        if current_contract_hash and revs_s[-1]["new_hash"] != current_contract_hash:
            errors.append("Delivery blocked: contract revision final new_hash != current CONTRACT_NORMALIZED.json hash")

    if current_contract_hash:
        expected_h0 = _expected_hash_for_round_local(0, current_contract_hash, revisions)
        if state_obj.get("sealed_contract_hash") != expected_h0:
            errors.append(
                "Delivery blocked: contract_drift (STATE.json sealed_contract_hash %s != initial sealed hash %s without contiguous human_contract gate)"
                % (state_obj.get("sealed_contract_hash"), expected_h0)
            )

    # Validate ledgers against expected per-round contract hash
    ledgers_a = {}
    for rnum in sorted(ledgers):
        lo = ledgers[rnum]
        if current_contract_hash:
            exp_lh = _expected_hash_for_round_local(rnum, current_contract_hash, revisions)
            if lo.get("contract_hash") != exp_lh:
                errors.append(
                    "Delivery blocked: LEDGER_R%d contract_drift (ledger contract_hash != expected %s)"
                    % (rnum, exp_lh)
                )
        amap = {}
        raw_a = lo.get("assumptions")
        if isinstance(raw_a, list):
            for a in raw_a:
                if isinstance(a, dict) and non_empty_str(a.get("id")):
                    amap[a["id"]] = a
        ledgers_a[rnum] = amap

    # Walk all witnesses enforcing round caps, probes, eliminations, retractions, and convergence entailment
    tier_cap = 0 if effective_tier == "skip" else (2 if effective_tier == "micro" else 3)
    if binding_max_rounds is not None:
        tier_cap = min(tier_cap, binding_max_rounds)
    if iso_mode == "degraded_single_context":
        tier_cap = min(tier_cap, 1)

    eliminated_sets = {}
    elim_meta = {}
    retracted = set()
    confirmed_by_round = {}
    collapsed_all = set()

    for idx, (rnum, wname, w) in enumerate(witnesses, 1):
        if rnum != idx or w.get("round") != idx:
            errors.append("Delivery blocked: %s non-contiguous round %r (expected %d)" % (wname, w.get("round"), idx))
        if idx > tier_cap:
            errors.append("Delivery blocked: %s round %d exceeds cap %d (tier=%s, isolation=%s)" % (wname, idx, tier_cap, effective_tier, iso_mode))
        if w.get("mode") == "pipeline" and contract_source == "extracted_unconfirmed":
            errors.append("Delivery blocked: %s contract_source 'extracted_unconfirmed' is forbidden in pipeline mode" % wname)
        if not is_valid_what_was_not_exercised(w.get("what_was_not_exercised")):
            errors.append("Delivery blocked: %s requires meaningful non-empty what_was_not_exercised (>= 10 visible non-whitespace chars and >= 2 distinct words)" % wname)

        exp_wh = _expected_hash_for_round_local(idx, current_contract_hash, revisions) if current_contract_hash else None
        if exp_wh and w.get("contract_hash") != exp_wh:
            errors.append("Delivery blocked: %s contract_drift (witness contract_hash != expected %s)" % (wname, exp_wh))

        l_cur = ledgers.get(idx, {})
        a_cur = ledgers_a.get(idx, {})
        raw_probes = w.get("probes")
        if not isinstance(raw_probes, list):
            raw_probes = []
        probes_by_id = {}
        confirmed_this = {}
        blocking_falsified = 0
        blocking_blocked = 0

        for p in raw_probes:
            if not isinstance(p, dict):
                continue
            pid = p.get("id")
            if non_empty_str(pid):
                probes_by_id[pid] = p
            aid = p.get("assumption_id")
            a_entry = a_cur.get(aid) if isinstance(aid, str) and aid in a_cur else None
            sev = a_entry.get("severity") if isinstance(a_entry, dict) else p.get("severity", "blocking")
            finite_dom = (a_entry.get("finite_domain") is True) if isinstance(a_entry, dict) else False
            nc_pass = safe_dict(p.get("negative_control")).get("passed") is True
            etag = p.get("evidence_tag")
            admissible = in_set(etag, {"real_measurement", "replay_simulation"}) or (etag == "bounded_search" and finite_dom is True)

            if sev == "blocking" and p.get("outcome") == "FALSIFIED":
                blocking_falsified += 1
            elif sev == "blocking" and p.get("outcome") == "BLOCKED":
                blocking_blocked += 1
            elif sev == "blocking" and p.get("outcome") == "CONFIRMED":
                if not admissible or not nc_pass:
                    errors.append("Delivery blocked: %s blocking probe %r fails No Toy-Certifies-Real or negative control check" % (wname, pid))
                elif isinstance(aid, str) and aid in a_cur:
                    confirmed_this[aid] = (exp_wh, _assumption_fp_local(a_cur[aid]))

        confirmed_by_round[idx] = confirmed_this

        # Retractions bound to (assumption_id, mechanism_id) or OMITTED-retract-<wid>
        raw_retr = w.get("retractions")
        for ret in (raw_retr if isinstance(raw_retr, list) else []):
            if not isinstance(ret, dict):
                continue
            wid = ret.get("retracted_witness_id")
            ppid = ret.get("proof_probe_id")
            if not (non_empty_str(wid) and non_empty_str(ppid) and wid in elim_meta):
                errors.append("Delivery blocked: %s invalid retraction %r" % (wname, ret))
                continue
            pp = probes_by_id.get(ppid)
            if not isinstance(pp, dict) or pp.get("outcome") != "CONFIRMED" or safe_dict(pp.get("negative_control")).get("passed") is not True:
                errors.append("Delivery blocked: %s retraction %r proof_probe_id %r invalid" % (wname, wid, ppid))
                continue
            orig_r, orig_mid, orig_aid, orig_sev = elim_meta[wid]
            p_aid = pp.get("assumption_id") if isinstance(pp.get("assumption_id"), str) else ""
            p_entry = a_cur.get(p_aid) if p_aid in a_cur else None
            p_finite = (p_entry.get("finite_domain") is True) if isinstance(p_entry, dict) else False
            if not (in_set(pp.get("evidence_tag"), {"real_measurement", "replay_simulation"}) or (pp.get("evidence_tag") == "bounded_search" and p_finite)):
                errors.append("Delivery blocked: %s retraction %r uses inadmissible evidence_tag" % (wname, wid))
                continue
            p_sev = p_entry.get("severity") if isinstance(p_entry, dict) else pp.get("severity")
            p_mid = p_entry.get("mechanism_id") if isinstance(p_entry, dict) else None
            sev_ok = (sev_rank.get(p_sev, -1) if isinstance(p_sev, str) else -1) >= sev_rank.get(orig_sev, 2)
            p_mid_c = canonical_id(p_mid) if isinstance(p_mid, str) else ""
            orig_mid_c = canonical_id(orig_mid)
            bound_ok = sev_ok and (
                (p_aid == orig_aid and p_mid_c == orig_mid_c)
                or (p_mid_c != "" and p_mid_c == orig_mid_c)
                or (p_aid == "OMITTED-retract-%s" % wid)
            )
            if not bound_ok:
                errors.append("Delivery blocked: %s retraction %r proof_probe_id %r is unrelated to retracted witness" % (wname, wid, ppid))
                continue
            retracted.add((orig_r, wid))

        # Monotonic elimination check
        active_elim_c = {cm for cm, wset in eliminated_sets.items() if wset - retracted}
        raw_mids = l_cur.get("mechanism_ids", [])
        round_mechs = {m for m in (raw_mids if isinstance(raw_mids, list) else []) if isinstance(m, str)} | {
            a.get("mechanism_id") for a in a_cur.values() if isinstance(a.get("mechanism_id"), str)
        }
        for m in sorted(round_mechs):
            if canonical_id(m) in active_elim_c:
                errors.append("Delivery blocked: %s monotonic_elimination_violation: eliminated mechanism %r returned without valid retraction" % (wname, m))

        # Collapsed decisions
        raw_decs = l_cur.get("collapsible_decisions", [])
        decl_decs = {d for d in (raw_decs if isinstance(raw_decs, list) else []) if isinstance(d, str)}
        for cd in (w.get("collapsed_decisions") if isinstance(w.get("collapsed_decisions"), list) else []):
            if isinstance(cd, dict) and non_empty_str(cd.get("decision_id")) and non_empty_str(cd.get("witness_id")) and cd["witness_id"] in probes_by_id:
                cp = probes_by_id[cd["witness_id"]]
                cp_aid = cp.get("assumption_id")
                cp_e = a_cur.get(cp_aid) if isinstance(cp_aid, str) and cp_aid in a_cur else None
                cp_fin = (cp_e.get("finite_domain") is True) if isinstance(cp_e, dict) else False
                if cp.get("outcome") != "BLOCKED" and safe_dict(cp.get("negative_control")).get("passed") is True and (
                    in_set(cp.get("evidence_tag"), {"real_measurement", "replay_simulation"}) or (cp.get("evidence_tag") == "bounded_search" and cp_fin)
                ):
                    if cd["decision_id"] in decl_decs:
                        collapsed_all.add(cd["decision_id"])

        # Record eliminations
        for em in (w.get("eliminated_mechanisms") if isinstance(w.get("eliminated_mechanisms"), list) else []):
            if isinstance(em, dict) and non_empty_str(em.get("mechanism_id")) and non_empty_str(em.get("witness_id")):
                wid = em["witness_id"]
                mid = em["mechanism_id"]
                ep = probes_by_id.get(wid)
                ep_aid = ep.get("assumption_id") if isinstance(ep, dict) else None
                ep_a = a_cur.get(ep_aid) if isinstance(ep_aid, str) and ep_aid in a_cur else None
                if isinstance(ep, dict) and isinstance(ep_a, dict) and ep.get("outcome") == "FALSIFIED" and safe_dict(ep.get("negative_control")).get("passed") is True:
                    eliminated_sets.setdefault(canonical_id(mid), set()).add((idx, wid))
                    elim_meta[wid] = (idx, mid, ep_aid, ep_a.get("severity", "blocking"))

        # Check delta carry + blocking coverage + verdict entailment
        carried_ids = set()
        lcf = w.get("delta_carried_from_round")
        if is_strict_int(lcf) and lcf in confirmed_by_round and lcf < idx:
            for aid, (ch_prev, fp_prev) in confirmed_by_round[lcf].items():
                if aid in a_cur and ch_prev == exp_wh and _assumption_fp_local(a_cur[aid]) == fp_prev:
                    if canonical_id(a_cur[aid].get("mechanism_id")) not in active_elim_c:
                        carried_ids.add(aid)
        confirmed_all = set(confirmed_this.keys()) | carried_ids
        req_blocking = {
            aid for aid, a in a_cur.items()
            if a.get("severity") == "blocking" and in_set(a.get("probeability"), RUNNABLE_PROBEABILITIES)
        }
        all_ok = (
            blocking_falsified == 0
            and blocking_blocked == 0
            and len(req_blocking - confirmed_all) == 0
            and len(decl_decs - collapsed_all) == 0
            and (effective_tier == "skip" or bool(probes_by_id))
        )
        verdict = w.get("verdict")
        halt_reason = w.get("halt_reason")
        if verdict == "TERMINAL_HALT_ESCALATE" and all_ok and iso_mode == "degraded_single_context" and halt_reason != "single_context_cap":
            errors.append(
                "Delivery blocked: %s degraded_single_context all-pass halt requires halt_reason='single_context_cap' (got %r)"
                % (wname, halt_reason)
            )
        if in_set(verdict, {"CONVERGED", "INLINE_CALIBRATION"}):
            confirmed_only_later = any(g.get("gate") == "human_contract_confirmation" and g["after_round"] >= idx for g in revisions)
            if contract_source != "human_confirmed" or confirmed_only_later:
                errors.append("Delivery blocked: %s %s forbidden under unconfirmed contract_source" % (wname, verdict))
            if halt_reason is not None:
                errors.append("Delivery blocked: %s %s must have halt_reason=null" % (wname, verdict))
            if blocking_falsified > 0 or blocking_blocked > 0:
                errors.append("Delivery blocked: %s has %d blocking FALSIFIED and %d blocking BLOCKED probes" % (wname, blocking_falsified, blocking_blocked))
            if effective_tier != "skip" and not probes_by_id:
                errors.append("Delivery blocked: %s %s on %s tier requires >= 1 executed probe" % (wname, verdict, effective_tier))
            missing_b = sorted(req_blocking - confirmed_all)
            if missing_b:
                errors.append("Delivery blocked: %s unconfirmed runnable blocking assumptions: %s" % (wname, ", ".join(missing_b)))
            rem_dec = sorted(decl_decs - collapsed_all)
            if rem_dec:
                errors.append("Delivery blocked: %s remaining collapsible decisions: %s" % (wname, ", ".join(rem_dec)))

    if witnesses:
        latest_w_round = witnesses[-1][0]
        latest_verdict = witnesses[-1][2].get("verdict")
        if in_set(latest_verdict, {"CONVERGED", "INLINE_CALIBRATION"}) and ledgers and max(ledgers) > latest_w_round:
            errors.append("Delivery blocked: latest ledger LEDGER_R%d is newer than latest witness R%d" % (max(ledgers), latest_w_round))


def check_delivery(
    doc_path,
    state_path,
    binding_path=None,
    extra_bans=None,
    tracked_doc=False,
    verify_contracts_path=None,
):
    errors, warnings, stats = check_doc(
        doc_path,
        binding_path,
        extra_bans,
        tracked_doc,
    )
    doc_sha = stats.get("doc_sha256")
    l0_text = stats.get("layer0_text", "")
    state_p = Path(state_path)
    run_dir = state_p.parent

    try:
        state_raw = read_regular_text(state_p, state_p.name)
        state_obj = strict_json_loads(state_raw, state_p.name)
    except (ValueError, OSError, UnicodeDecodeError, RecursionError) as exc:
        errors.append(str(exc))
        stats.pop("layer0_text", None)
        return errors, warnings, stats

    if not isinstance(state_obj, dict):
        errors.append("STATE.json root must be a JSON object")
        stats.pop("layer0_text", None)
        return errors, warnings, stats

    if state_obj.get("schema_version") != "pipeline-state/1":
        errors.append("STATE.json schema_version must be 'pipeline-state/1'")
    check_forbidden_keys_recursive(state_obj, FORBIDDEN_STATE_KEYS, "STATE.json", errors)
    unk_top = sorted(set(state_obj.keys()) - STATE_ALLOWED_TOP_KEYS - FORBIDDEN_STATE_KEYS)
    if unk_top:
        errors.append("STATE.json contains unknown top-level key(s): %s" % ", ".join(unk_top))
    if not non_empty_str(state_obj.get("doc_slug")):
        errors.append("STATE.json requires non-empty doc_slug")
    if not is_sha256(state_obj.get("sealed_contract_hash")):
        errors.append("STATE.json requires valid sha256 sealed_contract_hash")
    iso_mode = state_obj.get("isolation_mode")
    if not in_set(iso_mode, VALID_ISOLATION_MODES):
        errors.append("STATE.json requires valid isolation_mode (got %r)" % (iso_mode,))

    gates = state_obj.get("gates", [])
    if not isinstance(gates, list):
        errors.append("STATE.json gates must be a list")
        stats.pop("layer0_text", None)
        return errors, warnings, stats

    valid_gates = []
    for g in gates:
        if not isinstance(g, dict):
            errors.append("STATE.json gate entry must be an object")
        else:
            validate_gate_entry(g, errors)
            valid_gates.append(g)

    # Check unresolved pipeline_halt vs later pipeline_resume (PC-33)
    last_halt_i = max((i for i, g in enumerate(valid_gates) if g.get("gate") == "pipeline_halt"), default=-1)
    last_resume_i = max((i for i, g in enumerate(valid_gates) if g.get("gate") == "pipeline_resume"), default=-1)
    if last_halt_i != -1 and last_resume_i < last_halt_i:
        errors.append("Delivery blocked: STATE.json records an unresolved pipeline_halt gate")

    # Scan ledgers and witnesses strictly (canonical ASCII filenames only)
    eval_dir = run_dir / "eval"
    ledger_files = scan_strict_round_files(eval_dir, "LEDGER_R", run_dir, errors)
    witness_files = scan_strict_round_files(eval_dir, "EVAL_WITNESS_R", run_dir, errors)

    ledgers = {}
    for rnum in sorted(ledger_files):
        try:
            lobj = strict_json_loads(read_regular_text(ledger_files[rnum], ledger_files[rnum].name, confine_root=run_dir), ledger_files[rnum].name)
            if isinstance(lobj, dict):
                ledgers[rnum] = lobj
            else:
                errors.append("%s: ledger root must be a JSON object" % ledger_files[rnum].name)
        except ValueError as exc:
            errors.append(str(exc))

    witnesses = []
    for rnum in sorted(witness_files):
        try:
            wobj = strict_json_loads(read_regular_text(witness_files[rnum], witness_files[rnum].name, confine_root=run_dir), witness_files[rnum].name)
            if isinstance(wobj, dict):
                witnesses.append((rnum, witness_files[rnum].name, wobj))
            else:
                errors.append("%s: witness root must be a JSON object" % witness_files[rnum].name)
        except ValueError as exc:
            errors.append(str(exc))

    has_non_spec = any(g.get("gate") == "stage2_non_spec_exit" for g in valid_gates)
    if has_non_spec:
        # PC-20 + L-07: inline-code & indented-code aware embedded ledger check
        try:
            raw_doc_text = read_regular_text(doc_path, str(doc_path))
            no_code_doc = mask_inline_code_spans(mask_indented_code_lines(strip_fenced_blocks(raw_doc_text)))
            has_embedded_ledger = bool(re.search(r"<!--\s*design-ledger:v1\b", no_code_doc, re.IGNORECASE))
        except ValueError:
            has_embedded_ledger = False
        if ledgers or witnesses or has_embedded_ledger:
            errors.append("Delivery blocked: stage2_non_spec_exit conflicts with existing design ledger or falsification witnesses")
        stats.pop("layer0_text", None)
        return errors, warnings, stats

    # PC-25: human_brokered_fresh requires >= 1 stage_handoff gate
    if iso_mode == "human_brokered_fresh" and not any(g.get("gate") == "stage_handoff" for g in valid_gates):
        errors.append("Delivery blocked: isolation_mode='human_brokered_fresh' requires at least one stage_handoff gate")

    # Compute effective_tier monotonically from ledgers + skip_override gates
    effective_tier = "skip"
    for rnum in sorted(ledgers):
        t = ledger_base_tier_local(ledgers[rnum])
        if TIER_RANK[t] > TIER_RANK[effective_tier]:
            effective_tier = t
    for g in valid_gates:
        if g.get("gate") == "skip_override" and in_set(g.get("override_tier"), {"micro", "full"}):
            if TIER_RANK[g["override_tier"]] > TIER_RANK[effective_tier]:
                effective_tier = g["override_tier"]

    has_skip_override = any(g.get("gate") == "skip_override" for g in valid_gates)
    has_falsif_waiver = any(
        g.get("gate") == "skip_falsification_waiver"
        and non_empty_str(g.get("approved_by"))
        and non_empty_str(g.get("reason"))
        and parse_iso_utc(g.get("timestamp_utc")) is not None
        for g in valid_gates
    )
    has_clean_spot = False
    for g in valid_gates:
        if g.get("gate") == "skip_spot_check" and g.get("live_surfaces_found") is False:
            if effective_tier != "skip" or has_skip_override:
                errors.append(
                    "Delivery blocked: skip_spot_check(live_surfaces_found=false) rejected on runnable tier '%s' (cannot omit Stage 3 without human skip_falsification_waiver)"
                    % effective_tier
                )
            elif not ledgers:
                errors.append("Delivery blocked: skip_spot_check requires eval/LEDGER_R1.json to verify skip tier")
            else:
                has_clean_spot = True

    # Invoke design-falsification verify_contracts.py directly when available; fail closed if explicit --verify-contracts fails (F2-12)
    binding_max_rounds = None
    if binding_path:
        _, _, b_obj = check_binding(binding_path)
        pc_b = b_obj.get("probe_constraints") if isinstance(b_obj, dict) else None
        if isinstance(pc_b, dict) and is_strict_int(pc_b.get("max_rounds")):
            binding_max_rounds = pc_b["max_rounds"]

    vc_explicit = verify_contracts_path is not None
    vc_candidate = verify_contracts_path
    if vc_candidate is None:
        sibling = Path(__file__).resolve().parents[2] / "design-falsification" / "scripts" / "verify_contracts.py"
        if sibling.is_file():
            vc_candidate = str(sibling)
        else:
            warnings.append(
                "Sibling design-falsification/scripts/verify_contracts.py not found; running self-contained Stage-3 verification (pass --verify-contracts <path> to also invoke verify_contracts.py directly)"
            )

    contract_file = run_dir / "CONTRACT_NORMALIZED.json"
    vc_ran = False
    if vc_explicit:
        if not contract_file.is_file():
            errors.append("Delivery blocked: missing CONTRACT_NORMALIZED.json required for --verify-contracts")
        else:
            vc_res, vc_err = try_invoke_verify_contracts(vc_candidate, run_dir, doc_path, binding_max_rounds)
            if vc_err is not None:
                errors.append("Delivery blocked: --verify-contracts failed closed: %s" % vc_err)
            else:
                vc_errs, _, _ = vc_res
                vc_ran = True
                for ve in vc_errs:
                    errors.append("[verify_contracts] %s" % ve)
    elif vc_candidate and contract_file.is_file():
        vc_res, vc_err = try_invoke_verify_contracts(vc_candidate, run_dir, doc_path, binding_max_rounds)
        if vc_err is not None:
            errors.append("Delivery blocked: sibling verify_contracts.py failed: %s" % vc_err)
        else:
            vc_errs, _, _ = vc_res
            vc_ran = True
            for ve in vc_errs:
                errors.append("[verify_contracts] %s" % ve)

    # Always parse CONTRACT_NORMALIZED.json (required even under waivers: N2-C27) and run full-parity self-contained Stage-3 verification (F2-08, N2-C06)
    contract_obj = None
    current_contract_hash = None
    contract_source = None
    if contract_file.exists() or contract_file.is_symlink():
        try:
            contract_obj = strict_json_loads(read_regular_text(contract_file, "CONTRACT_NORMALIZED.json", confine_root=run_dir), "CONTRACT_NORMALIZED.json")
            current_contract_hash = compute_contract_hash_local(contract_obj)
            contract_source = contract_obj.get("contract_source")
        except ValueError as exc:
            if not vc_ran:
                errors.append(str(exc))
    else:
        errors.append("Delivery blocked: missing CONTRACT_NORMALIZED.json")

    _run_self_contained_stage3_checks(
        run_dir,
        state_obj,
        valid_gates,
        contract_obj,
        current_contract_hash,
        contract_source,
        ledgers,
        witnesses,
        effective_tier,
        iso_mode,
        binding_max_rounds,
        errors,
    )

    has_settled_witness = False
    latest_verdict = None
    stage3_settled_sha = None
    latest_w_round = 0
    latest_w = None

    if witnesses:
        if iso_mode == "degraded_single_context" and len(witnesses) > 1:
            errors.append("Delivery blocked: degraded_single_context is hard-capped at 1 Stage-3 round (found %d)" % len(witnesses))
        latest_w_round, latest_w_name, latest_w = witnesses[-1]
        latest_verdict = latest_w.get("verdict")
        w_iso = latest_w.get("isolation_mode")
        if w_iso != iso_mode:
            errors.append("Delivery blocked: %s isolation_mode (%r) != STATE.json isolation_mode (%r)" % (latest_w_name, w_iso, iso_mode))
        if iso_mode == "degraded_single_context" and in_set(latest_verdict, {"CONVERGED", "INLINE_CALIBRATION"}):
            errors.append("Delivery blocked: degraded_single_context cannot deliver verdict %s" % latest_verdict)
        if current_contract_hash and latest_w.get("contract_hash") != current_contract_hash:
            errors.append("Delivery blocked: latest witness contract_hash != current CONTRACT_NORMALIZED.json hash (stale Stage-3 receipt after contract revision)")
        if in_set(latest_verdict, {"CONVERGED", "INLINE_CALIBRATION", "TERMINAL_HALT_ESCALATE"}):
            has_settled_witness = True
        else:
            errors.append("Delivery blocked: latest Stage-3 witness %s has unsettled routing verdict %r" % (latest_w_name, latest_verdict))

        # Bind Stage-3 settled digest (and INLINE_CALIBRATION gate requirement: E2E-07, PC-07, PC-19)
        w_dsha = latest_w.get("design_sha256")
        if not is_sha256(w_dsha):
            errors.append("Delivery blocked: %s missing valid sha256 design_sha256" % latest_w_name)
        ic_indices = [i for i, g in enumerate(valid_gates) if g.get("gate") == "inline_calibration"]
        if latest_verdict == "INLINE_CALIBRATION":
            if not ic_indices:
                errors.append("Delivery blocked: INLINE_CALIBRATION requires an inline_calibration gate linking prior_design_sha256 -> new_design_sha256")
            else:
                ic = valid_gates[ic_indices[-1]]
                if ic.get("round") != latest_w_round:
                    errors.append("Delivery blocked: inline_calibration.round (%r) != latest witness round (%d)" % (ic.get("round"), latest_w_round))
                if ic.get("prior_design_sha256") != w_dsha:
                    errors.append("Delivery blocked: inline_calibration.prior_design_sha256 (%s) != witness design_sha256 (%s)" % (ic.get("prior_design_sha256"), w_dsha))
                stage3_settled_sha = ic.get("new_design_sha256")
        else:
            if ic_indices and latest_verdict == "CONVERGED":
                errors.append("Delivery blocked: inline_calibration gate is forbidden after CONVERGED verdict")
            stage3_settled_sha = w_dsha

    if not (has_settled_witness or has_clean_spot or has_falsif_waiver):
        errors.append(
            "Delivery blocked: missing valid Stage-3 completion receipt (settled eval/EVAL_WITNESS_R*.json, clean skip_spot_check on verified skip tier, or human skip_falsification_waiver)"
        )

    skip_polish = [
        g for g in valid_gates
        if g.get("gate") == "skip_polish_waiver"
        and non_empty_str(g.get("approved_by"))
        and non_empty_str(g.get("reason"))
        and parse_iso_utc(g.get("timestamp_utc")) is not None
    ]

    # Enforce --tracked-doc eligibility (PC-24: requires local convergence, zero waivers/degraded/halts)
    if tracked_doc:
        if has_falsif_waiver or skip_polish or iso_mode == "degraded_single_context" or latest_verdict == "TERMINAL_HALT_ESCALATE":
            errors.append(
                "Delivery blocked: --tracked-doc is permitted only on converged runs without waivers, degraded_single_context, or TERMINAL_HALT_ESCALATE"
            )
    else:
        # Enforce positive (non-negated) Layer-0 disclosures (PC-10, PC-32, F2-16)
        if has_falsif_waiver and not has_settled_witness:
            if not positive_l0_disclosure(l0_text, r"\bdraft[-_\s]?unprobed\b"):
                errors.append("Layer 0 must visibly and positively disclose 'draft-unprobed' when skip_falsification_waiver is active")
        if skip_polish:
            if not positive_l0_disclosure(l0_text, r"\b(?:polish[-_\s]?waived|unpolished|skip[-_\s]?polish[-_\s]?waiver)\b"):
                errors.append("Layer 0 must visibly and positively disclose 'polish-waived' when skip_polish_waiver is active")
        if iso_mode == "degraded_single_context":
            if not positive_l0_disclosure(l0_text, r"\b(?:degraded[-_\s]?single[-_\s]?context|single[-_\s]?context)\b"):
                errors.append("Layer 0 must visibly and positively disclose degraded single-context isolation caveat")

    if skip_polish:
        if stage3_settled_sha and doc_sha and stage3_settled_sha != doc_sha:
            errors.append(
                "Delivery blocked: skip_polish_waiver active, but document sha256 (%s) != Stage-3 settled digest (%s)"
                % (doc_sha, stage3_settled_sha)
            )
        stats.pop("layer0_text", None)
        return errors, warnings, stats

    r1_indices = [i for i, g in enumerate(valid_gates) if g.get("gate") == "polish_r1"]
    r2_indices = [i for i, g in enumerate(valid_gates) if g.get("gate") == "polish_r2"]
    if not r1_indices or not r2_indices:
        errors.append("Delivery blocked: STATE.json requires polish_r1 and polish_r2 gates (or human-approved skip_polish_waiver)")
        stats.pop("layer0_text", None)
        return errors, warnings, stats

    last_r1_i, last_r2_i = r1_indices[-1], r2_indices[-1]
    if last_r2_i < last_r1_i:
        errors.append("Polish gate order invalid: polish_r2 appears before latest polish_r1")

    # Stage 3 gates must strictly precede polish_r1 (PC-08)
    for pre_gate in ("skip_spot_check", "skip_falsification_waiver", "inline_calibration"):
        pre_indices = [i for i, g in enumerate(valid_gates) if g.get("gate") == pre_gate]
        if pre_indices and pre_indices[-1] > last_r1_i:
            errors.append("Gate order invalid: %s appears after polish_r1 (Stage 4 must run strictly after Stage 3)" % pre_gate)

    r1 = valid_gates[last_r1_i]
    r2 = valid_gates[last_r2_i]

    # Timestamp ordering check (PC-32 C16)
    t1 = parse_iso_utc(r1.get("timestamp_utc"))
    t2 = parse_iso_utc(r2.get("timestamp_utc"))
    if t1 and t2 and t2 < t1:
        errors.append("Polish timestamp order invalid: polish_r2 timestamp_utc precedes polish_r1")

    # Degraded single_context enforcement + NFKC/Cf session_id comparison (PC-21, PC-32, F2-16)
    if iso_mode == "degraded_single_context":
        if r1.get("single_context") is not True or r2.get("single_context") is not True:
            errors.append("degraded_single_context requires single_context: true on both polish_r1 and polish_r2")
    else:
        if r1.get("single_context") is True or r2.get("single_context") is True:
            errors.append("single_context: true on polish_r1/polish_r2 is forbidden when isolation_mode != 'degraded_single_context'")
        s1 = canonical_session_id(r1.get("session_id"))
        s2 = canonical_session_id(r2.get("session_id"))
        if s1 and s1 == s2:
            errors.append("polish_r2 must run in a fresh session distinct from polish_r1 (single_context allowed ONLY when isolation_mode == 'degraded_single_context')")

    # Cryptographic digest chain: Stage-3 settled -> polish_r1 -> polish_r2 -> disk (E2E-01, E2E-07, PC-19)
    if stage3_settled_sha and r1.get("prior_design_sha256") != stage3_settled_sha:
        errors.append(
            "Stage-3 to polish digest chain broken: polish_r1.prior_design_sha256 (%s) != Stage-3 settled digest (%s)"
            % (r1.get("prior_design_sha256"), stage3_settled_sha)
        )
    if r2.get("prior_design_sha256") != r1.get("design_sha256"):
        errors.append(
            "Polish digest chain broken: polish_r2.prior_design_sha256 (%s) != polish_r1.design_sha256 (%s)"
            % (r2.get("prior_design_sha256"), r1.get("design_sha256"))
        )
    if not is_sha256(r2.get("design_sha256")):
        errors.append("polish_r2 must record valid sha256 design_sha256")
    elif doc_sha and r2["design_sha256"] != doc_sha:
        errors.append("polish_r2 design_sha256 (%s) != current document sha256 (%s)" % (r2["design_sha256"], doc_sha))

    stats.pop("layer0_text", None)
    return errors, warnings, stats


def main():
    parser = argparse.ArgumentParser(description="Validate research-design-pipeline bindings, docs, and delivery gates.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_bind = sub.add_parser("check-binding", help="Validate declarative-only PIPELINE.md against strict allowlist and Non-Waivable Core")
    p_bind.add_argument("binding")

    p_doc = sub.add_parser("check-doc", help="Validate dual-audience document structure and GFM anchors")
    p_doc.add_argument("doc")
    p_doc.add_argument("--binding", default=None)
    p_doc.add_argument("--ban-pattern", action="append", default=[])
    p_doc.add_argument("--tracked-doc", action="store_true")
    p_doc.add_argument("--mode", choices=("warn", "enforce"), default="enforce")

    p_del = sub.add_parser("check-delivery", help="Validate document structure plus STATE.json stage-3 and polish/waiver gates")
    p_del.add_argument("doc")
    p_del.add_argument("--state", required=True)
    p_del.add_argument("--binding", default=None)
    p_del.add_argument("--ban-pattern", action="append", default=[])
    p_del.add_argument("--tracked-doc", action="store_true")
    p_del.add_argument("--verify-contracts", default=None)

    args = parser.parse_args()
    try:
        if args.cmd == "check-binding":
            errs, warns, _ = check_binding(args.binding)
            print(json.dumps({"ok": not errs, "errors": errs, "warnings": warns}, indent=2, sort_keys=True))
            return 1 if errs else 0
        if args.cmd == "check-doc":
            errs, warns, stats = check_doc(
                args.doc,
                args.binding,
                args.ban_pattern,
                args.tracked_doc,
            )
            stats.pop("layer0_text", None)
            print(json.dumps({"ok": not errs, "errors": errs, "warnings": warns, "stats": stats}, indent=2, sort_keys=True))
            return 1 if (args.mode == "enforce" and errs) else 0
        if args.cmd == "check-delivery":
            errs, warns, stats = check_delivery(
                args.doc,
                args.state,
                args.binding,
                args.ban_pattern,
                args.tracked_doc,
                args.verify_contracts,
            )
            print(json.dumps({"ok": not errs, "errors": errs, "warnings": warns, "stats": stats}, indent=2, sort_keys=True))
            return 1 if errs else 0
    except (ValueError, OSError, UnicodeDecodeError, RecursionError) as exc:
        print(json.dumps({"ok": False, "errors": ["Malformed input error: %s" % exc], "warnings": []}, indent=2, sort_keys=True))
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
