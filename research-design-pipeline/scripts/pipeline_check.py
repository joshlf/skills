#!/usr/bin/env python3
"""Optional stdlib validator for research-design-pipeline v2 (Python 3.8+ only).

Subcommands:
  check-binding   Strict RFC-8259 declarative-only pipeline-binding/2 allowlist
                  (zero executable command fields) + typed authority_policy +
                  2-track track_profiles + defense-in-depth prose screen
  check-doc       Dual-audience Layer 0/1/3, --allow-pre-projection deferral,
                  CommonMark/GFM #anchor, <details>, and time-boxed ban-pattern checks
  check-delivery  Verify check-doc (pre-projection forbidden) + cryptographic
                  Stage-3 witness/contract/ledger binding, Option-E1 track gate,
                  stage2_sealed & polish_mode delivery gates, and digest chain
"""

import argparse
import hashlib
import html
import importlib.util
import json
from pathlib import Path
import re
import signal
import sys
import unicodedata
from urllib.parse import unquote

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import _contract_policy as cp  # noqa: E402

# Re-export core policy constants/helpers
SHA256_RE = cp.SHA256_RE
ISO_UTC_RE = cp.ISO_UTC_RE
ASCII_WS_RE = cp.ASCII_WS_RE
MAX_COST_CAP_USD = cp.MAX_COST_CAP_USD
BINDING_TOP_ALLOWLIST = cp.BINDING_TOP_ALLOWLIST
AUTHORITY_POLICY_REQUIRED = cp.AUTHORITY_POLICY_REQUIRED
MODELS_ALLOWLIST = cp.MODELS_ALLOWLIST
PROBE_CONSTRAINTS_ALLOWLIST = cp.PROBE_CONSTRAINTS_ALLOWLIST
PRE_STAGE1_ALLOWLIST = cp.PRE_STAGE1_ALLOWLIST
HANDOFF_ALLOWLIST = cp.HANDOFF_ALLOWLIST
FORBIDDEN_EXECUTABLE_KEYS = cp.FORBIDDEN_EXECUTABLE_KEYS
VALID_ISOLATION_MODES = cp.VALID_ISOLATION_MODES
VALID_LIFECYCLE_STATES = cp.VALID_LIFECYCLE_STATES
GATE_ALLOWED_KEYS = cp.GATE_ALLOWED_KEYS
HUMAN_AUTHORITY_GATES = cp.HUMAN_AUTHORITY_GATES
VALID_GATES = set(GATE_ALLOWED_KEYS.keys())
FORBIDDEN_STATE_KEYS = cp.FORBIDDEN_STATE_KEYS
STATE_ALLOWED_TOP_KEYS = cp.STATE_ALLOWED_TOP_KEYS
RUNNABLE_PROBEABILITIES = cp.RUNNABLE_PROBEABILITIES
HIGH_RISK_SURFACES = cp.HIGH_RISK_SURFACES
TIER_RANK = cp.TIER_RANK
TRACK_RANK = cp.TRACK_RANK
THREAT_RANK = cp.THREAT_RANK

is_strict_int = cp.is_strict_int
is_finite_number = cp.is_finite_number
non_empty_str = cp.non_empty_str
in_set = cp.in_set
safe_dict = cp.safe_dict
canonical_id = cp.canonical_id
canonical_session_id = cp.canonical_session_id
is_sha256 = cp.is_sha256
is_valid_what_was_not_exercised = cp.is_valid_what_was_not_exercised
parse_iso_utc = cp.parse_iso_utc
strict_json_loads = cp.strict_json_loads
is_path_within = cp.is_path_within
read_regular_bytes = cp.read_regular_bytes
read_regular_text = cp.read_regular_text
canonical_contract_hash = cp.canonical_contract_hash

PRE_PROJECTION_SENTINEL_RE = re.compile(r"<!--\s*STAGE2_PRE_PROJECTION\s*-->")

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
    r"STAGE2_PRE_PROJECTION\s*\Z|"
    r"[A-Z][0-9A-Z_]{2,}(?::v\d+)?\s*\n?\s*\{|"
    r"[A-Z][0-9A-Z_]{2,}:[^\n#]*\Z)"
)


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
                        if not KNOWN_METADATA_COMMENT_RE.match(trimmed_c):
                            for cln in comment_body.split("\n"):
                                if re.match(
                                    r"^\s{0,3}#{1,3}\s+.*\b(?:Partition\s+[13]|Open\s+Human\s+Decisions|Decisions?|Epistemic\s+Calibration|Specification|Interfaces?|Contracts?)\b",
                                    cln,
                                    re.IGNORECASE,
                                ):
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
    """GitHub Flavored Markdown heading slugger."""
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
        masked_line = mask_inline_code_spans(line)
        for m_id in re.finditer(r"<a\b[^>]*\b(?:id|name)\s*=\s*(?:[\"'])([^\"']+)(?:[\"'])", masked_line, re.IGNORECASE):
            anchors.add(m_id.group(1).strip().lower())
        unquoted = re.sub(r"^(?:\s{0,3}>\s?)+", "", line)
        m = re.match(r"^\s{0,3}#{1,6}\s+(.*)$", unquoted)
        if m:
            register(gfm_slug(m.group(1)))
            continue
        if idx > 0 and re.match(r"^\s{0,3}(?:=+|-+)\s*$", unquoted):
            prev = re.sub(r"^(?:\s{0,3}>\s?)+", "", lines[idx - 1]).strip()
            if prev and not re.match(r"^(?:#{1,6}\s|[-*_]{3,}$)", prev):
                register(gfm_slug(prev))
    return anchors


def screen_fenced_command_text(text, label, errors):
    """Screen non-empty lines inside fenced code blocks in PIPELINE.md strictly."""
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
        if re.search(
            r"\b(?:git\s+(?:-\S+(?:\s+\S+)?\s+)*push|(?:gh|glab)\s+(?:pr|issue)\s+(?:create|merge)|npm\s+publish|cargo\s+publish)\b",
            s,
            re.IGNORECASE,
        ):
            errors.append("BINDING_POLICY_CONFLICT (authority_expansion) in %s: %r" % (label, s))


def screen_prose_text(text, label, errors):
    """Defense-in-depth advisory prose screen with Unicode folding & affirmative-inversion guard."""
    if not isinstance(text, str):
        return
    folded, mixed = normalize_for_screen(text)
    if mixed:
        errors.append("BINDING_POLICY_CONFLICT (homoglyph_obfuscation) in %s: %r" % (label, mixed))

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
                if HUMAN_GATE_BEFORE_RE.search(clause_prefix):
                    continue
                if DOUBLE_NEGATION_RE.search(clause_prefix):
                    errors.append("BINDING_POLICY_CONFLICT (%s) in %s: %r" % (kind, label, m.group(0)))
                    continue
                suffix_m = PROHIBITION_SUFFIX_RE.search(suffix)
                valid_suffix = bool(suffix_m and not SUFFIX_NEGATION_RE.search(suffix_m.group(0)))
                if is_forbidden_header_clause or PROHIBITION_PREFIX_RE.search(clause_prefix) or valid_suffix:
                    continue
                errors.append("BINDING_POLICY_CONFLICT (%s) in %s: %r" % (kind, label, m.group(0)))


def compile_safe_ban_regex(pattern_str, label, errors):
    """Compile user-supplied Layer-1 ban regex rejecting empty-matches & catastrophic backtracking."""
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
        obj, raw_without_json = cp.extract_binding_v2(Path(binding_path).expanduser())
    except (ValueError, OSError, UnicodeDecodeError, RecursionError) as exc:
        return [str(exc)], warnings, {}

    cp.validate_binding_structure(obj, errors)

    # Validate extra_banned_layer1_patterns with ReDoS guard
    extra_pats = obj.get("extra_banned_layer1_patterns", [])
    if not isinstance(extra_pats, list):
        errors.append("extra_banned_layer1_patterns must be a list")
    else:
        for idx, item in enumerate(extra_pats):
            if not isinstance(item, dict):
                errors.append("extra_banned_layer1_patterns[%d] must be an object" % idx)
                continue
            unk_p = sorted(set(item.keys()) - {"label", "regex"})
            other_p = [k for k in unk_p if k not in FORBIDDEN_EXECUTABLE_KEYS]
            if other_p:
                errors.append(
                    "BINDING_POLICY_CONFLICT (unknown_keys) in extra_banned_layer1_patterns[%d]: disallowed key(s): %s"
                    % (idx, ", ".join(other_p))
                )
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

    skip_paths = {
        "schema_version",
        "project_name",
        "scratch_root",
        "authority_policy",
        "extra_banned_layer1_patterns",
        "rigorous_surface_patterns",
        "track_profiles",
        "parallel_probes",
        "shared_ground",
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
    """O(n) CommonMark/GFM multi-row table detector."""
    lines = text.split("\n")
    delim_re = re.compile(r"^\s*\|?\s*:?-{1,}:?\s*(?:\|\s*:?-{1,}:?\s*)+\|?\s*$")
    for i in range(1, len(lines) - 1):
        if "|" in lines[i] and delim_re.match(lines[i]):
            hdr = lines[i - 1].strip()
            body = lines[i + 1].strip()
            if hdr and "|" in hdr and body and not body.startswith("#"):
                return True
    return False


def _has_pre_projection_sentinel(raw_text):
    no_code = mask_inline_code_spans(mask_indented_code_lines(strip_fenced_blocks(raw_text)))
    return bool(PRE_PROJECTION_SENTINEL_RE.search(no_code))


def _check_layer3_details_headings(l3_text, errors):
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


def check_doc(
    doc_path,
    binding_path=None,
    extra_bans=None,
    tracked_doc=False,
    allow_pre_projection=False,
):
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
        for item in b_obj.get("extra_banned_layer1_patterns", []):
            if isinstance(item, dict) and non_empty_str(item.get("label")) and non_empty_str(item.get("regex")):
                pat = compile_safe_ban_regex(item["regex"], item["label"], errors)
                if pat is not None:
                    ban_patterns.append((item["label"], pat))
    for pat_str in extra_bans or []:
        pat = compile_safe_ban_regex(pat_str, "--ban-pattern", errors)
        if pat is not None:
            ban_patterns.append(("custom pattern", pat))

    has_pre_proj = _has_pre_projection_sentinel(text)
    if has_pre_proj and not allow_pre_projection:
        errors.append(
            "pre_projection_draft_not_deliverable: document contains <!-- STAGE2_PRE_PROJECTION --> sentinel (pass --allow-pre-projection only for Stage-2 drafts; Stage-4 projection required before delivery)"
        )

    clean_text = strip_html_comments_linear(text, errors=errors, mask_code_first=True)

    # Same-file #anchor check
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
        no_code_raw = mask_inline_code_spans(mask_indented_code_lines(strip_fenced_blocks(text)))
        if re.search(r"<!--\s*design-ledger:v[12]\b", no_code_raw, re.IGNORECASE):
            errors.append("Tracked repository doc (--tracked-doc) must not embed design-ledger comments (store ledger in eval/LEDGER_R<r>.json)")
        for ln in strip_fenced_blocks(clean_text).split("\n"):
            if TRACKED_FORBIDDEN_H2_RE.match(ln):
                errors.append("Tracked repository doc (--tracked-doc) must be Partition-1 only; found non-Partition-1 heading: %s" % ln.strip())
        _, td_h2, td_sep = find_layer_boundaries(clean_text)
        if td_h2 is not None and td_sep is not None:
            errors.append("Tracked repository doc (--tracked-doc) must be Partition-1 only; found Layer-1/Layer-3 thematic-break envelope")
        stats = {"doc_sha256": doc_sha, "mode": "tracked_doc", "anchors_count": len(anchors)}
        return errors, warnings, stats

    # Re-anchored Layer boundaries under --allow-pre-projection: l1_end = l0_end
    if has_pre_proj and allow_pre_projection:
        lines = clean_text.split("\n")
        # Require at least an H1 title and non-empty technical reference body below header/separator
        has_h1 = any(re.match(r"^\s{0,3}#\s+\S", ln) for ln in strip_fenced_blocks(clean_text).split("\n"))
        if not has_h1:
            errors.append("Pre-projection Stage-2 draft requires an H1 title ('# <Title>')")
        # Find first thematic break or first H2 as boundary to Layer 3 (l1_end = l0_end)
        l3_start = 0
        for idx, ln in enumerate(lines):
            prev_ln = lines[idx - 1] if idx > 0 else ""
            if is_thematic_break(ln, prev_ln):
                l3_start = idx + 1
                break
            if re.match(r"^##\s+", ln):
                l3_start = idx
                break
        l3_text = "\n".join(lines[l3_start:])
        if not l3_text.strip():
            errors.append("Layer 3 technical reference body is empty")
        _check_layer3_details_headings(l3_text, errors)
        stats = {
            "doc_sha256": doc_sha,
            "mode": "pre_projection",
            "pre_projection": True,
            "layer0_lines": 0,
            "layer0_words": 0,
            "layer1_words": 0,
            "anchors_count": len(anchors),
        }
        return errors, warnings, stats

    lines, first_h2, sep_idx = find_layer_boundaries(clean_text)
    if first_h2 is None:
        return errors + ["Missing Layer-1 H2 heading (expected '## 1. Overview')"], warnings, {"doc_sha256": doc_sha}
    if sep_idx is None:
        return errors + ["Missing top-level thematic break ('---') Layer-1 to Layer-3 separator"], warnings, {"doc_sha256": doc_sha}

    if not re.match(r"^##\s+(?:1\.\s+)?(?:Overview|Executive\s+Summary|Summary)\b", lines[first_h2], re.IGNORECASE):
        errors.append("Layer-1 first H2 heading %r must use '## 1. Overview' (or Summary) convention" % lines[first_h2].strip())

    # Layer 0 check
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

    # Layer 1 check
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

    # Layer 3 non-empty check + <details> H1-H3 heading protection
    l3_text = "\n".join(lines[sep_idx + 1 :])
    if not l3_text.strip():
        errors.append("Layer 3 below thematic break is empty (or hidden by HTML comments)")
    _check_layer3_details_headings(l3_text, errors)

    stats = {
        "doc_sha256": doc_sha,
        "pre_projection": False,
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
        errors.append("STATE.json contains unknown or disallowed gate type: %r" % (gtype,))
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
    elif gtype == "human_contract_confirmation":
        if not (
            is_strict_int(g.get("after_round"))
            and g["after_round"] >= 0
            and is_sha256(g.get("prior_hash"))
            and is_sha256(g.get("new_hash"))
            and g["prior_hash"] != g["new_hash"]
            and non_empty_str(g.get("approved_by"))
            and non_empty_str(g.get("reason"))
            and parse_iso_utc(g.get("timestamp_utc")) is not None
        ):
            errors.append("Malformed human_contract_confirmation gate: %r" % (g,))
    elif gtype == "human_contract_revision":
        if not (
            is_strict_int(g.get("epoch"))
            and g["epoch"] >= 2
            and is_strict_int(g.get("after_round"))
            and g["after_round"] >= 0
            and is_sha256(g.get("prior_hash"))
            and is_sha256(g.get("new_hash"))
            and g["prior_hash"] != g["new_hash"]
            and non_empty_str(g.get("approved_by"))
            and non_empty_str(g.get("reason"))
            and parse_iso_utc(g.get("timestamp_utc")) is not None
        ):
            errors.append("Malformed human_contract_revision gate: %r" % (g,))
    elif gtype == "human_track_confirmation":
        if not (
            non_empty_str(g.get("approved_by"))
            and in_set(g.get("declared_track"), cp.VALID_TRACKS)
            and in_set(g.get("declared_threat"), cp.VALID_THREAT_MODELS)
            and is_sha256(g.get("contract_hash"))
            and non_empty_str(g.get("reason"))
            and parse_iso_utc(g.get("timestamp_utc")) is not None
        ):
            errors.append("Malformed human_track_confirmation gate: %r" % (g,))
    elif gtype == "human_round_extension":
        if not (
            is_strict_int(g.get("epoch"))
            and g["epoch"] >= 1
            and is_strict_int(g.get("after_round"))
            and g["after_round"] >= 1
            and is_strict_int(g.get("new_max_rounds"))
            and 1 <= g["new_max_rounds"] <= cp.GLOBAL_HARD_CAP_ROUNDS
            and isinstance(g.get("override_non_decreasing_r3"), bool)
            and non_empty_str(g.get("approved_by"))
            and non_empty_str(g.get("reason"))
            and parse_iso_utc(g.get("timestamp_utc")) is not None
        ):
            errors.append("Malformed human_round_extension gate: %r" % (g,))
    elif gtype == "stage2_sealed":
        if not (
            non_empty_str(g.get("stage"))
            and is_strict_int(g.get("epoch"))
            and g["epoch"] >= 1
            and non_empty_str(g.get("session_id"))
            and is_sha256(g.get("design_sha256"))
            and parse_iso_utc(g.get("timestamp_utc")) is not None
        ):
            errors.append("Malformed stage2_sealed gate: %r" % (g,))
    elif gtype == "track_escalation":
        if not (
            is_strict_int(g.get("epoch"))
            and g["epoch"] >= 1
            and is_strict_int(g.get("round"))
            and g["round"] >= 1
            and in_set(g.get("from_track"), cp.VALID_TRACKS)
            and in_set(g.get("to_track"), cp.VALID_TRACKS)
            and TRACK_RANK[g["to_track"]] > TRACK_RANK[g["from_track"]]
            and non_empty_str(g.get("trigger_reason"))
            and parse_iso_utc(g.get("timestamp_utc")) is not None
        ):
            errors.append("Malformed or non-upward track_escalation gate: %r" % (g,))
    elif gtype == "inline_calibration":
        if not (
            is_strict_int(g.get("epoch"))
            and g["epoch"] >= 1
            and is_strict_int(g.get("round"))
            and g["round"] >= 1
            and is_sha256(g.get("prior_design_sha256"))
            and is_sha256(g.get("new_design_sha256"))
            and parse_iso_utc(g.get("timestamp_utc")) is not None
        ):
            errors.append("Malformed inline_calibration gate: %r" % (g,))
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
            errors.append("Malformed skip_falsification_waiver gate (requires epoch, round, contract_hash, nonce, approved_by, reason, timestamp_utc)")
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
            errors.append("Malformed pipeline_resume gate (requires epoch, round, halt_id, prior_verdict_sha256, contract_hash, nonce, approved_by, reason, timestamp_utc)")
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
            errors.append("Malformed missing_peers gate")
    elif gtype == "stage_handoff":
        if not (non_empty_str(g.get("completed_stage")) and non_empty_str(g.get("next_stage")) and parse_iso_utc(g.get("timestamp_utc")) is not None):
            errors.append("Malformed stage_handoff gate: %r" % (g,))
    elif gtype == "stage2_non_spec_exit":
        if not (g.get("outcome") in {"converged_non_spec", "blocked_diagnostic"} and non_empty_str(g.get("reason")) and parse_iso_utc(g.get("timestamp_utc")) is not None):
            errors.append("Malformed stage2_non_spec_exit gate: %r" % (g,))
    elif gtype == "pipeline_halt":
        if not (g.get("reason") in {"env_blocked", "binding_policy_conflict"} and non_empty_str(g.get("detail")) and parse_iso_utc(g.get("timestamp_utc")) is not None):
            errors.append("Malformed pipeline_halt gate: %r" % (g,))


def positive_l0_disclosure(l0_text, token_re):
    """Confirm positive (non-negated, non-strikethrough) disclosure on Layer 0."""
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


def try_invoke_verify_contracts(vc_path, run_dir, doc_path, max_rounds, binding_path=None):
    """Invoke design-falsification/scripts/verify_contracts.py check_run & check_reconcile safely."""
    p = Path(vc_path)
    if not p.is_file():
        return None, None, "verify_contracts.py not found at %r" % (str(vc_path),)
    try:
        spec = importlib.util.spec_from_file_location("_design_falsification_verify_contracts", str(p))
        if spec is None or spec.loader is None:
            return None, None, "failed to load module spec from %r" % (str(vc_path),)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        fn = getattr(mod, "check_run", None)
        if not callable(fn):
            return None, None, "module %r does not expose callable check_run" % (str(vc_path),)
        res = fn(str(run_dir), design_path=str(doc_path), max_rounds_override=max_rounds, binding_path=binding_path)
        if not (isinstance(res, tuple) and len(res) == 3 and isinstance(res[0], list)):
            return None, None, "module %r check_run returned unexpected result shape" % (str(vc_path),)
        rec_fn = getattr(mod, "check_reconcile", None)
        return res, rec_fn, None
    except Exception as exc:
        return None, None, "verify_contracts.py failed (%s: %s)" % (type(exc).__name__, exc)


def _expected_hash_for_er_local(epoch, round_num, current_hash, hash_events):
    if not hash_events:
        return current_hash
    for ev_ep, ev_ar, prior_h, _new_h in hash_events:
        if (epoch, round_num) <= (ev_ep, ev_ar):
            return prior_h
    return hash_events[-1][3]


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
    state_obj,
    valid_gates,
    contract_obj,
    current_contract_hash,
    contract_source,
    ledgers,
    witnesses,
    eff_track,
    eff_tier,
    iso_mode,
    binding_max_rounds,
    hash_events,
    errors,
):
    """Full-parity self-contained Stage-3 verification using shared _contract_policy."""
    sev_rank = cp.SEVERITY_RANK
    if isinstance(contract_obj, dict):
        c_slug = contract_obj.get("doc_slug")
        if non_empty_str(c_slug) and state_obj.get("doc_slug") != c_slug:
            errors.append(
                "Delivery blocked: STATE.json doc_slug (%r) != CONTRACT_NORMALIZED.json doc_slug (%r)"
                % (state_obj.get("doc_slug"), c_slug)
            )

    he_tuples = [(e, r, ph, nh) for e, r, ph, nh, _ in hash_events]
    if hash_events:
        for i in range(1, len(hash_events)):
            if hash_events[i][2] != hash_events[i - 1][3]:
                errors.append("Delivery blocked: contract hash transition chain broken between human_contract gates")
        if current_contract_hash and hash_events[-1][3] != current_contract_hash:
            errors.append("Delivery blocked: contract revision final new_hash != current CONTRACT_NORMALIZED.json hash")

    if current_contract_hash:
        expected_h0 = _expected_hash_for_er_local(1, 0, current_contract_hash, he_tuples)
        if state_obj.get("sealed_contract_hash") != expected_h0:
            errors.append(
                "Delivery blocked: contract_drift (STATE.json sealed_contract_hash %s != initial sealed hash %s)"
                % (state_obj.get("sealed_contract_hash"), expected_h0)
            )

    # Option-E1 check below rigorous
    if isinstance(contract_obj, dict) and current_contract_hash:
        if contract_obj.get("risk_track") != "rigorous" or eff_track != "rigorous":
            if contract_source != "human_confirmed" or not cp.has_matching_track_confirmation(valid_gates, contract_obj, current_contract_hash):
                errors.append(
                    "Delivery blocked: SUBRIGOROUS_TRACK_UNCONFIRMED (track=%r requires contract_source='human_confirmed' and matching human_track_confirmation)"
                    % (eff_track,)
                )

    ledgers_a = {}
    for (ep, rnum) in sorted(ledgers):
        lo = ledgers[(ep, rnum)]
        if current_contract_hash:
            exp_lh = _expected_hash_for_er_local(ep, rnum, current_contract_hash, he_tuples)
            if lo.get("contract_hash") != exp_lh:
                errors.append("Delivery blocked: ledger (E%d R%d) contract_drift" % (ep, rnum))
        amap = {}
        raw_a = lo.get("assumptions")
        if isinstance(raw_a, list):
            for a in raw_a:
                if isinstance(a, dict) and non_empty_str(a.get("id")):
                    amap[a["id"]] = a
        ledgers_a[(ep, rnum)] = amap

    tps = contract_obj.get("track_profiles_sealed", {}) if isinstance(contract_obj, dict) else {}
    base_cap = tps.get(eff_track, {}).get("max_rounds", 3) if isinstance(tps, dict) else 3
    round_exts = [g for g in valid_gates if g.get("gate") == "human_round_extension"]

    eliminated_sets = {}
    elim_meta = {}
    retracted = set()
    confirmed_by_er = {}
    collapsed_all = set()

    for (ep, rnum, wname, w) in witnesses:
        eff_cap = 0 if eff_tier == "skip" else base_cap
        for ext in round_exts:
            if ext.get("epoch") == ep and is_strict_int(ext.get("after_round")) and ext["after_round"] < rnum:
                if is_strict_int(ext.get("new_max_rounds")) and ext["new_max_rounds"] > eff_cap:
                    eff_cap = min(cp.GLOBAL_HARD_CAP_ROUNDS, ext["new_max_rounds"])
        if binding_max_rounds is not None:
            eff_cap = min(eff_cap, binding_max_rounds)
        eff_cap = min(eff_cap, cp.GLOBAL_HARD_CAP_ROUNDS)
        if iso_mode == "degraded_single_context":
            eff_cap = min(eff_cap, 1)

        if rnum > eff_cap:
            errors.append("Delivery blocked: %s round %d exceeds cap %d" % (wname, rnum, eff_cap))
        if w.get("mode") == "pipeline" and contract_source == "extracted_unconfirmed":
            errors.append("Delivery blocked: %s contract_source 'extracted_unconfirmed' is forbidden in pipeline mode" % wname)
        if not is_valid_what_was_not_exercised(w.get("what_was_not_exercised")):
            errors.append("Delivery blocked: %s requires meaningful non-empty what_was_not_exercised" % wname)

        exp_wh = _expected_hash_for_er_local(ep, rnum, current_contract_hash, he_tuples) if current_contract_hash else None
        if exp_wh and w.get("contract_hash") != exp_wh:
            errors.append("Delivery blocked: %s contract_drift" % wname)

        l_cur = ledgers.get((ep, rnum), {})
        a_cur = ledgers_a.get((ep, rnum), {})
        raw_probes = w.get("probes") if isinstance(w.get("probes"), list) else []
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

        confirmed_by_er[(ep, rnum)] = confirmed_this

        for ret in (w.get("retractions") if isinstance(w.get("retractions"), list) else []):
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
            orig_er, orig_mid, orig_aid, orig_sev = elim_meta[wid]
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
            if not (sev_ok and ((p_aid == orig_aid and p_mid_c == orig_mid_c) or (p_mid_c != "" and p_mid_c == orig_mid_c) or (p_aid == "OMITTED-retract-%s" % wid))):
                errors.append("Delivery blocked: %s retraction %r proof_probe_id %r is unrelated to retracted witness" % (wname, wid, ppid))
                continue
            retracted.add((orig_er, wid))

        active_elim_c = {cm for cm, wset in eliminated_sets.items() if wset - retracted}
        raw_mids = l_cur.get("mechanism_ids", [])
        round_mechs = {m for m in (raw_mids if isinstance(raw_mids, list) else []) if isinstance(m, str)} | {
            a.get("mechanism_id") for a in a_cur.values() if isinstance(a.get("mechanism_id"), str)
        }
        for m in sorted(round_mechs):
            if canonical_id(m) in active_elim_c:
                errors.append("Delivery blocked: %s monotonic_elimination_violation: eliminated mechanism %r returned" % (wname, m))

        raw_decs = l_cur.get("collapsible_decisions", [])
        decl_decs = {d for d in (raw_decs if isinstance(raw_decs, list) else []) if isinstance(d, str)}
        for cd in (w.get("collapsed_decisions") if isinstance(w.get("collapsed_decisions"), list) else []):
            if isinstance(cd, dict) and non_empty_str(cd.get("decision_id")) and non_empty_str(cd.get("witness_id")) and cd["witness_id"] in probes_by_id:
                cp_p = probes_by_id[cd["witness_id"]]
                cp_aid = cp_p.get("assumption_id")
                cp_e = a_cur.get(cp_aid) if isinstance(cp_aid, str) and cp_aid in a_cur else None
                cp_fin = (cp_e.get("finite_domain") is True) if isinstance(cp_e, dict) else False
                if cp_p.get("outcome") != "BLOCKED" and safe_dict(cp_p.get("negative_control")).get("passed") is True and (
                    in_set(cp_p.get("evidence_tag"), {"real_measurement", "replay_simulation"}) or (cp_p.get("evidence_tag") == "bounded_search" and cp_fin)
                ):
                    if cd["decision_id"] in decl_decs:
                        collapsed_all.add(cd["decision_id"])

        for em in (w.get("eliminated_mechanisms") if isinstance(w.get("eliminated_mechanisms"), list) else []):
            if isinstance(em, dict) and non_empty_str(em.get("mechanism_id")) and non_empty_str(em.get("witness_id")):
                wid = em["witness_id"]
                mid = em["mechanism_id"]
                ep_p = probes_by_id.get(wid)
                ep_aid = ep_p.get("assumption_id") if isinstance(ep_p, dict) else None
                ep_a = a_cur.get(ep_aid) if isinstance(ep_aid, str) and ep_aid in a_cur else None
                if isinstance(ep_p, dict) and isinstance(ep_a, dict) and ep_p.get("outcome") == "FALSIFIED" and safe_dict(ep_p.get("negative_control")).get("passed") is True:
                    eliminated_sets.setdefault(canonical_id(mid), set()).add(((ep, rnum), wid))
                    elim_meta[wid] = ((ep, rnum), mid, ep_aid, ep_a.get("severity", "blocking"))

        carried_ids = set()
        lcf = w.get("delta_carried_from_round")
        if is_strict_int(lcf) and (ep, lcf) in confirmed_by_er and lcf < rnum:
            for aid, (ch_prev, fp_prev) in confirmed_by_er[(ep, lcf)].items():
                if aid in a_cur and ch_prev == exp_wh and _assumption_fp_local(a_cur[aid]) == fp_prev:
                    if canonical_id(a_cur[aid].get("mechanism_id")) not in active_elim_c:
                        carried_ids.add(aid)
        confirmed_all = set(confirmed_this.keys()) | carried_ids
        req_blocking = {
            aid for aid, a in a_cur.items()
            if a.get("severity") == "blocking" and in_set(a.get("probeability"), RUNNABLE_PROBEABILITIES)
        }
        verdict = w.get("verdict")
        halt_reason = w.get("halt_reason")
        if in_set(verdict, {"CONVERGED", "INLINE_CALIBRATION"}):
            confirmed_only_later = any(
                g.get("gate") == "human_contract_confirmation" and (ev_ep, ev_ar) >= (ep, rnum)
                for ev_ep, ev_ar, _, _, g in hash_events
            )
            if contract_source != "human_confirmed" or confirmed_only_later:
                errors.append("Delivery blocked: %s %s forbidden under unconfirmed contract_source" % (wname, verdict))
            if halt_reason is not None:
                errors.append("Delivery blocked: %s %s must have halt_reason=null" % (wname, verdict))
            if blocking_falsified > 0 or blocking_blocked > 0:
                errors.append("Delivery blocked: %s has %d blocking FALSIFIED and %d blocking BLOCKED probes" % (wname, blocking_falsified, blocking_blocked))
            if eff_tier != "skip" and not probes_by_id:
                errors.append("Delivery blocked: %s %s on %s tier requires >= 1 executed probe" % (wname, verdict, eff_tier))
            missing_b = sorted(req_blocking - confirmed_all)
            if missing_b:
                errors.append("Delivery blocked: %s unconfirmed runnable blocking assumptions: %s" % (wname, ", ".join(missing_b)))
            rem_dec = sorted(decl_decs - collapsed_all)
            if rem_dec:
                errors.append("Delivery blocked: %s remaining collapsible decisions: %s" % (wname, ", ".join(rem_dec)))

    if witnesses:
        latest_er = (witnesses[-1][0], witnesses[-1][1])
        latest_verdict = witnesses[-1][3].get("verdict")
        if in_set(latest_verdict, {"CONVERGED", "INLINE_CALIBRATION"}) and ledgers and max(ledgers) > latest_er:
            errors.append("Delivery blocked: latest ledger is newer than latest witness")


def check_delivery(
    doc_path,
    state_path,
    binding_path=None,
    extra_bans=None,
    tracked_doc=False,
    verify_contracts_path=None,
):
    # Pre-projection drafts are NEVER deliverable (allow_pre_projection=False unconditionally)
    errors, warnings, stats = check_doc(
        doc_path,
        binding_path,
        extra_bans,
        tracked_doc,
        allow_pre_projection=False,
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

    if state_obj.get("schema_version") != cp.STATE_SCHEMA_VERSION:
        errors.append("STATE.json schema_version must be %r" % (cp.STATE_SCHEMA_VERSION,))
    if state_obj.get("schema_epoch") != "v2":
        errors.append("STATE.json FAIL_MISSING_SCHEMA_EPOCH (schema_epoch must be 'v2')")
    ce = state_obj.get("contract_epoch")
    if not is_strict_int(ce) or ce < 1:
        errors.append("STATE.json contract_epoch must be integer >= 1")
    if not in_set(state_obj.get("lifecycle_state"), VALID_LIFECYCLE_STATES):
        errors.append("STATE.json invalid or missing lifecycle_state %r" % (state_obj.get("lifecycle_state"),))

    cp.check_forbidden_state_keys_recursive(state_obj, "STATE.json", errors)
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

    last_halt_i = max((i for i, g in enumerate(valid_gates) if g.get("gate") == "pipeline_halt"), default=-1)
    last_resume_i = max((i for i, g in enumerate(valid_gates) if g.get("gate") == "pipeline_resume"), default=-1)
    if last_halt_i != -1 and last_resume_i < last_halt_i:
        errors.append("Delivery blocked: STATE.json records an unresolved pipeline_halt gate")

    # Reconstruct backed epochs & hash events
    backed_epochs = {1}
    hash_events = []
    cur_ev_ep = 1
    for g in valid_gates:
        if g.get("gate") == "human_contract_confirmation" and is_strict_int(g.get("after_round")) and is_sha256(g.get("prior_hash")) and is_sha256(g.get("new_hash")):
            hash_events.append((cur_ev_ep, g["after_round"], g["prior_hash"], g["new_hash"], g))
        elif g.get("gate") == "human_contract_revision" and is_strict_int(g.get("epoch")) and g["epoch"] >= 2 and is_strict_int(g.get("after_round")):
            hash_events.append((cur_ev_ep, g["after_round"], g["prior_hash"], g["new_hash"], g))
            backed_epochs.add(g["epoch"])
            cur_ev_ep = g["epoch"]
    current_epoch = max(backed_epochs)

    # Bounded epoch-aware eval/ guard
    eval_dir = run_dir / "eval"
    ledgers_by_er, witnesses_by_er = cp.scan_eval_guard(
        eval_dir, run_dir, current_epoch, backed_epochs, cp.GLOBAL_HARD_CAP_ROUNDS, errors
    )

    ledgers = {}
    for (ep, rnum), p in sorted(ledgers_by_er.items()):
        try:
            lobj = strict_json_loads(read_regular_text(p, p.name, confine_root=run_dir), p.name)
            if isinstance(lobj, dict):
                ledgers[(ep, rnum)] = lobj
            else:
                errors.append("%s: ledger root must be a JSON object" % p.name)
        except ValueError as exc:
            errors.append(str(exc))

    witnesses = []
    for (ep, rnum), p in sorted(witnesses_by_er.items()):
        try:
            wobj = strict_json_loads(read_regular_text(p, p.name, confine_root=run_dir), p.name)
            if isinstance(wobj, dict):
                witnesses.append((ep, rnum, p.name, wobj))
            else:
                errors.append("%s: witness root must be a JSON object" % p.name)
        except ValueError as exc:
            errors.append(str(exc))

    has_non_spec = any(g.get("gate") == "stage2_non_spec_exit" for g in valid_gates)
    if has_non_spec:
        try:
            raw_doc_text = read_regular_text(doc_path, str(doc_path))
            no_code_doc = mask_inline_code_spans(mask_indented_code_lines(strip_fenced_blocks(raw_doc_text)))
            has_embedded_ledger = bool(re.search(r"<!--\s*design-ledger:v[12]\b", no_code_doc, re.IGNORECASE))
        except ValueError:
            has_embedded_ledger = False
        if ledgers or witnesses or has_embedded_ledger:
            errors.append("Delivery blocked: stage2_non_spec_exit conflicts with existing design ledger or falsification witnesses")
        stats.pop("layer0_text", None)
        return errors, warnings, stats

    if iso_mode == "human_brokered_fresh" and not any(g.get("gate") == "stage_handoff" for g in valid_gates):
        errors.append("Delivery blocked: isolation_mode='human_brokered_fresh' requires at least one stage_handoff gate")

    # Require stage2_sealed
    s2_gates = [g for g in valid_gates if g.get("gate") == "stage2_sealed"]
    if not s2_gates:
        errors.append("Delivery blocked: STAGE2_SEALED_MISSING (STATE.json requires stage2_sealed gate)")

    binding_max_rounds = None
    b_obj = None
    if binding_path:
        _, _, b_obj = check_binding(binding_path)
        pc_b = b_obj.get("probe_constraints") if isinstance(b_obj, dict) else None
        if isinstance(pc_b, dict) and is_strict_int(pc_b.get("max_rounds")):
            binding_max_rounds = pc_b["max_rounds"]

    contract_file = run_dir / "CONTRACT_NORMALIZED.json"
    contract_obj = None
    current_contract_hash = None
    contract_source = None
    if contract_file.exists() or contract_file.is_symlink():
        try:
            contract_obj = strict_json_loads(read_regular_text(contract_file, "CONTRACT_NORMALIZED.json", confine_root=run_dir), "CONTRACT_NORMALIZED.json")
            current_contract_hash = canonical_contract_hash(contract_obj)
            contract_source = contract_obj.get("contract_source")
        except ValueError as exc:
            errors.append(str(exc))
    else:
        errors.append("Delivery blocked: missing CONTRACT_NORMALIZED.json")

    if contract_obj is not None and b_obj is not None:
        cp.check_contract_binding_parity(contract_obj, b_obj, errors)

    # Resolve effective_track, effective_threat, effective_tier, polish_mode via _contract_policy
    eff_track = contract_obj.get("risk_track", "rigorous") if isinstance(contract_obj, dict) else "rigorous"
    eff_threat = contract_obj.get("threat_model", "hostile_untrusted_code") if isinstance(contract_obj, dict) else "hostile_untrusted_code"
    eff_tier = "skip"
    if isinstance(contract_obj, dict):
        for er in sorted(ledgers):
            pol = cp.resolve_round_policy(contract_obj, ledgers[er], prev_track=eff_track, prev_threat=eff_threat)
            eff_track = pol["effective_track"]
            eff_threat = pol["effective_threat"]
            if TIER_RANK[pol["effective_tier"]] > TIER_RANK[eff_tier]:
                eff_tier = pol["effective_tier"]
    for g in valid_gates:
        if g.get("gate") == "track_escalation" and in_set(g.get("to_track"), cp.VALID_TRACKS):
            if TRACK_RANK[g["to_track"]] > TRACK_RANK[eff_track]:
                eff_track = g["to_track"]
        if g.get("gate") == "skip_override" and in_set(g.get("override_tier"), {"micro", "full"}):
            if TIER_RANK[g["override_tier"]] > TIER_RANK[eff_tier]:
                eff_tier = g["override_tier"]

    tps = contract_obj.get("track_profiles_sealed", {}) if isinstance(contract_obj, dict) else {}
    polish_mode = tps.get(eff_track, {}).get("polish_mode", "two_pass_fresh") if isinstance(tps, dict) else "two_pass_fresh"

    has_skip_override = any(g.get("gate") == "skip_override" for g in valid_gates)
    has_falsif_waiver = any(
        g.get("gate") == "skip_falsification_waiver"
        and g.get("epoch") == current_epoch
        and g.get("contract_hash") == current_contract_hash
        and non_empty_str(g.get("nonce"))
        and non_empty_str(g.get("approved_by"))
        and non_empty_str(g.get("reason"))
        and parse_iso_utc(g.get("timestamp_utc")) is not None
        for g in valid_gates
    )
    has_clean_spot = False
    for g in valid_gates:
        if g.get("gate") == "skip_spot_check" and g.get("live_surfaces_found") is False:
            if eff_tier != "skip" or has_skip_override:
                errors.append(
                    "Delivery blocked: skip_spot_check(live_surfaces_found=false) rejected on runnable tier '%s'"
                    % eff_tier
                )
            elif not ledgers:
                errors.append("Delivery blocked: skip_spot_check requires eval/LEDGER_R1.json to verify skip tier")
            else:
                has_clean_spot = True

    # Invoke verify_contracts.py directly when available
    vc_explicit = verify_contracts_path is not None
    vc_candidate = verify_contracts_path
    if vc_candidate is None:
        sibling = Path(__file__).resolve().parents[2] / "design-falsification" / "scripts" / "verify_contracts.py"
        if sibling.is_file():
            vc_candidate = str(sibling)
        else:
            warnings.append(
                "Sibling design-falsification/scripts/verify_contracts.py not found; running self-contained Stage-3 verification"
            )

    if vc_explicit:
        if not contract_file.is_file():
            errors.append("Delivery blocked: missing CONTRACT_NORMALIZED.json required for --verify-contracts")
        else:
            vc_res, rec_fn, vc_err = try_invoke_verify_contracts(vc_candidate, run_dir, doc_path, binding_max_rounds, binding_path)
            if vc_err is not None:
                errors.append("Delivery blocked: --verify-contracts failed closed: %s" % vc_err)
            else:
                for ve in vc_res[0]:
                    errors.append("[verify_contracts] %s" % ve)
                if not tracked_doc and callable(rec_fn):
                    try:
                        raw_d = read_regular_text(doc_path, str(doc_path))
                        no_code_d = mask_inline_code_spans(mask_indented_code_lines(strip_fenced_blocks(raw_d)))
                        if re.search(r"<!--\s*design-ledger:v2\b", no_code_d, re.IGNORECASE):
                            rec_errs, _, _ = rec_fn(str(run_dir), str(doc_path))
                            for re_e in rec_errs:
                                errors.append("[check-reconcile] %s" % re_e)
                    except ValueError:
                        pass
    elif vc_candidate and contract_file.is_file():
        vc_res, rec_fn, vc_err = try_invoke_verify_contracts(vc_candidate, run_dir, doc_path, binding_max_rounds, binding_path)
        if vc_err is not None:
            errors.append("Delivery blocked: sibling verify_contracts.py failed: %s" % vc_err)
        else:
            for ve in vc_res[0]:
                errors.append("[verify_contracts] %s" % ve)
            if not tracked_doc and callable(rec_fn):
                try:
                    raw_d = read_regular_text(doc_path, str(doc_path))
                    no_code_d = mask_inline_code_spans(mask_indented_code_lines(strip_fenced_blocks(raw_d)))
                    if re.search(r"<!--\s*design-ledger:v2\b", no_code_d, re.IGNORECASE):
                        rec_errs, _, _ = rec_fn(str(run_dir), str(doc_path))
                        for re_e in rec_errs:
                            errors.append("[check-reconcile] %s" % re_e)
                except ValueError:
                    pass

    _run_self_contained_stage3_checks(
        state_obj,
        valid_gates,
        contract_obj,
        current_contract_hash,
        contract_source,
        ledgers,
        witnesses,
        eff_track,
        eff_tier,
        iso_mode,
        binding_max_rounds,
        hash_events,
        errors,
    )

    has_settled_witness = False
    latest_verdict = None
    stage3_settled_sha = None
    latest_w_ep = current_epoch
    latest_w_round = 0

    if witnesses:
        if iso_mode == "degraded_single_context" and len(witnesses) > 1:
            errors.append("Delivery blocked: degraded_single_context is hard-capped at 1 Stage-3 round (found %d)" % len(witnesses))
        latest_w_ep, latest_w_round, latest_w_name, latest_w = witnesses[-1]
        latest_verdict = latest_w.get("verdict")
        if latest_w.get("isolation_mode") != iso_mode:
            errors.append("Delivery blocked: %s isolation_mode != STATE.json isolation_mode" % latest_w_name)
        if iso_mode == "degraded_single_context" and in_set(latest_verdict, {"CONVERGED", "INLINE_CALIBRATION"}):
            errors.append("Delivery blocked: degraded_single_context cannot deliver verdict %s" % latest_verdict)
        if current_contract_hash and latest_w.get("contract_hash") != current_contract_hash:
            errors.append("Delivery blocked: latest witness contract_hash != current CONTRACT_NORMALIZED.json hash")
        if in_set(latest_verdict, {"CONVERGED", "INLINE_CALIBRATION", "TERMINAL_HALT_ESCALATE"}):
            has_settled_witness = True
        else:
            errors.append("Delivery blocked: latest Stage-3 witness %s has unsettled routing verdict %r" % (latest_w_name, latest_verdict))

        w_dsha = latest_w.get("design_sha256")
        if not is_sha256(w_dsha):
            errors.append("Delivery blocked: %s missing valid sha256 design_sha256" % latest_w_name)
        ic_indices = [i for i, g in enumerate(valid_gates) if g.get("gate") == "inline_calibration"]
        if latest_verdict == "INLINE_CALIBRATION":
            if not ic_indices:
                errors.append("Delivery blocked: INLINE_CALIBRATION requires an inline_calibration gate")
            else:
                ic = valid_gates[ic_indices[-1]]
                if ic.get("epoch") != latest_w_ep or ic.get("round") != latest_w_round:
                    errors.append("Delivery blocked: inline_calibration (epoch, round) != latest witness (%d, %d)" % (latest_w_ep, latest_w_round))
                if ic.get("prior_design_sha256") != w_dsha:
                    errors.append("Delivery blocked: inline_calibration.prior_design_sha256 != witness design_sha256")
                stage3_settled_sha = ic.get("new_design_sha256")
        else:
            if ic_indices and latest_verdict == "CONVERGED":
                errors.append("Delivery blocked: inline_calibration gate is forbidden after CONVERGED verdict")
            stage3_settled_sha = w_dsha

    if not (has_settled_witness or has_clean_spot or has_falsif_waiver):
        errors.append("Delivery blocked: missing valid Stage-3 completion receipt")

    if tracked_doc:
        if has_falsif_waiver or iso_mode == "degraded_single_context" or latest_verdict == "TERMINAL_HALT_ESCALATE":
            errors.append("Delivery blocked: --tracked-doc is permitted only on converged runs without waivers, degraded_single_context, or TERMINAL_HALT_ESCALATE")
    else:
        if has_falsif_waiver and not has_settled_witness:
            if not positive_l0_disclosure(l0_text, r"\bdraft[-_\s]?unprobed\b"):
                errors.append("Layer 0 must visibly and positively disclose 'draft-unprobed' when skip_falsification_waiver is active")
        if iso_mode == "degraded_single_context":
            if not positive_l0_disclosure(l0_text, r"\b(?:degraded[-_\s]?single[-_\s]?context|single[-_\s]?context)\b"):
                errors.append("Layer 0 must visibly and positively disclose degraded single-context isolation caveat")

    # Stage-4 Polish verification (zero skip_polish_waiver / polish-waived path!)
    r1_indices = [i for i, g in enumerate(valid_gates) if g.get("gate") == "polish_r1"]
    r2_indices = [i for i, g in enumerate(valid_gates) if g.get("gate") == "polish_r2"]

    if polish_mode == "single_pass_validated" and eff_track == "standard":
        if not r1_indices:
            errors.append("Delivery blocked: single_pass_validated on standard requires polish_r1 gate")
            stats.pop("layer0_text", None)
            return errors, warnings, stats
        last_r1_i = r1_indices[-1]
        for pre_gate in ("skip_spot_check", "skip_falsification_waiver", "inline_calibration"):
            pre_indices = [i for i, g in enumerate(valid_gates) if g.get("gate") == pre_gate]
            if pre_indices and pre_indices[-1] > last_r1_i:
                errors.append("Gate order invalid: %s appears after polish_r1" % pre_gate)
        r1 = valid_gates[last_r1_i]
        if iso_mode == "degraded_single_context":
            if r1.get("single_context") is not True:
                errors.append("degraded_single_context requires single_context: true on polish_r1")
        else:
            if r1.get("single_context") is True:
                errors.append("single_context: true on polish_r1 is forbidden when isolation_mode != 'degraded_single_context'")
            if s2_gates:
                s2_sess = canonical_session_id(s2_gates[-1].get("session_id"))
                p1_sess = canonical_session_id(r1.get("session_id"))
                if s2_sess and p1_sess and s2_sess == p1_sess:
                    errors.append("polish_r1 must run in a fresh session distinct from stage2_sealed")
        if stage3_settled_sha and r1.get("prior_design_sha256") != stage3_settled_sha:
            errors.append("Stage-3 to polish digest chain broken: polish_r1.prior_design_sha256 != Stage-3 settled digest")
        if not is_sha256(r1.get("design_sha256")):
            errors.append("polish_r1 must record valid sha256 design_sha256")
        elif doc_sha and r1["design_sha256"] != doc_sha:
            errors.append("polish_r1 design_sha256 (%s) != current document sha256 (%s)" % (r1["design_sha256"], doc_sha))
        stats.pop("layer0_text", None)
        return errors, warnings, stats

    # Default & rigorous floor: two_pass_fresh (polish_r1 -> polish_r2, 3 mutually distinct sessions)
    if not r1_indices or not r2_indices:
        errors.append("Delivery blocked: STATE.json requires polish_r1 and polish_r2 gates (two_pass_fresh)")
        stats.pop("layer0_text", None)
        return errors, warnings, stats

    last_r1_i, last_r2_i = r1_indices[-1], r2_indices[-1]
    if last_r2_i < last_r1_i:
        errors.append("Polish gate order invalid: polish_r2 appears before latest polish_r1")

    for pre_gate in ("skip_spot_check", "skip_falsification_waiver", "inline_calibration"):
        pre_indices = [i for i, g in enumerate(valid_gates) if g.get("gate") == pre_gate]
        if pre_indices and pre_indices[-1] > last_r1_i:
            errors.append("Gate order invalid: %s appears after polish_r1" % pre_gate)

    r1 = valid_gates[last_r1_i]
    r2 = valid_gates[last_r2_i]

    t1 = parse_iso_utc(r1.get("timestamp_utc"))
    t2 = parse_iso_utc(r2.get("timestamp_utc"))
    if t1 and t2 and t2 < t1:
        errors.append("Polish timestamp order invalid: polish_r2 timestamp_utc precedes polish_r1")

    if iso_mode == "degraded_single_context":
        if r1.get("single_context") is not True or r2.get("single_context") is not True:
            errors.append("degraded_single_context requires single_context: true on both polish_r1 and polish_r2")
    else:
        if r1.get("single_context") is True or r2.get("single_context") is True:
            errors.append("single_context: true on polish_r1/polish_r2 is forbidden when isolation_mode != 'degraded_single_context'")
        s2_sess = canonical_session_id(s2_gates[-1].get("session_id")) if s2_gates else ""
        s1 = canonical_session_id(r1.get("session_id"))
        s2 = canonical_session_id(r2.get("session_id"))
        if s1 and s1 == s2:
            errors.append("polish_r2 must run in a fresh session distinct from polish_r1")
        if s2_sess and s1 and s2_sess == s1:
            errors.append("polish_r1 must run in a fresh session distinct from stage2_sealed")
        if s2_sess and s2 and s2_sess == s2:
            errors.append("polish_r2 must run in a fresh session distinct from stage2_sealed")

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
    parser = argparse.ArgumentParser(description="Validate research-design-pipeline v2 bindings, docs, and delivery gates.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_bind = sub.add_parser("check-binding", help="Validate declarative-only PIPELINE.md (pipeline-binding/2)")
    p_bind.add_argument("binding")

    p_doc = sub.add_parser("check-doc", help="Validate dual-audience document structure and GFM anchors")
    p_doc.add_argument("doc")
    p_doc.add_argument("--binding", default=None)
    p_doc.add_argument("--ban-pattern", action="append", default=[])
    p_doc.add_argument("--tracked-doc", action="store_true")
    p_doc.add_argument("--allow-pre-projection", "--pre-projection", dest="allow_pre_projection", action="store_true")
    p_doc.add_argument("--mode", choices=("warn", "enforce"), default="enforce")

    p_del = sub.add_parser("check-delivery", help="Validate document structure plus STATE.json stage-3 and polish gates")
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
                args.allow_pre_projection,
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
