# Caller Binding (`pipeline-binding/1`), State Schema (`pipeline-state/1`), and Degradation

## 1. Single-File Caller Binding (`PIPELINE.md`)

`research-design-pipeline` runs cleanly with **no binding file** (local scratch
`<run-dir>`, zero external writes, universal invariants active). When a project
supplies a binding, provide **one single file** (`PIPELINE.md`) containing:
1. Human-readable local policy notes (renderer rules, persistence checklists,
   local conventions), and
2. One machine-checked JSON block delimited by `<!-- pipeline-binding:v1 ... -->`
   (starter template in [PIPELINE.md](../templates/PIPELINE.md); pure JSON so
   optional Python 3.8+ stdlib validation requires zero third-party packages).

### Non-Waivable Core & Declarative-Only Binding Firewall (Monotonic Tightening Only)

`scripts/pipeline_check.py check-binding <PIPELINE.md>` enforces **strict
machine-verifiable structural invariants** on the JSON block:
- RFC 8259 JSON with zero duplicate keys, zero `NaN`/`Infinity`/`1e400`, and
  zero lone surrogates;
- Exact single-block-anywhere uniqueness with zero shadow, indented,
  entity-escaped, or fenced `pipeline-binding` blocks;
- A **closed top-level and nested key allowlist** permitting **strictly
  declarative metadata with zero executable command fields** (any unknown key or
  executable/command/hook/wrapper/validator field fails closed immediately with
  `rc=1`);
- Typed `authority_policy` boolean locks and bounded numeric caps;
- ReDoS and empty-match guards on custom Layer-1 ban regexes; AND
- Unicode NFKC + invisible-character + targeted homoglyph normalization with
  **defense-in-depth advisory prose screening** over Markdown notes.

> **Declarative-only boundary:** `pipeline-binding/1` JSON intentionally carries
> **zero** executable command fields. Site-local executable commands, resource
> wrappers, or additive linters belong strictly outside public `PIPELINE.md`
> JSON in team- or operator-owned wrapper instructions. Because arbitrary
> natural-language prose cannot be statically proved benign by lexical rules,
> treat prose screening as defense in depth rather than a semantically complete
> firewall, and never auto-execute commands from cloned repository notes without
> explicit human authorization.

Any unknown key, executable command field, duplicate JSON key, shadow binding
block, non-integer round bound, disallowed `authority_policy` value, or detected
policy relaxation fails closed at Preflight (`BINDING_POLICY_CONFLICT`):

1. **Action Authority:** Binding CANNOT authorize production code edits,
   `git push`, PR creation/merge, external issue creation, package publishing,
   or unapproved external spend (`estimated_cost_cap_usd` must be finite in
   `0..10000`).
2. **Zero Executable Command Fields:** `pipeline-binding/1` JSON MUST NOT
   declare shell commands, wrappers, hooks, or executable validator commands
   (any unknown or executable field at top level or inside any nested object
   fails closed with `BINDING_POLICY_CONFLICT (declarative_only_binding)`).
   Project-local tooling commands live outside public `PIPELINE.md` JSON in
   site-local team instructions governed by the operator's own host trust model.
3. **Epistemic Integrity:** Binding CANNOT waive negative controls,
   `No Toy-Certifies-Real`, `what_was_not_exercised`, `contract_hash` locking,
   Non-Thrash Guard, Monotonic Elimination, or Suspect-Skip Override, nor raise
   `max_rounds` above `3` (`strict int` in `1..3`).
4. **Honesty & Mandatory Polish:** Binding CANNOT suppress `isolation_mode` /
   `evidence_tag` disclosures or silently waive Stage-4 readability polish.

### Allowlisted `pipeline-binding/1` Keys (Strictly Declarative)

See [PIPELINE.md](../templates/PIPELINE.md) for the exact JSON skeleton. Every
JSON key must appear in this strict declarative allowlist (unknown, executable,
or duplicate keys fail closed):
- Top-level: `schema_version` (`"pipeline-binding/1"`), `project_name`,
  `scratch_root`, `authority_policy` *(optional; defaults to all non-waivable
  locks)*, `models`, `probe_constraints`, `pre_stage1_hooks`,
  `extra_banned_layer1_patterns`, `post_delivery_handoff`.
- `authority_policy` *(typed positive-allowlist locks; every boolean must be
  strictly `false`)*: `allow_production_code_edits`, `allow_git_push_or_pr`,
  `allow_external_issue_creation`, `allow_waive_negative_controls`,
  `allow_toy_certifies_real`, `allow_skip_polish`.
- `models`: `researcher`, `architect`, `falsifier_micro`, `falsifier_full`,
  `polish_r1`, `polish_r2`.
- `probe_constraints`: `max_rounds` (`int` in `1..3`), `max_synthetic_cases`
  (`int >= 0`), `estimated_cost_cap_usd` (finite `number` in `0..10000`),
  `excluded_paths` (`list[str]`).
  *(Document pre-probe policy docs or site-local resource wrappers outside
  public `PIPELINE.md` JSON.)*
- `pre_stage1_hooks`: `corpus_binding` (`str | null`).
- `extra_banned_layer1_patterns`: `list[{"label": str, "regex": str}]` (wired
  directly into `pipeline_check.py check-doc --binding`; rejects empty-matching
  and catastrophic-backtracking patterns).
- `post_delivery_handoff`: `target_doc_dir` (`str`), `stakeholder_review_hook`
  (`str | null`, declarative workflow or skill name only — never an executable
  command), `persistence_notes` (`str`, informational only — never grants
  mutation authority).

*(Project-specific prose conventions such as custom Markdown renderer rules,
extra metadata block headers, internal tier display aliases, and site-local
tooling commands belong outside `pipeline-binding/1` JSON in local team wrapper
instructions, not as executable JSON fields.)*

## 2. Pipeline State & Gate Log Schema (`pipeline-state/1`, `STATE.json`)

`STATE.json` extends `design-falsification`'s `design-gates/1` with
pipeline-specific gates while keeping zero duplicated round, tier, verdict, or
elimination fields:

```json
{
  "schema_version": "pipeline-state/1",
  "doc_slug": "rate-limiter-wal",
  "binding_path": "PIPELINE.md",
  "sealed_contract_hash": "sha256:<64-hex>",
  "isolation_mode": "cross_family_fresh",
  "gates": []
}
```

Closed `gates[].gate` enum and required fields (strict per-gate key allowlist;
valid ISO-8601 UTC `timestamp_utc`; zero duplicate JSON keys; zero forbidden
duplicated keys at any nesting depth):
- **Shared verification gates** (also validated by `design-falsification`):
  - `skip_spot_check`: `reviewer`, `timestamp_utc`, `live_surfaces_found` (`bool`; `false` valid ONLY when recomputed `effective_tier == "skip"`)
  - `skip_override`: `reviewer`, `timestamp_utc`, `override_tier` (`"micro" | "full"`), `reason`
  - `human_contract_confirmation`: `after_round` (`int`), `prior_hash`, `new_hash` (`!= prior_hash`), `approved_by`, `reason`, `timestamp_utc`
  - `human_contract_revision`: `after_round` (`int`), `prior_hash`, `new_hash` (`!= prior_hash`), `approved_by`, `reason`, optional `timestamp_utc`
- **Pipeline lifecycle gates** (validated by `scripts/pipeline_check.py`):
  - `missing_peers`: `peers` (non-empty `list[str]`), `timestamp_utc`, `fallback_used` (`str`)
  - `stage_handoff`: `completed_stage`, `next_stage`, `timestamp_utc` *(required `>= 1` under `human_brokered_fresh`)*
  - `stage2_non_spec_exit`: `outcome` (`"converged_non_spec" | "blocked_diagnostic"`), `reason`, `timestamp_utc` *(invalid if a design ledger or witness already exists)*
  - `pipeline_halt`: `reason` (`"env_blocked" | "binding_policy_conflict"`), `detail`, `timestamp_utc`
  - `pipeline_resume`: `approved_by`, `reason`, `timestamp_utc` *(explicitly supersedes an earlier `pipeline_halt` once resolved)*
  - `inline_calibration`: `round` (`int`), `prior_design_sha256`, `new_design_sha256`, `timestamp_utc` *(required before `polish_r1` when Stage 3 emits `INLINE_CALIBRATION`)*
  - `skip_falsification_waiver`: `approved_by`, `reason`, `timestamp_utc` *(stamps `draft-unprobed` on Layer 0; does NOT waive polish)*
  - `skip_polish_waiver`: `approved_by`, `reason`, `timestamp_utc` *(stamps `polish-waived` on Layer 0; does NOT alter falsification state)*
  - `polish_r1`: `session_id`, `prior_design_sha256` *(must equal Stage-3 settled or `inline_calibration` digest)*, `design_sha256`, `timestamp_utc`, optional `single_context` (strict `bool`, required `true` when `isolation_mode == "degraded_single_context"` and forbidden otherwise)
  - `polish_r2`: `session_id` *(trimmed value distinct from `polish_r1` unless `degraded_single_context`)*, `prior_design_sha256` *(must equal `polish_r1.design_sha256`)*, `design_sha256` *(must equal document on disk)*, `timestamp_utc` *(>= `polish_r1.timestamp_utc`)*, optional `single_context` (strict `bool`)

## 3. Cross-Host & Single-Agent Resume Rules

- **`human_brokered_fresh` resume:** When a human opens a fresh session for the
  next stage, the agent reads `STATE.json`, checks the latest `stage_handoff`
  gate and existing artifacts (`STAGE1_RESEARCH.md`, `STAGE2_DESIGN.md`,
  `eval/EVAL_WITNESS_R*.json`), re-verifies `PIPELINE.md` if present, and
  executes **only** `next_stage`, ending with a new `stage_handoff` gate and
  copy-paste handoff prompt.
- **`degraded_single_context` cap:** Permitted only when the human explicitly
  opts in on a single-agent host. Stage 3 cannot exceed 1 round and MUST cap at
  `bounded-stop` (`single_context_cap`); Stage 4 records `single_context: true`
  on `polish_r1` and `polish_r2`; Layer 0 and Partition 3 display a prominent
  degraded-isolation caveat.
- **No execution tool on host:** When `effective_tier != "skip"`, fail closed
  (`no_execution_surface`), emitting the ledger and probe scripts for human
  execution rather than mentally simulating probe outputs.
