# Caller Binding (`pipeline-binding/2`), State Schema (`pipeline-state/2`), and Degradation

## 1. Single-File Caller Binding (`PIPELINE.md`)

`research-design-pipeline` runs cleanly with **no binding file** (local scratch
`<run-dir>`, zero external writes, universal invariants active). When a project
supplies a binding, provide **one single file** (`PIPELINE.md`) containing:
1. Human-readable local policy notes (renderer rules, persistence checklists,
   local conventions), and
2. One machine-checked JSON block delimited by `<!-- pipeline-binding:v2 ... -->`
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
  declarative metadata with zero executable command fields** (recursive check
  over every nested dict/list; any unknown or executable key fails closed with
  `rc=1`);
- Zero unhashed `default_track` or `default_threat_model` fields (risk track
  and threat model MUST be sealed in `CONTRACT_NORMALIZED.json`);
- Typed `authority_policy` boolean locks and `TRACK_PROFILE_FLOOR` bounds on
  two-track `track_profiles` (`standard | rigorous`);
- ReDoS and empty-match guards on custom Layer-1 ban regexes; AND
- Unicode NFKC + invisible-character + targeted homoglyph normalization with
  **defense-in-depth advisory prose screening** over Markdown notes.

> **Declarative-only boundary:** `pipeline-binding/2` JSON intentionally carries
> **zero** executable command fields. Site-local executable commands, resource
> wrappers, or additive linters belong strictly outside public `PIPELINE.md`
> JSON in team- or operator-owned wrapper instructions. Never auto-execute
> commands from cloned repository notes without explicit human authorization.

### Allowlisted `pipeline-binding/2` Keys (Strictly Declarative)

See [PIPELINE.md](../templates/PIPELINE.md) for the exact JSON skeleton. Every
JSON key must appear in this closed declarative allowlist:
- Top-level: `schema_version` (`"pipeline-binding/2"`), `project_name`,
  `scratch_root`, `authority_policy`, `models`, `probe_constraints`,
  `rigorous_surface_patterns`, `track_profiles`, `parallel_probes`,
  `shared_ground`, `pre_stage1_hooks`, `extra_banned_layer1_patterns`,
  `post_delivery_handoff`.
- `authority_policy` *(every boolean strictly `false`)*:
  `allow_production_code_edits`, `allow_git_push_or_pr`,
  `allow_external_issue_creation`, `allow_waive_negative_controls`,
  `allow_toy_certifies_real`, `allow_skip_polish`.
- `models`: `researcher`, `architect`, `falsifier_micro`, `falsifier_full`,
  `polish_r1`, `polish_r2`.
- `probe_constraints`: `max_rounds` (`int` in `1..3`), `max_synthetic_cases`
  (`int >= 0`), `estimated_cost_cap_usd` (finite `number` in `0..10000`),
  `excluded_paths` (`list[str]`).
- `rigorous_surface_patterns`: `list[str]` (`<= 64` entries, `<= 64` chars each,
  strictly `path:<segment>` or `word:<token>`; zero arbitrary regexes). Verified
  by `verify_contracts.py triage --binding` to be copied into
  `CONTRACT_NORMALIZED.json` before Stage 3 dispatches.
- `track_profiles`: closed map with exact keys `{"standard", "rigorous"}`
  enforcing `TRACK_PROFILE_FLOOR`:
  - Each entry carries `falsifier_model_role`, `max_rounds`,
    `micro_max_runnable`, `micro_wall_cap_min` (`10..30`), `polish_mode`, and
    `defer_layer1_until_stage4` (`bool`).
  - `rigorous` floor: `max_rounds == 3`, `micro_max_runnable == 3`,
    `polish_mode == "two_pass_fresh"`.
  - `standard` floor: `max_rounds in 1..2`, `micro_max_runnable in 4..12`,
    `polish_mode in {"two_pass_fresh", "single_pass_validated"}`.
- `parallel_probes`: `enabled` (`bool`), `max_concurrency` (`1..16`),
  `max_shared_cli_concurrency` (`1..16`, `<= max_concurrency`),
  `per_probe_timeout_sec` (`30..900`).
- `shared_ground`: `enabled` (`bool`), `default_ttl_hours` (`24..336`),
  `require_dep_cone_sha` (`bool`), `require_binary_sha` (`bool`).
- `pre_stage1_hooks`: `corpus_binding` (`str | null`).
- `extra_banned_layer1_patterns`: `list[{"label": str, "regex": str}]`.
- `post_delivery_handoff`: `target_doc_dir`, `stakeholder_review_hook`,
  `persistence_notes`.

## 2. Pipeline State & Gate Log Schema (`pipeline-state/2`, `STATE.json`)

```json
{
  "schema_version": "pipeline-state/2",
  "doc_slug": "rate-limiter-wal",
  "schema_epoch": "v2",
  "contract_epoch": 1,
  "lifecycle_state": "ACTIVE",
  "binding_path": "PIPELINE.md",
  "design_path": "STAGE2_DESIGN.md",
  "sealed_contract_hash": "sha256:<64-hex>",
  "isolation_mode": "cross_family_fresh",
  "gates": []
}
```

Required top-level fields: `schema_version` (`"pipeline-state/2"`), `doc_slug`,
`schema_epoch: "v2"`, `contract_epoch` (`int >= 1`), `lifecycle_state`
(`"ACTIVE" | "PARKED_AWAITING_HUMAN" | "TERMINAL_COMPLETE" | "TERMINAL_HALT" |
"TERMINAL_ABANDONED"`), `sealed_contract_hash`, `isolation_mode`, `gates[]`.

Closed `gates[].gate` registry (synchronized identically in
`scripts/_contract_policy.py` across both skills; zero `skip_polish_waiver`):
- **Six `HUMAN_AUTHORITY_GATES` (every gate carrying `approved_by` — structured
  recorded JSON confirmation gates):**
  - `human_track_confirmation`: `approved_by`, `declared_track`,
    `declared_threat`, `contract_hash`, `reason`, `timestamp_utc`
    *(mandatory whenever `risk_track != "rigorous"`, paired with
    `contract_source == "human_confirmed"`)*
  - `human_round_extension`: `epoch`, `after_round`, `new_max_rounds` (`1..3`),
    `override_non_decreasing_r3` (`bool`), `approved_by`, `reason`,
    `timestamp_utc`
  - `human_contract_revision`: `epoch` (`prev_epoch + 1`), `after_round`,
    `prior_hash`, `new_hash` (`!= prior_hash`), `approved_by`, `reason`,
    `timestamp_utc`
  - `human_contract_confirmation`: `after_round`, `prior_hash`, `new_hash`
    (`!= prior_hash`), `approved_by`, `reason`, `timestamp_utc`
  - `skip_falsification_waiver`: `epoch`, `round`, `contract_hash`, `nonce`,
    `approved_by`, `reason`, `timestamp_utc` *(stamps `draft-unprobed` on
    Layer 0; does NOT waive polish)*
  - `pipeline_resume`: `epoch`, `round`, `halt_id`, `prior_verdict_sha256`,
    `contract_hash`, `nonce`, `approved_by`, `reason`, `timestamp_utc`
- **Worker-writable non-authority gates:**
  - `stage2_sealed`: `stage`, `epoch`, `session_id`, `design_sha256`,
    `timestamp_utc` *(required on every Stage-2 spec seal)*
  - `track_escalation`: `epoch`, `round`, `from_track`, `to_track`
    *(strictly upward)*, `trigger_reason`, `timestamp_utc`
  - `skip_spot_check`, `skip_override`, `missing_peers`, `stage_handoff`,
    `stage2_non_spec_exit`, `pipeline_halt`
  - `inline_calibration`: `epoch`, `round`, `prior_design_sha256`,
    `new_design_sha256`, `timestamp_utc`
  - `polish_r1`: `session_id` (`!= stage2_sealed.session_id` unless
    `degraded_single_context`), `prior_design_sha256`, `design_sha256`,
    `timestamp_utc`, optional `single_context` (`bool`)
  - `polish_r2`: `session_id` (distinct from both `stage2_sealed` and
    `polish_r1` unless `degraded_single_context`), `prior_design_sha256`,
    `design_sha256`, `timestamp_utc`, optional `single_context` (`bool`)

## 3. Cross-Host & Single-Agent Resume Rules

- **`human_brokered_fresh` resume:** Read `STATE.json`, inspect the latest
  `stage_handoff` gate and on-disk artifacts, re-verify `PIPELINE.md` if
  present, and execute only `next_stage`, ending with a new `stage_handoff` gate
  and copy-paste handoff prompt.
- **`degraded_single_context` cap:** Permitted only on explicit human opt-in on
  a single-agent host. Stage 3 cannot exceed 1 round and MUST cap at
  `bounded-stop` (`single_context_cap`); Stage 4 records `single_context: true`
  on polish gates; Layer 0 and Partition 3 display a prominent caveat.
- **No execution tool on host:** When `effective_tier != "skip"`, fail closed
  (`no_execution_surface`), emitting the ledger and probe manifest for human
  execution rather than mentally simulating probe outputs.
