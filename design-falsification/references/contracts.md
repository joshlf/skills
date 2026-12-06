# Verification Contracts (`verification-contracts/2`)

This document is the single normative specification of the clean-break v2
canonical schemas, uniform contract hashing, 9-value precedence-governed
surfaces, state derivation, and verification invariants owned by
`design-falsification` and consumed by `research-design-pipeline`.

All gate records (`human_track_confirmation`, `human_round_extension`,
`human_contract_confirmation`, `human_contract_revision`,
`skip_falsification_waiver`, `pipeline_resume`) are **structured JSON records**
recording explicit human confirmation (never claiming to be cryptographic
signatures unless verified by an external host/CI mechanism).

## 1. Artifact Separation and Single Source of Truth

| Artifact | Schema ID | Write Authority & Mutability | Exclusive Ownership |
| :--- | :--- | :--- | :--- |
| `CONTRACT_NORMALIZED.json` | `design-contract/2` | Coordinator / Human (**immutable once sealed**) | Closed 11-key contract: `risk_track`, `threat_model`, `threat_model_exclusions`, `rigorous_surface_patterns`, `track_profiles_sealed`, `contract_source`, `baselines[]`, `obligations[]`, `exclusions[]`. |
| `eval/LEDGER_R<r>.json` (epoch `1`) or `eval/LEDGER_E<e>_R<r>.json` (epoch `e >= 2`) *(embedded as `<!-- design-ledger:v2 ... -->` in Layer 3 of dual-audience RFCs; never in Partition-1-only tracked docs)* | `design-ledger/2` | Spec Author (**immutable per epoch/round**) | Claims under test ONLY (`epoch`, `round`, `mechanism_ids`, `assumptions`, `collapsible_decisions`, optional `open_human_decisions`, `skip_justification`, optional `downgrade_justifications`). Zero mutable status/verdict/tier fields. |
| `eval/EVAL_WITNESS_R<r>.json` (epoch `1`) or `eval/EVAL_WITNESS_E<e>_R<r>.json` (epoch `e >= 2`) | `design-witness/2` | Isolated Falsifier (**immutable per epoch/round**) | Round execution receipts, closed 5-value `verdict`, `halt_reason`, `probes[]`, optional `shared_ground_refs[]`, `eliminated_mechanisms[]`, `retractions[]`, `collapsed_decisions[]`, `what_was_not_exercised[]`. |
| `eval/suite/manifest.json` | `probe-manifest/1` | Isolated Falsifier | Declarative batch probe manifest executed by `scripts/run_probes.py`. |
| `GATES.json` *(standalone)* or `STATE.json` *(pipeline; **mandatory** — exactly one must exist, never zero and never both)* | `design-gates/2` / `pipeline-state/2` | Coordinator / Reviewer (**append-only `gates[]`**) | `schema_epoch: "v2"`, `contract_epoch`, `lifecycle_state`, `sealed_contract_hash`, `isolation_mode`, optional `design_path`/`binding_path`, and append-only `gates[]`. |

All JSON artifacts MUST be strict RFC 8259 UTF-8 without BOM, without
`NaN`/`Infinity`/overflowing floats (`1e400`), without lone surrogates, and
without duplicate object keys at any depth; escaping symlinks are forbidden.

## 2. Canonical Contract (`design-contract/2`) and Uniform `contract_hash`

`CONTRACT_ALLOWED_KEYS == CONTRACT_REQUIRED_KEYS` (exact 11 top-level keys;
missing keys fail `MISSING_CONTRACT_KEY` and any extra key including path keys
`design_path`/`binding_path` or executable keys fails `UNKNOWN_CONTRACT_KEY`):

```json
{
  "schema_version": "design-contract/2",
  "doc_slug": "rate-limiter-wal",
  "contract_source": "human_confirmed",
  "risk_track": "rigorous",
  "threat_model": "hostile_untrusted_code",
  "threat_model_exclusions": [],
  "rigorous_surface_patterns": ["path:src/security/", "word:authz"],
  "track_profiles_sealed": {
    "standard": {
      "max_rounds": 2,
      "micro_max_runnable": 8,
      "micro_wall_cap_min": 20,
      "polish_mode": "two_pass_fresh"
    },
    "rigorous": {
      "max_rounds": 3,
      "micro_max_runnable": 3,
      "micro_wall_cap_min": 15,
      "polish_mode": "two_pass_fresh"
    }
  },
  "baselines": [
    { "id": "BASE-1", "ref": "git:abc1234", "description": "Pinned proxy config and runtime" }
  ],
  "obligations": [
    { "id": "C+1", "text": "Reject burst requests exceeding bucket capacity within 5 ms at p99." }
  ],
  "exclusions": [
    { "id": "C-1", "text": "Do not require cross-region synchronous coordination." }
  ]
}
```

Closed enums & bounds:
- `risk_track`: `"standard" | "rigorous"` (two-track matrix).
- `threat_model`: `"benign_bugs" | "agent_shortcuts" | "hostile_untrusted_code"`.
- `contract_source`: `"human_confirmed" | "extracted_unconfirmed" | "provisional_partial"`.
- `rigorous_surface_patterns`: `<= 64` entries, `<= 64` chars each, strictly
  `path:<segment>` or `word:<token>` (linear-time ASCII case-insensitive; zero
  arbitrary regexes).
- `track_profiles_sealed`: exact keys `{"standard", "rigorous"}` conforming to
  `TRACK_PROFILE_FLOOR`:
  - `rigorous`: `max_rounds == 3`, `micro_max_runnable == 3`,
    `micro_wall_cap_min in 10..30`, `polish_mode == "two_pass_fresh"`.
  - `standard`: `max_rounds in 1..2`, `micro_max_runnable in 4..12`,
    `micro_wall_cap_min in 10..30`,
    `polish_mode in {"two_pass_fresh", "single_pass_validated"}`.

### Uniform 9-Field `contract_hash` Algorithm

Implemented once in `scripts/_contract_policy.py` (copied byte-identical into
both skills):
1. Validate all 11 required keys (rejecting any missing or unknown key).
2. Extract **strictly the 9 semantic fields** `{baselines, contract_source,
   exclusions, obligations, rigorous_surface_patterns, risk_track, threat_model,
   threat_model_exclusions, track_profiles_sealed}` (excluding strictly
   `schema_version` and `doc_slug`), with zero conditional-presence branching.
3. Recursively normalize every string value and object key via Unicode NFC and
   ASCII whitespace `[ \t\r\n]+` collapse/trim. Sort `baselines`, `exclusions`,
   and `obligations` by unique normalized `id` in Unicode code-point order.
4. Serialize compact UTF-8 JSON (`sort_keys=True`, `separators=(",", ":")`,
   `ensure_ascii=False`, `allow_nan=False`) and hash:
   `"sha256:" + sha256(utf8_bytes).hexdigest()`.

### Mandatory Recorded Confirmation Below `rigorous`

Whenever `declared_track != "rigorous"` or `effective_track != "rigorous"`:
- `CONTRACT_NORMALIZED.json` MUST set `contract_source == "human_confirmed"`, AND
- `GATES.json`/`STATE.json` MUST contain a matching `human_track_confirmation`
  gate (`gate.contract_hash == compute_contract_hash(current_contract)`,
  `gate.declared_track == declared_track`,
  `gate.declared_threat == declared_threat`, non-empty `approved_by`, `reason`,
  valid `timestamp_utc`). Otherwise validation fails closed
  (`SUBRIGOROUS_TRACK_UNCONFIRMED`).

## 3. Immutable Per-Round Ledger (`design-ledger/2`) and 9-Value Surfaces

```json
{
  "schema_version": "design-ledger/2",
  "epoch": 1,
  "round": 1,
  "doc_slug": "rate-limiter-wal",
  "contract_hash": "sha256:<64-hex>",
  "mechanism_ids": ["M-token-bucket"],
  "skip_justification": null,
  "assumptions": [
    {
      "id": "A-1",
      "mechanism_id": "M-token-bucket",
      "claim": "Atomic compare-and-swap sustains 10k req/s on 8 threads without livelock.",
      "locus": "proxy_worker_runtime",
      "surface": "concurrency_and_state",
      "severity": "blocking",
      "probeability": "runnable_local",
      "cost_class": "micro",
      "finite_domain": false
    }
  ],
  "collapsible_decisions": ["D-sharding-factor"],
  "open_human_decisions": ["D-deployment-tradeoff"]
}
```

### 9-Value Orthogonal `VALID_SURFACES` Enum (`SURFACE_PRECEDENCE`)

Whenever an assumption spans multiple domains, authors and reviewers MUST assign
the **highest-risk matching class** (`H_HOSTILE > H_NONHOSTILE > NON_H`):

- **`H_HOSTILE` (forces `rigorous` + `hostile_untrusted_code`):**
  1. `isolation_and_authz`: security boundaries, sandboxes, OS/VM/kernel/JIT/RWX
     isolation, UID/permission/hardlink/symlink security checks, access control,
     human-authority gate enforcement, and security/executable-key allowlist
     validators. *(Disambiguates `validator` and `OS`.)*
  2. `memory_and_soundness`: memory safety, UB, `unsafe`/FFI boundaries,
     formal-verifier TCB, and compiler/codegen/toolchain soundness or semantic
     preservation. *(Disambiguates `compiler`.)*
  3. `cryptography`: cryptographic primitives, key management, attestation,
     TLS/signature verification.
- **`H_NONHOSTILE` (forces `rigorous` + `>= agent_shortcuts`):**
  4. `concurrency_and_state`: locking, races, atomic state machines, distributed
     coordination, multi-writer DB/WAL locking, durability, and crash recovery.
     *(Disambiguates `storage/crash-recovery`.)*
  5. `network_and_rpc`: network protocols, RPCs, distributed transports, remote
     proxies, wire framing, and remote service auth/reliability.
     *(Disambiguates `remote`.)*
- **`NON_H` (preserves declared track/threat unless escalated):**
  6. `interface_and_schema`: CLI flags, config files, wire/JSON schemas, and
     strictly non-security structural/formatting linters.
  7. `storage_and_runtime`: strictly single-writer local file/DB reads/writes
     (zero locking/recovery claims), strictly unprivileged local subprocess
     timing/temp-dir plumbing, and strictly non-soundness local build-flag
     invocations.
  8. `external_integration`: strictly passive read-only metadata queries against
     external trackers/catalogs (zero transport/protocol/auth claims).
  9. `policy_only`: non-runnable policy/documentation claims
     (`probeability == "policy_only"` MUST pair with `surface == "policy_only"`).

**Conditional `NON_H` justification gate:** Selecting `storage_and_runtime` or
`interface_and_schema` on an assumption touching compiler/toolchain, OS/syscall,
or filesystem/DB domains requires a non-empty `non_h_surface_justification`
string explaining why zero `H` predicates apply; omitting it fails closed
(`MISSING_NON_H_SURFACE_JUSTIFICATION`) and fails upward.

**`collapsible_decisions` vs. `open_human_decisions`:**
`collapsible_decisions` MUST reach `[]` for `CONVERGED`; optional
`open_human_decisions` (irreducible human trade-offs) NEVER block `CONVERGED`.

**Built-in universal public hostile tokens:** `path:trusted/`, `path:/tcb/`,
`word:tcb`, `word:kernel`, `word:sandbox`, `word:bwrap`, `word:vmex`,
`word:vmm`, `word:jit`, `word:crypto`, `word:pentest`, `word:soundness`,
`word:opsem`, `word:miri`, `word:unsafe`, `word:benchmark-gaming` (evaluated
over `doc_slug`, `baselines[].ref`, and `assumption.locus` alongside
`contract.rigorous_surface_patterns`).

Forbidden mutable ledger keys: `status`, `verdict`, `tier`,
`falsification_state`, `rounds_completed`.

## 4. Immutable Round Witness (`design-witness/2`)

Required 17 keys (`schema_version: "design-witness/2"`, `epoch`, `round`,
`mode`, `isolation_mode`, `baseline_refs`, `contract_hash`, `design_sha256`,
`budget_declared`, `verdict`, `halt_reason`, `delta_carried_from_round`,
`probes`, `eliminated_mechanisms`, `retractions`, `collapsed_decisions`,
`what_was_not_exercised`) plus optional `shared_ground_refs`:

- `shared_ground_refs[]`: `[{substrate_id, fact_id, validation_status: "CACHE_VERIFIED"|"STALE_ADVISORY", validation_sha256, validated_utc}]`.
  Probes may cite ref IDs via `shared_ground_ref_ids[]`; any `blocking`
  `CONFIRMED` probe citing `STALE_ADVISORY` fails closed
  (`STALE_CACHE_CERTIFICATION_FORBIDDEN`).
- `witness_class`: `"missing_baseline" | "falsified_mechanism" |
  "plumbing_trap" | "threshold_calibration" | "collapsible_decision" |
  "contract_drift" | "blocked_env" | "style_or_formatting"`. Blocking severity
  on `style_or_formatting` fails closed (`STYLE_NIT_BLOCKING_FORBIDDEN`).
- `halt_reason`: `null` unless `verdict == "TERMINAL_HALT_ESCALATE"`, in which
  case one of `"contract_drift" | "contract_contradiction" |
  "unconfirmed_contract" | "round_cap_reached" | "track_round_cap_reached" |
  "non_decreasing_blocking_plateau" | "non_thrash_triggered" |
  "single_context_cap" | "env_blocked" | "budget_cap" | "no_execution_surface"`.

## 5. Gate Log Schema (`design-gates/2` / `pipeline-state/2`) and `contract_epoch`

Required top-level fields: `schema_version` (`"design-gates/2"` or
`"pipeline-state/2"`), `doc_slug`, `schema_epoch: "v2"`, `contract_epoch`
(`int >= 1`), `lifecycle_state` (`"ACTIVE" | "PARKED_AWAITING_HUMAN" |
"TERMINAL_COMPLETE" | "TERMINAL_HALT" | "TERMINAL_ABANDONED"`),
`sealed_contract_hash`, `isolation_mode`, `gates[]`, plus optional
`design_path` and `binding_path`.

**Exhaustive `HUMAN_AUTHORITY_GATES` (every gate carrying `approved_by`):**
1. `human_track_confirmation`: `{gate, approved_by, declared_track, declared_threat, contract_hash, reason, timestamp_utc}`
2. `human_round_extension`: `{gate, epoch, after_round, new_max_rounds, override_non_decreasing_r3, approved_by, reason, timestamp_utc}` (`1 <= new_max_rounds <= 3`)
3. `human_contract_revision`: `{gate, epoch, after_round, prior_hash, new_hash, approved_by, reason, timestamp_utc}` (increments `contract_epoch` strictly by `+1`)
4. `human_contract_confirmation`: `{gate, after_round, prior_hash, new_hash, approved_by, reason, timestamp_utc}`
5. `skip_falsification_waiver`: `{gate, epoch, round, contract_hash, nonce, approved_by, reason, timestamp_utc}`
6. `pipeline_resume`: `{gate, epoch, round, halt_id, prior_verdict_sha256, contract_hash, nonce, approved_by, reason, timestamp_utc}`

**Worker-writable non-authority gates:** `stage2_sealed` (`{gate, stage, epoch,
session_id, design_sha256, timestamp_utc}`), `track_escalation` (`{gate, epoch,
round, from_track, to_track, trigger_reason, timestamp_utc}`),
`skip_spot_check`, `skip_override`, `missing_peers`, `stage_handoff`,
`stage2_non_spec_exit`, `pipeline_halt`, `inline_calibration` (`epoch`, `round`,
`prior_design_sha256`, `new_design_sha256`, `timestamp_utc`), `polish_r1`,
`polish_r2`.

## 6. Epoch-Aware Bounded `eval/` Guard and 4-Clause `override_route`

- **Canonical filenames:** Epoch 1 uses `^(EVAL_WITNESS|LEDGER)_R([1-9]\d*)\.json\Z`;
  epoch `e >= 2` (backed by `human_contract_revision`) uses
  `^(EVAL_WITNESS|LEDGER)_E([2-9]|[1-9]\d+)_R([1-9]\d*)\.json\Z` (`1 <= r <= 3`).
- **Top-level `eval/*.json`:** Non-canonical `>= 1 MB` JSON files fail closed
  (`OVERSIZED_EVAL_JSON_FORBIDDEN`); `< 1 MB` files carrying `"design-witness/"`
  or `"design-ledger/"` `schema_version` or matching witness/ledger basenames
  fail closed (`NONCANONICAL_EVAL_ARTIFACT`).
- **Nested subtrees (`max_depth <= 4`, pruning `.git`/`target`/`.lake`/etc.):**
  Exempt `eval/**/{fixtures,testdata}/**` and byte-identical mirrors of
  authorized canonical artifacts. Outside exemptions, nested witness/ledger
  files fail closed (`UNEXPECTED_EVAL_WITNESS_SUBPATH`); unregistered nested
  `>= 1 MB` JSON fails closed (`OVERSIZED_EVAL_JSON_FORBIDDEN`), while
  registered `eval/suite/` outputs `>= 1 MB` undergo bounded streaming scan.
- **4-clause `override_route` (`check-run --write-verdict`):** Emits
  `"override_route": "stage2"` strictly iff: (1) `ext.epoch == current_epoch`
  and `ext.after_round == current_round`, (2) `current_round + 1 <=
  ext.new_max_rounds <= 3`, (3) verdict is recoverable (`ROUTE_STAGE2_REVISION`
  with `override_non_decreasing_r3: true`, or `TERMINAL_HALT_ESCALATE` with
  `track_round_cap_reached` or `non_decreasing_blocking_plateau` +
  `override_non_decreasing_r3: true`), and (4) never on `budget_cap`,
  `contract_contradiction`, `contract_drift`, or non-recoverable halts.
