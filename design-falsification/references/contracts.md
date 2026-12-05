# Verification Contracts (`verification-contracts/1`)

This document is the single normative specification of the canonical schemas,
deterministic hashing, state derivation, and verification invariants owned by
`design-falsification` and consumed by `research-design-pipeline`.

## 1. Artifact Separation and Single Source of Truth

Each fact has exactly one write authority so cross-file contradictions cannot
occur:

| Artifact | Schema ID | Write Authority & Mutability | Exclusive Ownership |
| :--- | :--- | :--- | :--- |
| `CONTRACT_NORMALIZED.json` | `design-contract/1` | Coordinator / Human (**immutable once sealed**) | Canonical `(C+, C-)` clauses, pinned `baselines[]`, `contract_source`. |
| `eval/LEDGER_R<r>.json` *(also embedded as `<!-- design-ledger:v1 ... -->` in Layer 3 of dual-audience pipeline RFCs; never embedded in Partition-1-only tracked docs)* | `design-ledger/1` | Spec Author (**immutable per round** once snapshotted to `eval/LEDGER_R<r>.json`; canonical ASCII filename `^LEDGER_R([1-9][0-9]*)\.json\Z` only) | Claims under test ONLY (`mechanism_ids`, `assumptions`, `collapsible_decisions`, `skip_justification`, optional `downgrade_justifications`). Zero mutable status/verdict/tier fields. |
| `eval/EVAL_WITNESS_R<r>.json` | `design-witness/1` | Isolated Falsifier (**immutable per round**; canonical ASCII filename `^EVAL_WITNESS_R([1-9][0-9]*)\.json\Z` only) | Round execution receipts, closed 5-value `verdict`, `probes[]`, `eliminated_mechanisms[]`, `retractions[]`, `collapsed_decisions[]`, `what_was_not_exercised[]`. |
| `GATES.json` *(standalone)* or `STATE.json` *(pipeline extension; **mandatory** — exactly one must exist in `<run-dir>`, never zero and never both)* | `design-gates/1` | Coordinator / Reviewer (**append-only `gates[]`**) | `sealed_contract_hash`, `isolation_mode`, optional `design_path`, and append-only `gates[]` (`skip_spot_check`, `skip_override`, `human_contract_confirmation`, `human_contract_revision`). |

*(Human-readable `eval/EVAL_REPORT.md` is a non-authoritative derived projection
regenerated from `eval/EVAL_WITNESS_R1..R<r>.json`. All JSON artifacts MUST be
strict RFC 8259 UTF-8 without BOM, without `NaN`/`Infinity`/overflowing floats
such as `1e400`, without lone surrogates, and without duplicate object keys at
any depth; symlinks escaping `<run-dir>` are forbidden, including on default
`STAGE2_DESIGN.md`.)*

## 2. Canonical Contract (`design-contract/1`) and `contract_hash`

```json
{
  "schema_version": "design-contract/1",
  "doc_slug": "rate-limiter-wal",
  "contract_source": "human_confirmed",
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

- `contract_source`: `"human_confirmed" | "extracted_unconfirmed" | "provisional_partial"`.
  `"extracted_unconfirmed"` is permitted only in standalone mode when human
  confirmation is unavailable; `"provisional_partial"` is permitted in pipeline
  mode when Stage 2 emitted a non-interactive Qualified Partial Spec with
  provisional clauses. Both cap stopping at `TERMINAL_HALT_ESCALATE`
  (`halt_reason: "unconfirmed_contract"`) until the human confirms the contract.
- All `text` values MUST be plain text (zero Markdown styling).

### Deterministic `contract_hash` Algorithm (Formatting-Immune)

1. Validate strict RFC 8259 JSON (zero duplicate keys, zero `NaN`/`Infinity`,
   exact top-level key allowlist `{"schema_version", "doc_slug",
   "contract_source", "baselines", "obligations", "exclusions"}`). Extract ONLY
   `{"baselines": ..., "contract_source": ..., "exclusions": ...,
   "obligations": ...}` (including `contract_source` so promoting an unconfirmed
   contract alters the hash and requires an explicit confirmation gate).
2. Recursively normalize every string value AND every object key across all
   nested objects and arrays via Unicode NFC, then strip leading/trailing ASCII
   whitespace (`[ \t\r\n]`) and collapse internal ASCII whitespace runs
   (`[ \t\r\n]+`) to a single ASCII space (`" "`). *(Use strictly the same
   ASCII whitespace class `[ \t\r\n]` for both trimming and collapsing so
   Python, JavaScript, and other ports produce identical hashes.)*
3. Sort `baselines`, `obligations`, and `exclusions` lexicographically by unique
   `id` in **Unicode code-point order** (`UTF-32` scalar values, not UTF-16 code
   units).
4. Serialize as compact UTF-8 JSON (`sort_keys=True` in code-point order,
   `separators=(",", ":")`, `ensure_ascii=False`) and compute
   `contract_hash = "sha256:" + sha256(utf8_bytes).hexdigest()`.

Harmless Markdown edits in a specification never alter `contract_hash`.
`sealed_contract_hash` in `GATES.json`/`STATE.json` remains immutable as the
**initial sealed hash (`H0`)**. Any modification to `CONTRACT_NORMALIZED.json`
(including promoting `contract_source` to `"human_confirmed"`) alters
`contract_hash` and halts with `contract_drift` unless preceded by a
`human_contract_confirmation` or `human_contract_revision` gate recording a
strictly non-identity (`prior_hash != new_hash`) contiguous
`prior_hash -> new_hash` transition (starting from `H0` and ending at the
current hash), `after_round`, `approved_by`, and `reason`. Immutable witnesses
emitted at `round <= after_round` continue to validate against `prior_hash`,
while rounds `> after_round` validate against `new_hash` (and convergence
requires the latest round's `contract_hash` to equal the current
`CONTRACT_NORMALIZED.json` hash).

## 3. Immutable Per-Round Ledger (`design-ledger/1`)

```json
{
  "schema_version": "design-ledger/1",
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
      "surface": "concurrency_or_locking",
      "severity": "blocking",
      "probeability": "runnable_local",
      "cost_class": "micro",
      "finite_domain": false
    }
  ],
  "collapsible_decisions": ["D-sharding-factor"]
}
```

Closed enums:
- `surface`: `"cli_flags" | "config_schema" | "filesystem_or_db" | "network_or_rpc" | "process_or_os" | "compiler_or_toolchain" | "external_service" | "concurrency_or_locking" | "security_boundary" | "none"`
- `severity`: `"blocking" | "substantive" | "minor"`
- `probeability`: `"runnable_local" | "runnable_remote_readonly" | "synthetic_adversarial" | "unprobeable_no_target" | "policy_only"`
- `cost_class`: `"micro" | "suite"`
- `finite_domain`: JSON boolean (`true` ONLY when the claim's input domain is
  explicitly finite and exhaustively enumerable; gates `bounded_search`
  confirmation).
- Per-surface `skip_justification`: When a `skip`-tier ledger lists any
  assumption with `surface != "none"`, each such assumption MUST include a
  non-empty `"skip_justification"` string explaining why probing that surface is
  impossible (a ledger-level `skip_justification` alone does not excuse
  unjustified touched surfaces).
- Optional `downgrade_justifications[]`: Array of
  `{"assumption_id": "<str>", "field": "severity" | "probeability" | "finite_domain" | "deleted", "evidence_witness_id": "<str>", "reason": "<str>"}`
  authorizing a cross-round downgrade on a surviving mechanism ONLY when
  `evidence_witness_id` references an executed prior-round probe with
  `evidence_tag in {"real_measurement", "replay_simulation"}` and
  `negative_control.passed == true`.

Strict top-level key allowlist for `design-ledger/1`: `schema_version`, `round`
(strict integer matching filename `LEDGER_R<r>.json`), `doc_slug` (matching
`CONTRACT_NORMALIZED.json`), `contract_hash`, `mechanism_ids`,
`skip_justification`, `assumptions`, `collapsible_decisions`, and optional
`downgrade_justifications`. Forbidden mutable keys: `status`, `verdict`, `tier`,
`falsification_state`, `rounds_completed`.

## 4. Immutable Round Witness (`design-witness/1`)

```json
{
  "schema_version": "design-witness/1",
  "round": 1,
  "mode": "pipeline",
  "isolation_mode": "cross_family_fresh",
  "baseline_refs": ["BASE-1"],
  "contract_hash": "sha256:<64-hex>",
  "design_sha256": "sha256:<64-hex>",
  "budget_declared": { "max_synthetic_cases": 0, "estimated_cost_usd": 0.0 },
  "verdict": "ROUTE_STAGE2_REVISION",
  "halt_reason": null,
  "delta_carried_from_round": null,
  "probes": [
    {
      "id": "W-R1-01",
      "assumption_id": "A-1",
      "witness_class": "falsified_mechanism",
      "outcome": "FALSIFIED",
      "evidence_tag": "real_measurement",
      "failure_signature": "A-1:cas_livelock_8_threads",
      "negative_control": {
        "id": "NC-R1-01",
        "description": "Single-threaded baseline confirms harness reaches 50k req/s with 0 drops.",
        "passed": true
      },
      "script_path": "eval/suite/probe_a1.py",
      "output_sha256": "sha256:<64-hex>",
      "summary": "8-thread CAS loop stalled at 2.1k req/s (p99 42 ms) on proxy worker runtime."
    }
  ],
  "eliminated_mechanisms": [
    { "mechanism_id": "M-token-bucket", "witness_id": "W-R1-01", "reason": "Fails 5 ms p99 under 8-thread contention." }
  ],
  "retractions": [],
  "collapsed_decisions": [
    { "decision_id": "D-sharding-factor", "outcome": "8-shard striped counter required", "witness_id": "W-R1-01" }
  ],
  "what_was_not_exercised": [
    "NUMA multi-socket hosts (tested on single-socket Linux only)"
  ]
}
```

*(Note: `design-witness/1` uses a strict top-level key allowlist covering the
16 fields above; `tier`, `effective_tier`, `effective_falsification_state`,
`probes[].severity`, and `probes[].mechanism_id` are omitted because they are
uniquely authoritative in `design-ledger/1` and derived deterministically. If a
probe audits an unlisted surface omitted by the author, prefix `assumption_id`
with `"OMITTED-"` and include `"severity"` explicitly. Probe IDs MUST be
globally unique across all rounds `1..N`. Every `probes[].script_path` MUST be a
relative path strictly confined under `eval/suite/` with no `..` traversal or
symlink escape, `baseline_refs` MUST be a non-empty list referencing IDs defined
in `CONTRACT_NORMALIZED.json`, `mode` MUST remain consistent across rounds, and
`negative_control` uses the exact 3-key allowlist `{id, description, passed}`.
`what_was_not_exercised` MUST be a non-empty array of descriptive strings, each
with at least 10 visible non-whitespace characters (after NFC normalization and
stripping closed or unterminated HTML comments, Unicode `Cf`/control/combining
marks/variation selectors, invisible filler/object-replacement codepoints such
as `U+3164`/`U+2800`/`U+115F`/`U+1160`/`U+1D159`/`U+FFFC`, and all Unicode
whitespace) and at least 2 distinct alphanumeric
words. `failure_signature` is canonicalized for Non-Thrash via
Unicode `Cf` stripping, NFKC, case-folding, whitespace/colon-run collapse, and
trailing Unicode punctuation removal; Non-Thrash compares only signatures from
uneliminated mechanisms.)*

Closed enums:
- `mode`: `"pipeline" | "standalone"`
- `isolation_mode`: `"cross_family_fresh" | "same_family_fresh" | "human_brokered_fresh" | "degraded_single_context"`
- `verdict`: `"CONVERGED" | "INLINE_CALIBRATION" | "ROUTE_STAGE1_DELTA" | "ROUTE_STAGE2_REVISION" | "TERMINAL_HALT_ESCALATE"`
  *(In standalone mode, `ROUTE_STAGE1_DELTA` denotes an upstream baseline or
  research gap and `ROUTE_STAGE2_REVISION` denotes an RFC/mechanism revision
  needed.)*
- `halt_reason`: `null` unless `verdict == "TERMINAL_HALT_ESCALATE"`, in which
  case one of `"contract_drift" | "contract_contradiction" |
  "unconfirmed_contract" | "round_cap_reached" | "non_thrash_triggered" |
  "single_context_cap" | "env_blocked" | "budget_cap" | "no_execution_surface"`
- `witness_class`: `"missing_baseline" | "falsified_mechanism" |
  "plumbing_trap" | "threshold_calibration" | "collapsible_decision" |
  "contract_drift" | "blocked_env"`
- `outcome`: `"CONFIRMED" | "FALSIFIED" | "BLOCKED"`
- `evidence_tag`: `"real_measurement" | "replay_simulation" | "bounded_search" |
  "toy_model" | "not_run"`
- `eliminated_mechanisms[]`: array of
  `{"mechanism_id": "<str>", "witness_id": "<str>", "reason": "<str>"}` where
  `mechanism_id` exists in `LEDGER_R<r>.mechanism_ids` and `witness_id`
  references a `probes[]` entry targeting a `blocking`/`substantive` assumption
  on that mechanism with `outcome == "FALSIFIED"`, `negative_control.passed ==
  true`, and an admissible non-toy `evidence_tag`.
- `retractions[]`: array of
  `{"retracted_witness_id": "<str>", "proof_probe_id": "<str>", "reason": "<str>"}`
  where `proof_probe_id` is a `CONFIRMED`, passed-NC, admissible probe targeting
  the retracted witness's `(assumption_id, mechanism_id)` pair (or same
  canonicalized `mechanism_id` / explicit
  `OMITTED-retract-<retracted_witness_id>` harness invalidation probe at equal
  or higher severity; reassigning an `assumption_id` to a different mechanism
  does not satisfy binding).
- `collapsed_decisions[]`: array of objects
  `{"decision_id": "<str>", "outcome": "<str>", "witness_id": "<str>"}` where
  `decision_id` exists in `LEDGER_R<r>.collapsible_decisions` and `witness_id`
  references an admissible non-`BLOCKED` passed-NC probe in `probes[]`.

## 5. Gate Log Schema (`design-gates/1`, `GATES.json` or `STATE.json`)

```json
{
  "schema_version": "design-gates/1",
  "doc_slug": "rate-limiter-wal",
  "design_path": "docs/rfc-042-rate-limiter.md",
  "sealed_contract_hash": "sha256:<64-hex>",
  "isolation_mode": "cross_family_fresh",
  "gates": [
    { "gate": "skip_spot_check", "reviewer": "coordinator", "timestamp_utc": "2026-01-15T18:00:00Z", "live_surfaces_found": false },
    { "gate": "skip_override", "reviewer": "coordinator", "timestamp_utc": "2026-01-15T18:01:00Z", "override_tier": "micro", "reason": "Spec configures SQLite WAL flags." },
    { "gate": "human_contract_confirmation", "after_round": 0, "prior_hash": "sha256:<unconfirmed>", "new_hash": "sha256:<confirmed>", "approved_by": "<human>", "timestamp_utc": "2026-01-15T18:02:00Z", "reason": "Human ratified extracted contract." },
    { "gate": "human_contract_revision", "after_round": 1, "prior_hash": "sha256:<old>", "new_hash": "sha256:<new>", "approved_by": "<human>", "reason": "Clarified p99 tail scope." }
  ]
}
```

Forbidden duplicate keys anywhere (top-level or nested) in `design-gates/1` (and
`pipeline-state/1`): `round`, `rounds_completed`, `tier`, `effective_tier`,
`verdict`, `eliminated_set`, `open_decisions`, `falsification_state`. Every gate
entry must conform to its strict per-gate key allowlist. Never place both
`GATES.json` and `STATE.json` in the same run directory.

## 6. Pure Deterministic State Derivation and Entailment

Given `(contract, ledgers[1..M], witnesses[1..N], gates[])`:
1. **`effective_tier`:** Computed monotonically across all ledgers' full
   runnable sets `R(L)` (with `H = {"network_or_rpc", "concurrency_or_locking",
   "security_boundary"}`), escalated monotonically by any `skip_override` gate
   (`skip -> micro | full`, never downgraded). A `skip_spot_check` with
   `live_surfaces_found: false` is valid ONLY when `effective_tier == "skip"`
   and every non-`"none"` surface in `latest_ledger` carries a non-empty
   per-assumption `skip_justification`. A runnable tier (`micro`/`full`) with
   `N == 0` and no human `skip_falsification_waiver` fails closed in validation.
2. **`effective_eliminated_mechanisms`:** Map `mechanism_id -> set((round,
   witness_id))` across rounds `1..N`, removing only witness entries retracted
   by a later `retractions[]` entry whose `proof_probe_id` is an admissible,
   passed-NC `CONFIRMED` probe directly bound to that retracted witness. A
   mechanism remains eliminated while its active witness set is non-empty.
3. **`remaining_collapsible_decisions`:** `latest_ledger.collapsible_decisions`
   minus all `decision_id`s collapsed across rounds `1..N`.
4. **Convergence entailment (`CONVERGED` and `INLINE_CALIBRATION`):** Both
   verdicts require ALL of:
   - `M == N` (the latest round ledger `latest_ledger` was evaluated by round `N`,
     not a newer unprobed ledger)
   - `contract.contract_source == "human_confirmed"` **at the witness's round**
     (a later `human_contract_confirmation(after_round=K)` cannot retroactively
     validate a `CONVERGED`/`INLINE_CALIBRATION` emitted at round `<= K`), and
     latest witness `contract_hash` equals the current `CONTRACT_NORMALIZED.json`
     hash
   - `witness.isolation_mode != "degraded_single_context"`
   - Zero `blocking` probes with `outcome in {"FALSIFIED", "BLOCKED"}` in round `N`
   - Every runnable `blocking` assumption in `latest_ledger` has a `CONFIRMED`
     probe with `negative_control.passed == true` and admissible `evidence_tag`
     (`real_measurement`, `replay_simulation`, or `bounded_search` ONLY when
     `assumption.finite_domain == true`) — either in round `N` or carried from
     `delta_carried_from_round` on an unchanged mechanism
   - `remaining_collapsible_decisions` is empty and `what_was_not_exercised` is
     a non-empty list of strings with `>= 10` visible non-whitespace characters
     (excluding Unicode `Cf`/control/whitespace) and `>= 2` distinct alphanumeric
     words each
   - `design_sha256` (`sha256:<64-hex>`) matches the current specification file
     on disk strictly at convergence (or via a non-duplicated ordered
     `[inline_calibration] -> [polish_r1] -> [polish_r2]` digest chain; mid-run
     revisions after `ROUTE_STAGE1_DELTA`/`ROUTE_STAGE2_REVISION` do not fail
     this check)
   - `halt_reason is null`
5. **`effective_falsification_state` (strict precedence order):**
   1. `"draft-unprobed"` if a `skip_falsification_waiver` gate exists and `N == 0`
   2. `"in-progress"` if `effective_tier != "skip"` and `N == 0` (validation fails
      closed without a human `skip_falsification_waiver`)
   3. `"not-applicable"` if `effective_tier == "skip"` with a valid
      `skip_spot_check` gate and zero unjustified live surfaces
   4. `"converged-micro"` / `"converged-full"` if `M == N`, latest `verdict in
      {"CONVERGED", "INLINE_CALIBRATION"}`, `remaining_collapsible_decisions` is
      empty, contract hash is current, and all entailment rules pass with zero
      errors
   5. `"blocked"` if latest `halt_reason in {"env_blocked",
      "no_execution_surface", "budget_cap"}`
   6. `"bounded-stop"` for any other `TERMINAL_HALT_ESCALATE` (including
      `single_context_cap`, `unconfirmed_contract`, `round_cap_reached`,
      `non_thrash_triggered`, `contract_drift`, `contract_contradiction`)
   7. `"in-progress"` if latest `verdict in {"ROUTE_STAGE1_DELTA",
      "ROUTE_STAGE2_REVISION"}` or a newer `LEDGER_R<M>` / `human_contract_revision`
      awaits the next round
