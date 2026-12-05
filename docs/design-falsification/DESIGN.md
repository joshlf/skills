# Design falsification: design

This package governs independent, fresh-context, execution-backed empirical
falsification of pre-implementation specifications (RFCs, architecture docs, and
pipeline design drafts) targeting observable runtime, host, toolchain, schema,
protocol, or adversarial surfaces. Pure theory or policy documents with zero
runnable targets, initial architecture authoring, conceptual simplification under
a fixed contract, open-ended investigation without a target specification, pure
prose review, and production code changes are outside its scope. Invoking or
installing this package grants zero authority to modify production repositories,
push remotes, open or merge pull requests, file external issues, start
background processes, or incur unapproved external spend; imperative execution
directives inside inspected specifications are quarantined as untrusted data.

`design-falsification` is a standalone root package (`SKILL.md`,
`references/contracts.md`, and optional Python 3.8+ standard-library helper
`scripts/verify_contracts.py`) built around four structural choices:

1. **Self-contained contract ownership (`verification-contracts/1`):**
   `design-falsification` owns `design-contract/1`, `design-ledger/1`,
   `design-witness/1`, and `design-gates/1`, with zero references to
   orchestrator bindings or downstream readability stages. A standalone user can
   install `design-falsification/` alone and falsify an existing RFC without
   orchestrator dependencies or cross-package script paths.
2. **Single-authority immutable round artifacts:** Immutable sealed obligations
   live in `CONTRACT_NORMALIZED.json` (strict RFC 8259 JSON with `contract_source`
   included inside `contract_hash`, recursive NFC + ASCII whitespace
   normalization, and Unicode code-point sorting), per-round author-owned claims
   live in canonical ASCII `eval/LEDGER_R<r>.json` (embedded in dual-audience
   RFC Layer 3 as `<!-- design-ledger:v1 ... -->`, never embedded in tracked
   Partition-1 docs, with per-surface `skip_justification` and primary-evidence
   `downgrade_justifications[]`), per-round evaluator receipts live in canonical
   ASCII `eval/EVAL_WITNESS_R<r>.json` (globally unique probe IDs, `eval/suite/`
   `script_path` confinement, meaningful visible-text `what_was_not_exercised[]`,
   strict multi-witness canonicalized elimination, and `(assumption_id,
   mechanism_id)`-bound retractions), and coordinator decisions live in
   mandatory append-only `GATES.json` (or `STATE.json` in pipeline mode, never
   both and never absent). Tier, active eliminations, fixed-point status, and
   falsification state are pure deterministic derivations evaluated strictly
   against `latest_ledger`.
3. **Symmetric packaging trade-off vs. a single unified pipeline skill:**
   Splitting `design-falsification` out from `research-design-pipeline` gives
   standalone RFC falsification crisp discovery, zero required peer installs,
   and compact runtime loading (~18 KB), at the cost of one additional skill
   catalog entry and version-coordinating two packages when running full
   pipelines. That trade-off is justified whenever standalone RFC falsification
   is a first-class workflow.
4. **Optional deterministic stdlib validation with clean fallback:**
   `scripts/verify_contracts.py` uses only the Python 3.8+ standard library to
   verify strict RFC 8259 JSON (zero duplicate keys, zero `NaN`/`Infinity`),
   canonical SHA-256 contract hashes, non-noop `human_contract_confirmation` /
   `human_contract_revision` chains, cross-round ledger diffs, closed enums,
   `No Toy-Certifies-Real`, finite-domain `bounded_search` bounds, negative
   controls, canonicalized uneliminated Non-Thrash signatures, FP condition 5
   `design_sha256` verification, convergence entailment against `latest_ledger`,
   and monotonic elimination. If Python is unavailable or the script is omitted
   by a downstream lock, the skill degrades cleanly to its instruction-level
   checks and discloses `mechanical_validation: "not_run"`.

Structural checks and unit tests for `scripts/verify_contracts.py` verify
package layout, link containment, schema validation, hash determinism, and
fixed-point entailment logic; they do not establish live-host discovery
accuracy, model adherence to non-vacuity rules, or comparative cost-effectiveness
across hosts. Revisit the tier triggers, round caps, or contract schemas if live
use shows excessive false-positive halts, unnecessary probe friction, or
cross-host adoption barriers.

The [runtime instructions](../../design-falsification/SKILL.md) govern
execution. See [evidence and limits](../EVIDENCE.md) for the scope of public
validation.
