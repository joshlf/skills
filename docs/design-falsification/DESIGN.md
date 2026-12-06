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
`references/contracts.md`, shared policy module `scripts/_contract_policy.py`,
optional validator `scripts/verify_contracts.py`, and batch probe runner
`scripts/run_probes.py`, all Python 3.8+ stdlib only) built around four
structural choices:

1. **Self-contained clean-break contract ownership (`verification-contracts/2`):**
   `design-falsification` owns `design-contract/2` (closed 11-key contract with
   uniform 9-field SHA-256 hashing, two-track `standard | rigorous` policy,
   closed `threat_model`, and sealed `track_profiles_sealed`), `design-ledger/2`
   (claims-only per-epoch/per-round ledgers with a 9-value precedence-governed
   `VALID_SURFACES` enum, conditional `non_h_surface_justification`, and
   `open_human_decisions` separated from `collapsible_decisions`),
   `design-witness/2` (narrow `style_or_formatting` nit quarantine,
   `shared_ground_refs` `STALE_ADVISORY` blocking guard, Global Hard Cap `<= 3`,
   and 4-clause `override_route`), `design-gates/2` (exhaustive 6-gate
   `HUMAN_AUTHORITY_GATES`, recorded `human_track_confirmation` below
   `rigorous`, `contract_epoch`, and replay-bound `pipeline_resume` /
   `skip_falsification_waiver`), and `probe-manifest/1`.
2. **Single-authority immutable round artifacts & epoch-aware `eval/` guard:**
   Contract obligations live in `CONTRACT_NORMALIZED.json`, author claims in
   canonical `eval/LEDGER_R<r>.json` (or `LEDGER_E<e>_R<r>.json` for epoch
   `e >= 2`; embedded in dual-audience RFC Layer 3 as
   `<!-- design-ledger:v2 ... -->` and verified mechanically via
   `check-reconcile`), evaluator receipts in `eval/EVAL_WITNESS_*.json`, and
   append-only gate logs in `GATES.json` (or `STATE.json` in pipeline mode).
   The bounded `eval/` guard (`max_depth <= 4`) rejects rogue/disguised witness
   or ledger artifacts and non-canonical `>= 1 MB` JSON files fail-closed
   (`OVERSIZED_EVAL_JSON_FORBIDDEN`).
3. **Batch-manifest probe execution (`scripts/run_probes.py`):**
   Independent probes and paired negative controls are declared in
   `eval/suite/manifest.json` (`probe-manifest/1`) with `io_class`
   (`pure_local`, `shared_cli_readonly <= 3`, `heavy_build`), DAG cycle checks,
   path-traversal and symlink confinement, host-load throttling, optional
   host-global flock slots, and isolated per-probe temporary directories.
4. **Optional deterministic stdlib validation with clean fallback:**
   `scripts/verify_contracts.py` exposes `hash-contract`, `triage`, `check-run`,
   `check-resume`, and `check-reconcile` using only the Python 3.8+ standard
   library. If Python is unavailable or scripts are omitted, the skill degrades
   cleanly to instruction-level checks and discloses
   `mechanical_validation: "not_run"`.

Structural checks and unit tests for `scripts/verify_contracts.py` and
`scripts/run_probes.py` verify package layout, link containment, schema
validation, hash determinism, fixed-point entailment, epoch guards, and
parallel-vs-sequential probe parity; they do not establish live-host discovery
accuracy, model adherence to non-vacuity rules, or comparative
cost-effectiveness across hosts.

The [runtime instructions](../../design-falsification/SKILL.md) govern
execution. See [evidence and limits](../EVIDENCE.md) for the scope of public
validation.
