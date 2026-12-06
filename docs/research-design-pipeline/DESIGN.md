# Research-design pipeline: design

This package orchestrates an end-to-end, information-isolated multi-stage
pipeline for complex pre-implementation engineering designs: primary baseline
research, architectural specification, execution-backed post-design
falsification, and cold-reader readability polish prior to staged local
delivery. Designs that do not need cross-stage context isolation or post-design
empirical falsification belong directly in `architectural-design`, standalone
falsification of an existing RFC belongs directly in `design-falsification`,
pure empirical investigation without an architecture spec belongs in
`research-wheel` or `reference-research`, pure prose editing belongs in
`clear-writing` / `reader-oriented-explanation`, and production code changes
are strictly outside scope.

`research-design-pipeline` is a standalone root package (`SKILL.md`,
`references/dual-audience-projection.md`,
`references/binding-and-degradation.md`, `templates/PIPELINE.md`, shared policy
module `scripts/_contract_policy.py`, and optional Python 3.8+ standard-library
helper `scripts/pipeline_check.py`) built around four architectural choices:

1. **Paired leaf-orchestrator split (`research-design-pipeline` +
   `design-falsification`) with shared single-source policy:**
   `design-falsification` owns `verification-contracts/2`,
   `scripts/verify_contracts.py`, and `scripts/run_probes.py`, while
   `research-design-pipeline` owns `pipeline-binding/2`, `pipeline-state/2`,
   dual-audience projection, and `scripts/pipeline_check.py`. Both packages
   share a byte-identical `scripts/_contract_policy.py` module for uniform
   9-field `contract_hash`, 9-value `VALID_SURFACES`, two-track
   `standard | rigorous` policy, exhaustive `HUMAN_AUTHORITY_GATES`, and the
   epoch-aware bounded `eval/` guard. Stage 4 post-polish verification runs
   `verify_contracts.py check-run`, `verify_contracts.py check-reconcile`, and
   `pipeline_check.py check-delivery` so delivered documents are
   cryptographically bound to the settled Stage-3 receipt and `stage2_sealed`
   session isolation.
2. **Deferred Layer 0/1 projection and additive dual-audience envelope:**
   During Stage 2 and Stage 3 (`defer_layer1_until_stage4: true`), drafts open
   with `<!-- STAGE2_PRE_PROJECTION -->` and validate under
   `pipeline_check.py check-doc --allow-pre-projection` (re-anchoring
   `l1_end = l0_end`), preventing Layer-1 rework before empirical claims settle.
   Without `--allow-pre-projection` (and unconditionally in `check-delivery`),
   the sentinel fails closed (`pre_projection_draft_not_deliverable`). Stage 4
   projects Layer 0/1 once from settled measurements under `two_pass_fresh`
   (default on both `standard` and `rigorous`, with zero `skip_polish_waiver`
   path; `single_pass_validated` allowed only on explicitly confirmed `standard`
   runs when enabled in `track_profiles_sealed["standard"]`) and embeds the
   claims-only `<!-- design-ledger:v2 ... -->` block in Layer 3.
3. **Single-file strictly declarative caller binding (`pipeline-binding/2`):**
   `PIPELINE.md` carries **strictly declarative metadata with zero executable
   command fields** (verified recursively across every nested dict/list),
   forbids unhashed `default_track`/`default_threat_model`, seals two-track
   `track_profiles` (`standard | rigorous` obeying `TRACK_PROFILE_FLOOR`),
   `rigorous_surface_patterns`, `parallel_probes`, and `shared_ground`, and
   pairs closed allowlists with ReDoS-safe ban patterns and Unicode-normalized
   defense-in-depth prose screening.
4. **Honest cross-host degradation and resumability:**
   Hosts without multi-agent spawning default to `human_brokered_fresh` (one
   stage per session with `stage_handoff` gates), or explicit opt-in
   `degraded_single_context` (hard-capped at 1 Stage-3 round under
   `bounded-stop` with visible caveats). Missing required peers fail closed.

Structural checks and unit tests for `scripts/pipeline_check.py` establish
package layout, link containment, recursive binding allowlist enforcement,
pre-projection boundary re-anchoring, Layer-0/1/3 budgets, GFM anchor
resolution, and delivery-gate digest/session checks; they do not establish
live-host routing accuracy, semantic fidelity of human prose, or comparative
session cost.

The [runtime instructions](../../research-design-pipeline/SKILL.md) govern
execution. See [evidence and limits](../EVIDENCE.md) for the scope of public
validation.
