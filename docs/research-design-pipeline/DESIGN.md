# Research-design pipeline: design

This package orchestrates an end-to-end, information-isolated multi-stage
pipeline for complex pre-implementation engineering designs: primary baseline
research, architectural specification, execution-backed post-design
falsification, and two-round cold-reader readability polish prior to staged
local delivery. Designs that do not need cross-stage context isolation or
post-design empirical falsification belong directly in `architectural-design`,
standalone falsification of an existing RFC belongs directly in
`design-falsification`, pure empirical investigation without an architecture
spec belongs in `research-wheel` or `reference-research`, pure prose editing
belongs in `clear-writing` / `reader-oriented-explanation`, and production code
changes are strictly outside scope.

`research-design-pipeline` is a standalone root package (`SKILL.md`,
`references/dual-audience-projection.md`,
`references/binding-and-degradation.md`, `templates/PIPELINE.md`, and optional
Python 3.8+ standard-library helper `scripts/pipeline_check.py`) built around
four architectural choices:

1. **Paired leaf-orchestrator split (`research-design-pipeline` +
   `design-falsification`) with cryptographically bound delivery:** Mirroring
   `swarm-model-refinement` and `model-refinement`, `design-falsification` owns
   `verification-contracts/1` and `scripts/verify_contracts.py` with zero
   pipeline dependencies, while `research-design-pipeline` owns
   `pipeline-binding/1`, `pipeline-state/1`, dual-audience projection, and
   `scripts/pipeline_check.py`. Because `design-falsification` is a required
   peer, Stage 4 post-polish verification runs `verify_contracts.py check-run`
   and `pipeline_check.py check-delivery` (which directly invokes
   `verify_contracts.py` when present and also performs self-contained Stage-3
   contract, ledger, witness, and digest-chain verification) so delivered
   documents are cryptographically bound to the Stage-3 settled receipt.
   Compared to a single unified skill, this split improves standalone RFC
   falsification discovery and keeps both `SKILL.md` files compact (~16–18 KB),
   at the cost of one extra skill catalog entry and coordinating two packages on
   full-pipeline installs.
2. **Additive dual-audience envelope without editing `architectural-design`:**
   `references/dual-audience-projection.md` wraps a non-normative Layer 0/1
   Human Guide (`350–650` words) and cross-cutting progressive-disclosure rules
   around `architectural-design` Stage 5's intact Partitions 1–3 (embedding the
   ledger in Layer 3 as `<!-- design-ledger:v1 ... -->`), enforced by Fidelity
   Contract `F1`–`F4` and a two-round fresh-context Reverse-Direction Fidelity
   Check. Partition-1-only tracked repository docs remain supported via
   `pipeline_check.py check-doc --tracked-doc` strictly on converged runs
   without waivers, degradation, or embedded ledger blocks.
3. **Single-file strictly declarative caller binding (`PIPELINE.md`):** Org- and
   host-specific model mappings, scratch roots, probe bounds, corpus bindings,
   custom Layer-1 shorthand patterns, and downstream handoff notes move out of
   the public runtime into one optional `PIPELINE.md` file whose
   `pipeline-binding/1` JSON block carries **strictly declarative metadata with
   zero executable command fields** (site-local executable commands, resource
   wrappers, and additive linters remain outside public `PIPELINE.md` JSON in
   site-local team instructions). `scripts/pipeline_check.py check-binding`
   enforces strict RFC 8259 JSON (zero duplicate keys, zero
   `NaN`/`Infinity`/`1e400`), single-block-anywhere uniqueness (rejecting
   fenced, indented, entity-escaped, and zero-width shadow blocks), a closed
   top-level and nested key allowlist that fails closed on any unknown or
   executable command field, typed `authority_policy` boolean locks,
   ReDoS/empty-match guards on custom ban patterns, and targeted
   Unicode-normalized defense-in-depth prose screening. Because arbitrary
   natural-language prose cannot be statically proved benign, prose screening is
   defense in depth rather than a semantically complete firewall, and agents
   never auto-execute commands from cloned repository bindings.
4. **Honest cross-host degradation and resumability:** Hosts without multi-agent
   spawning default to `human_brokered_fresh` (one stage per session with
   `stage_handoff` resume gates in `STATE.json`), or explicit opt-in
   `degraded_single_context` (hard-capped at 1 Stage-3 round under
   `bounded-stop` with visible caveats). Missing required peers fail closed
   rather than fabricating peer protocols from memory.

Structural checks and unit tests for `scripts/pipeline_check.py` establish
package layout, link containment, binding allowlist enforcement, Layer-0/1/3
structural budgets, GFM anchor resolution, and delivery-gate digest/order
checks; they do not establish live-host routing accuracy, semantic fidelity of
human prose, organizational confidentiality/hygiene, model adherence, or
comparative session cost. Revisit the stage gates, binding schema, or peer split
if live use shows excessive handoff overhead, frequent host friction, or
unnecessary polish/validation burden.

The [runtime instructions](../../research-design-pipeline/SKILL.md) govern
execution. See [evidence and limits](../EVIDENCE.md) for the scope of public
validation.
