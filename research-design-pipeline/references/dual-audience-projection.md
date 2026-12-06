# Dual-Audience Projection and Readability Polish

This reference defines the additive reader envelope layered over
`architectural-design` Stage 5 inside a single canonical Markdown document
without modifying `architectural-design` or duplicating its Stage-5 purity
rules.

## 1. Orthogonal Mapping onto `architectural-design` Stage 5

`architectural-design` Stage 5 defines semantic partitions:
- **Tracked repository doc:** Partition 1 only (timeless spec), with rationale
  and calibration routed to a separate companion handoff. Eligible ONLY under
  settled `local convergence` (zero waivers, zero `degraded_single_context`,
  zero `TERMINAL_HALT_ESCALATE`). Partition-1-only tracked docs MUST NOT carry
  a Layer-1/Layer-3 thematic break envelope, Partition-2/3 headings, or an
  embedded `<!-- design-ledger:v2 ... -->` comment (their ledger lives strictly
  in `<run-dir>/eval/LEDGER_*.json`). Validate with
  `pipeline_check.py check-doc --tracked-doc`.
- **Standalone RFC:** Partition 1 (timeless spec), Partition 2 (decision
  rationale and eliminated alternatives), and Partition 3 (open human decisions
  and epistemic calibration).

When producing a **dual-audience Standalone RFC** in `research-design-pipeline`,
wrap Partitions 1–3 with a non-normative reader envelope separated by a
top-level horizontal rule (`---` outside any fenced code block):

| Component | Placement & Budget | Relationship to `architectural-design` Stage 5 |
| :--- | :--- | :--- |
| **Layer 0 — Orientation Strip** | Pre-first-H2 (`<= 4` visible lines, `<= 60` words, excluding HTML comments and at most one `<= 4`-line `[!CAUTION]` blockquote banner): Plain-English H1 title, optional 1-line authorship/classification line, and 1-line `Status \| Falsification \| Read Time` strip. | Moves baselines, epistemic legends, and link walls out of the header down into Layer 3 so human readers orient immediately. |
| **Layer 1 — Human Guide** | `## 1. Overview` before top-level thematic break (`---`, `***`, or `___`; `350–650` words target; warn `> 750` or `< 150`; hard fail `> 950` or `== 0`, counting non-diagram fenced code text toward the word budget). | Strictly **non-normative executive projection** of Partitions 1–3 governed by Fidelity Contract `F1`–`F4`. Introduces zero new normative commitments. |
| **Progressive-Disclosure Rules (Layer 2)** | Cross-cutting formatting discipline: at most `1` top-level GitHub alert (`> [!IMPORTANT]` or `[!NOTE]`, case-insensitive) in Layer 1 for the primary catch; zero `<details>` in Layer 1; `<details>` allowed in Layer 3 ONLY for high-volume secondary inventories (`>= 15`-row tables, raw hashes, round logs). | Never hides any H1–H3 Markdown (`#`–`###`) or HTML (`<h1>`–`<h3>`) section heading — including core interfaces (Partition 1), open human decisions (Partition 3), or primary narrative walkthrough Appendices (`## Appendix: Walkthrough: ...`) — inside `<details>`. |
| **Layer 3 — Complete Reference** | Everything below top-level thematic break (`## 2.`+ and Appendices). | Wraps `architectural-design` Stage 5 **Partitions 1, 2, and 3 losslessly**, plus optional named walkthrough Appendices (`## Appendix: Walkthrough: <Topic>`), optional `## Glossary`, `<!-- design-ledger:v2 ... -->`, and any binding-declared metadata blocks. |

### Deferred Layer 0/1 Pre-Projection Drafts (`--allow-pre-projection`)

During Stage-2 authoring and Stage-3 revision rounds (`defer_layer1_until_stage4:
true`, default on both `standard` and `rigorous`), omit Layer-1 overview prose
and Mermaid diagrams to prevent throwing away executive prose before empirical
claims settle. Start the Stage-2 draft with the header-complete sentinel stub:

```markdown
<!-- STAGE2_PRE_PROJECTION -->

# <Plain-English Title>

**Status:** Stage-2 Pre-Projection Technical Reference (Layer 1 deferred until Stage 4)

---

## 2. ...
```

- Validate Stage-2 drafts with `pipeline_check.py check-doc <doc>
  --allow-pre-projection` (re-anchoring `l1_end = l0_end`, suppressing Layer-1
  budget/alert/table/ban checks while strictly enforcing UTF-8, HTML comment
  integrity, GFM `#anchor` resolution, and Layer-3 `<details>` heading guards).
- Without `--allow-pre-projection` (and unconditionally in `check-delivery`),
  `<!-- STAGE2_PRE_PROJECTION -->` fails closed with
  `pre_projection_draft_not_deliverable`. Stage 4 removes the sentinel and
  projects Layer 0/1 once from final settled measurements.

## 2. Layer-1 Human Guide Craft Rules

1. **Top-down architectural scope grounding:** Establish *where* in the
   end-to-end system the proposal operates versus surrounding out-of-scope
   components *before* presenting motivation, metrics, or mechanisms.
2. **Locus-pinned metrics and nouns:** Pin every measurement, cost, and
   overloaded noun to its exact system owner and runtime locus. Never open with
   unattributed numbers.
3. **Principled system-scope diagrams (strictly optional):** Include a compact
   diagram (`<= 12` nodes, single `LR` or `TD` axis, `<= 5`-word labels,
   active-verb edges) ONLY when visual topology materially cuts cognitive load.
   Apply the **deletion test**: *"Does deleting this diagram make the section
   harder to understand? If not, delete it."*
4. **Grounded narrative worked examples (inline vs. Appendix):** Walk
   step-by-step in narrative prose (`starting artifact -> action -> exact
   behavior or failure -> why -> concrete takeaway`). Keep brief narratives
   inline in Layer 1; place longer walkthroughs in a dedicated named Layer-3
   Appendix (`## Appendix: Walkthrough: <Topic>`) linked directly from Layer 1.
5. **Scannability and zero unexplained shorthand:** Use short bullets (`<= 45`
   words), zero multi-row tables in Layer 1, plain-English decision previews,
   and spell out internal codes in plain English (projects may configure custom
   bans via `pipeline-binding/2` `extra_banned_layer1_patterns` or
   `--ban-pattern`).

## 3. Fidelity Contract (`F1`–`F4`) and Reverse-Direction Check

Layer 1 may omit exhaustive inventories, schemas, and edge cases only when all
four fidelity invariants hold:

- **`F1` (Modality Preservation):** Preserve exact normative strength (`MUST`,
  `MUST NOT`, `SHOULD`) and never soften a primary catch, blocker, or
  `bounded-stop` caveat.
- **`F2` (Locus and Quantitative Attribution):** Every measurement, threshold,
  and evidence tag (`real_measurement`, `replay_simulation`, `bounded_search`,
  `toy_model`) in Layer 1 matches Layer 3 verbatim with its system locus.
- **`F3` (Verified Anchor Grounding):** Every simplified claim or decision
  preview in Layer 1 links via a verified same-file GFM `#section-anchor` to
  its normative Layer-3 specification.
- **`F4` (Reverse-Direction Completeness):** Scanning **Layer 3 -> Layer 1**
  confirms zero `blocking` contract constraints, primary failure modes,
  material `what_was_not_exercised` exclusions, or uncollapsed human decisions
  were silently dropped.

## 4. Readability Polish Execution Order

- **Default (`two_pass_fresh`, mandatory on `rigorous` and default on
  `standard`):**
  1. **Polish Round 1 (`session_id != stage2_sealed.session_id`; composes
     `clear-writing` and `reader-oriented-explanation` when installed):**
     Remove `<!-- STAGE2_PRE_PROJECTION -->`, synthesize Layer 0/1 from settled
     Stage-3 measurements, verify locus-pinning, deletion test, and narrative
     walkthroughs without altering `CONTRACT_NORMALIZED.json` or weakening
     Layer 3. Append `polish_r1` (`session_id`, `prior_design_sha256`,
     `design_sha256`, `timestamp_utc`) to `STATE.json.gates[]`. On multi-agent
     hosts, Round 1 may immediately launch a fresh isolated Round-2 session to
     eliminate coordinator turnaround latency.
  2. **Polish Round 2 (fresh cold-reader context distinct from both
     `stage2_sealed` and `polish_r1`):** Re-read cold, tighten concision, run
     Reverse-Direction Fidelity Check `F1`–`F4`, verify unchanged
     `contract_hash`, run `pipeline_check.py check-doc` (without
     `--allow-pre-projection`), append `polish_r2`, and run
     `verify_contracts.py check-reconcile` plus `pipeline_check.py
     check-delivery`.
- **Optional `single_pass_validated` (permitted ONLY on explicitly confirmed
  `standard` runs when `track_profiles_sealed["standard"].polish_mode ==
  "single_pass_validated"`):** Execute one fresh polish pass (`session_id !=
  stage2_sealed.session_id`), run `pipeline_check.py check-doc`, append
  `polish_r1`, and run `verify_contracts.py check-reconcile` plus
  `pipeline_check.py check-delivery`.
  *(Under explicit `degraded_single_context`, polish runs in-session with
  `single_context: true` stamped on polish gates and a visible Layer-0 caveat.)*
