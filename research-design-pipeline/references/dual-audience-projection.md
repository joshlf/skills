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
  embedded `<!-- design-ledger:v1 ... -->` comment (their ledger lives strictly
  in `<run-dir>/eval/LEDGER_R<r>.json`). Validate with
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
| **Layer 3 — Complete Reference** | Everything below top-level thematic break (`## 2.`+ and Appendices). | Wraps `architectural-design` Stage 5 **Partitions 1, 2, and 3 losslessly**, plus optional named walkthrough Appendices (`## Appendix: Walkthrough: <Topic>`), optional `## Glossary`, `<!-- design-ledger:v1 ... -->`, and any binding-declared metadata blocks. |

*(Stage 2 may defer authoring Layer 0 and Layer 1 until Stage 3 settles, or mark
initial Layer 0/1 provisional, to avoid throwing away executive prose across
multi-round empirical revisions.)*

## 2. Layer-1 Human Guide Craft Rules

1. **Top-down architectural scope grounding:** Establish *where* in the
   end-to-end system the proposal operates versus surrounding out-of-scope
   components *before* presenting motivation, metrics, or mechanisms.
2. **Locus-pinned metrics and nouns:** Pin every measurement, cost, and
   overloaded noun (such as "build time", "memory overhead", "in CI", or
   "tests") to its exact system owner and runtime locus (for example, maintainer
   CI vs. distributed artifacts vs. consumer runtime). Never open with
   unattributed numbers.
3. **Principled system-scope diagrams (strictly optional):** Include a compact
   diagram (`<= 12` nodes, single `LR` or `TD` axis, `<= 5`-word labels,
   active-verb edges) ONLY when visual topology materially cuts cognitive load
   (such as `>= 3` interacting components or trust boundaries). Prefer a
   **system-scope diagram** contrasting in-scope vs. out-of-scope components
   over an internal-only box graph. Apply the **deletion test**: *"Does deleting
   this diagram make the section harder to understand? If not, delete it."*
4. **Grounded narrative worked examples (inline vs. Appendix):** Walk
   step-by-step in narrative prose (`starting artifact -> action -> exact
   behavior or failure -> why -> concrete takeaway`) rather than compressed
   metric recaps. Keep a brief narrative inline in Layer 1 (within the `350–650`
   word budget) when it directly drives the top-level conclusion; place longer
   or supporting walkthroughs in a dedicated named Layer-3 Appendix
   (`## Appendix: Walkthrough: <Topic>`) linked directly from Layer 1 and
   Layer 3 (`[Walkthrough: ...](#appendix-walkthrough-...)`).
5. **Scannability and zero unexplained shorthand:** Use short bullets (`<= 45`
   words), zero multi-row tables in Layer 1, plain-English decision previews,
   and spell out internal clause/decision codes in plain English rather than
   relying on opaque prefixes (projects with custom internal shorthand series
   may configure regex bans via `pipeline-binding/1`
   `extra_banned_layer1_patterns` or `pipeline_check.py --ban-pattern`).

## 3. Fidelity Contract (`F1`–`F4`) and Reverse-Direction Check

Layer 1 may omit exhaustive inventories, schemas, and edge cases only when all
four fidelity invariants hold:

- **`F1` (Modality Preservation):** Layer 1 preserves exact normative strength
  (`MUST`, `MUST NOT`, `SHOULD`) and never softens a primary catch, blocker, or
  `bounded-stop` caveat into optimistic prose.
- **`F2` (Locus and Quantitative Attribution):** Every measurement, threshold,
  and evidence tag (`real_measurement`, `replay_simulation`, `bounded_search`,
  `toy_model`) in Layer 1 matches Layer 3 verbatim with its system locus.
- **`F3` (Verified Anchor Grounding):** Every simplified claim or decision
  preview in Layer 1 links via a verified same-file GitHub Flavored Markdown
  `#section-anchor` to its normative Layer-3 specification.
- **`F4` (Reverse-Direction Completeness):** Scanning **Layer 3 -> Layer 1**
  confirms that zero `blocking` contract constraints, primary failure modes,
  material `what_was_not_exercised` exclusions, or uncollapsed human decisions
  were silently dropped from Layer 1's overview or catch callout.

## 4. Two-Round Fresh-Context Polish Execution Order

1. **Polish Round 1 (Fresh context != Stage 2 author; composes `clear-writing`
   and `reader-oriented-explanation` when installed):** Synthesize or refine
   Layer 0/1, verify top-down scope grounding, diagram deletion test,
   locus-pinned metrics, narrative worked examples, and jargon/glossary links.
   Never alter `CONTRACT_NORMALIZED.json` or weaken any Layer-3 commitment.
   Append `polish_r1` (`session_id`, `prior_design_sha256`, `design_sha256`,
   `timestamp_utc`) to `STATE.json.gates[]`.
2. **Polish Round 2 (Fresh cold-reader context != Round 1):** Re-read cold as an
   engineer unfamiliar with the drafting history. Tighten concision and
   trade-off framing, run the full **Reverse-Direction Fidelity Check
   (`F1`–`F4`)**, re-verify unchanged `contract_hash`, run `pipeline_check.py
   check-doc` (plus any site-local additive linters configured outside public
   `PIPELINE.md`), then append
   `polish_r2` (`session_id`, `prior_design_sha256`, `design_sha256`,
   `timestamp_utc`) to `STATE.json.gates[]`, and finally run `pipeline_check.py
   check-delivery` to confirm gate ordering, distinct sessions, and final digest
   match.
   *(Under explicit `degraded_single_context`, both rounds run in-session with
   `single_context: true` stamped on `polish_r1`/`polish_r2` and a visible
   Layer-0 caveat.)*
