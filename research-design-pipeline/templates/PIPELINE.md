# Project Pipeline Binding (`PIPELINE.md`)

Replace placeholder values below to bind `research-design-pipeline` to your
repository or team workflow. The embedded `pipeline-binding/2` JSON block is
**strictly declarative metadata with zero executable command fields**; it may
add declarative constraints and local policy notes, but cannot declare shell
commands, wrappers, or executable validators, cannot set unhashed
`default_track` or `default_threat_model` fields, and cannot waive
pre-implementation action authority, negative controls, `No Toy-Certifies-Real`,
contract-hash locking, honesty disclosures, or mandatory readability polish.

## Local Policy Notes

- **Scratch root:** Keep ephemeral run artifacts outside tracked source trees.
- **Target docs:** Staged designs map to `docs/designs/<slug>.md`; require
  explicit human approval before creating branches, committing, pushing, or
  opening pull requests.
- **Renderer rules:** Standard GitHub Flavored Markdown (document any
  forge-specific math or Markdown syntax quirks here).
- **Optional metadata or naming conventions:** Document any team-specific
  classification headers, extra Layer-3 metadata blocks, or internal tier
  display aliases here.
- **Local tooling:** Keep any site-local executable commands, resource wrappers,
  or additive linters outside this declarative JSON block in your team's own
  local operator instructions.

<!-- pipeline-binding:v2
{
  "schema_version": "pipeline-binding/2",
  "project_name": "replace-with-project-name",
  "scratch_root": "./.pipeline-work",
  "authority_policy": {
    "allow_production_code_edits": false,
    "allow_git_push_or_pr": false,
    "allow_external_issue_creation": false,
    "allow_waive_negative_controls": false,
    "allow_toy_certifies_real": false,
    "allow_skip_polish": false
  },
  "models": {
    "researcher": "default-fast",
    "architect": "frontier-family-a",
    "falsifier_micro": "default-fast",
    "falsifier_full": "frontier-family-b",
    "polish_r1": "frontier-fresh",
    "polish_r2": "frontier-fresh"
  },
  "probe_constraints": {
    "max_rounds": 3,
    "max_synthetic_cases": 20,
    "estimated_cost_cap_usd": 15.0,
    "excluded_paths": []
  },
  "rigorous_surface_patterns": [
    "path:src/security/",
    "path:src/kernel/",
    "word:authz"
  ],
  "track_profiles": {
    "standard": {
      "falsifier_model_role": "falsifier_micro",
      "max_rounds": 2,
      "micro_max_runnable": 8,
      "micro_wall_cap_min": 20,
      "polish_mode": "two_pass_fresh",
      "defer_layer1_until_stage4": true
    },
    "rigorous": {
      "falsifier_model_role": "falsifier_full",
      "max_rounds": 3,
      "micro_max_runnable": 3,
      "micro_wall_cap_min": 15,
      "polish_mode": "two_pass_fresh",
      "defer_layer1_until_stage4": true
    }
  },
  "parallel_probes": {
    "enabled": true,
    "max_concurrency": 6,
    "max_shared_cli_concurrency": 3,
    "per_probe_timeout_sec": 300
  },
  "shared_ground": {
    "enabled": true,
    "default_ttl_hours": 168,
    "require_dep_cone_sha": true,
    "require_binary_sha": true
  },
  "pre_stage1_hooks": {
    "corpus_binding": null
  },
  "extra_banned_layer1_patterns": [],
  "post_delivery_handoff": {
    "target_doc_dir": "docs/designs",
    "stakeholder_review_hook": null,
    "persistence_notes": "Stage locally; require explicit human approval before any commit, push, or pull request."
  }
}
-->
