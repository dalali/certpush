---
name: certpush-review-triage
description: Triage certpush comprehensive review findings, split provider-specific work into native GitHub sub-issues, reconcile verified completion, and report scheduled shift progress. Use when creating or advancing the review queue, not for unrelated feature work.
---

# Certpush review triage

Read the working agreement in `sub-agent.md` and use the current review
tracker and the review's source findings. Preserve their established
severity order: blocking, high, medium, minor, nit.

## Create or refine the queue

1. Deduplicate source aliases and overlapping findings by canonical root
   cause. Keep one canonical parent issue per finding group. Search the
   existing issues and native child lists before creating anything so work
   is not duplicated.
2. If the finding requires separate implementation or validation for
   different providers, presets or provider-specific validation jobs, add a
   native GitHub sub-issue for each independently actionable scope. Inherit
   the parent's severity label and make each child's acceptance criteria
   independently verifiable. Keep a single-provider issue standalone.
3. A shared helper fix is one task, not one task per caller; create separate
   children only for distinct provider implementations or independently
   required validation. Record the affected callers in the shared task.
4. Include the complete scope of the source finding. Keep the public issue
   text free of secrets, personal information, vendor material and sensitive
   security details; follow the repository's approved reporting route for
   those details.

## Reconcile and advance

- Work on eligible tasks in severity order, keeping blocking work first and
  respecting existing assignments and in-flight pull requests. Document and
  skip evidence-deferred work rather than making unsupported assumptions.
- Link the specific implementing pull requests and relevant CI evidence to
  the child issue. A child is complete only when its entire scoped finding
  is independently reviewed, the required checks pass, and the result is
  verified on `main`. A partial fix or evidence-deferred scope stays open.
- Close the canonical parent and update the master finding-group tracker
  only when all children have been completed or explicitly dispositioned
  with verified evidence. An unresolved dependency or deferred validation
  does not count as completion. Reconcile standalone issues by the same
  evidence standard.
- Work that requires workflow changes, live testing, or merge authorization
  must still follow the existing approval and review rules in `sub-agent.md`.
  Creating or labeling an issue does not grant those permissions.

## Report progress

For every scheduled shift, read the current native sub-issue states. Report
exact closed/total child counts for the relevant parent groups, newly
completed scopes and what remains blocked or open. Separately report the
canonical finding-group totals by severity from the master tracker. Children
are subdivisions, not additional canonical findings; never inflate the
original group denominator or equate merged PR count with completed tasks.
