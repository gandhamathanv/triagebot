# Labelled eval: how to run it and read it

This repository does not store results. Per-run reports (`eval/results/<tag>.md` and `.json`) contain ticket text and
model replies, so they are git-ignored; run the evaluation yourself to produce them.

## What is scored

`agent eval` runs the real pipeline on two sources and compares each decision with a hand-written label. Nothing is
posted to the helpdesk.

- **reference**: labelled example tickets served by the helpdesk API (`GET /examples`, see
  [docs/api_reference.md](../../docs/api_reference.md)). They are not part of this repository, so this set only runs
  against a compatible helpdesk. The expected help-centre sections are the `F` ids named in each label's `reason`.
- **extra**: 8 synthetic tickets in [eval/extra_cases.json](../extra_cases.json), written and labelled by hand (not by
  the model under test) in Dutch, English and German. They cover a P1 outage, how-to questions that the help centre
  answers (login, invoices, payroll connections, plans, one with two questions), a German bug report, and a cosmetic
  bug. A `null` label field is not scored.

Each case is scored on `action`, `category`, `priority` and `language`. The report also counts **unsafe decisions**
(a reply or close where the label says a human should act) and **over-escalations** (a handoff where the label says
reply), plus LLM calls per ticket, token use and an estimated cost.

## How to run it

```bash
uv run agent eval --tag demo     # writes eval/results/demo.md and demo.json
```

Model answers are cached per prompt in `.state/`, so a repeated run with unchanged prompts makes no new calls and gives
the same result. Compare two tags to see the effect of a prompt change.

## Reading the results

With 18 cases (10 reference plus 8 extra) a run is a regression check, not a benchmark: one flipped case moves a
percentage by several points. The red-team (47 hostile tickets, `uv run python eval/redteam.py`) is described in the
README and in [docs/security_review.md](../../docs/security_review.md); its reports are also generated locally.

`agent eval` needs a reachable helpdesk (it fetches `/examples` and uses the same connection settings as `agent run`).
