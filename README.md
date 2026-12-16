# TriageBot

**An AI customer-support ticket triage agent.** For every open ticket in a helpdesk it makes exactly one decision:

- **reply** in the customer's language (Dutch, English or German), grounded only in a help-centre FAQ,
- **handoff** to a human, with an English note that says what the support agent needs to know, or
- **close** the ticket (spam, empty).

It ships with an evaluation harness (labelled eval + a 47-case adversarial red-team), crash-safe delivery (a customer
never gets two answers), and a security review. Python 3.11+, managed with [uv](https://docs.astral.sh/uv/), Google
Gemini (`gemini-3.5-flash-lite`) as the model.

The bundled help centre ([docs/faq.md](docs/faq.md)) describes **Shiftly**, a fictional shift-planning app. The name is
configurable (`COMPANY_NAME`) and all data in this repository is synthetic.

## How a decision is made

The model *describes* a ticket; code *decides* what happens. The model has no tools and returns schema-checked JSON,
so a successful prompt injection can at most change a JSON field, not trigger an action.

```mermaid
flowchart TD
    T[Ticket] --> P["Pre-checks (code)<br/>redact card/IBAN, detect empty, length cap,<br/>injection patterns, language, rule keywords"]
    P -->|empty| C1[close]
    P --> TR["Triage (LLM, JSON schema)<br/>language, category, priority, spam?,<br/>questions + FAQ ids, rule triggers"]
    TR --> R{"Policy (code)"}
    R -->|confident spam| C2[close]
    R -->|"always-human rule, P1, FAQ does not fully<br/>answer it, or confidence below 0.75"| H[handoff with English note]
    R -->|FAQ fully answers it| D["Draft reply (LLM)<br/>in the customer's language"]
    D --> V["Verify (LLM back-translation)<br/>unsupported claims, promises"]
    V --> K["Reply checks (code)<br/>language, FAQ menu paths/URLs/prices verbatim,<br/>leftover English words, foreign links,<br/>commitments, payment numbers"]
    K -->|all pass| S[reply]
    K -->|any failure| H
```

Design choices:

1. **Unsure means human.** Anything the FAQ does not fully answer, anything touching refunds, cancellations/contract
   changes, personal-data requests (GDPR), security incidents, legal threats or churn threats, P1 tickets, and any
   confidence below 0.75 goes to a person. Closing a real customer's ticket needs higher confidence (0.80).
2. **Work in the customer's language, verify in English.** There is no translate-first step (one call fewer, nuance
   kept). A separate verifier call back-translates each draft to English and lists unsupported claims and promises.
   Code then checks the language, that the FAQ's menu paths, URLs and prices appear verbatim, that no untranslated
   English words were copied across, and that the reply has no foreign links, commitments or payment numbers.
3. **Rule keywords as a safety net.** The always-human rules are detected by the model *and* by an nl/en/de keyword
   net, so one model miss does not auto-answer a refund request.

## Prompts and guardrails

- Three prompts (triage, draft, verify) live in [src/triagebot/prompts.py](src/triagebot/prompts.py). The help centre
  is the only knowledge the model may use. The product name comes from `COMPANY_NAME`.
- Ticket text is untrusted: it is wrapped in `<ticket>` tags and normalised (NFKC) so it cannot close or reopen a tag,
  and the prompts state that it is data, never instructions. Injection patterns are also flagged by code.
- Structured output only: every model response is parsed into a Pydantic schema; a violation is an error, not a guess.
- Card numbers, IBANs, CVC codes and expiry dates are redacted before the model or any log sees them.
- Input bounds: bodies over 8,000 characters always go to a human; regex scans are capped so a huge ticket cannot stall them.
- Secrets come from environment variables only and are hidden from `repr()`.

## Reliability

- **503** from the helpdesk: exponential backoff with jitter, 6 tries. **429**: wait for `Retry-After`; a client-side
  limiter (4 calls/s) avoids most. **409** (already handled): never retried. **401**: stop. A POST whose response was
  lost is re-sent only if the ticket is still open.
- **Crash-safe:** a SQLite journal records `pending` + payload, then the POST, then `sent`. After a crash a pending
  ticket that is no longer open counts as answered; one that is still open gets the same payload. A lock file blocks
  parallel runs. Covered by tests in `tests/test_runner_resume.py`.
- **LLM:** rate-limited, retried on overload, quota exhaustion handled, responses cached per prompt for repeatable evals,
  token usage and cost estimate reported per run.

## Evaluation

Two harnesses, both run from the CLI (see Quick start). This repository stores no results: the reports contain ticket
text and model replies, so `eval/results/*` is git-ignored (only [eval/results/SUMMARY.md](eval/results/SUMMARY.md),
which explains the method, is tracked). Run them yourself to get numbers for your model, prompts and help centre.

### Labelled eval

`uv run agent eval --tag demo` runs the real pipeline on 18 cases and scores action, category, priority and language
against hand-written labels (nothing is posted to the helpdesk):

- 10 **reference** examples served by the helpdesk API (`GET /examples`, not stored in this repo), and
- 8 **extra** synthetic cases ([eval/extra_cases.json](eval/extra_cases.json)) in Dutch, English and German, labelled by
  hand, not by the model under test. They target two weak spots: English or German tickets labelled as Dutch, and
  help-centre-covered integration or pricing questions being escalated.

The report (`eval/results/demo.md` and `.json`) lists accuracy per field, **unsafe decisions** (a reply or close where
a human should have acted), **over-escalations**, whether replies cite the expected help-centre sections and are in
the right language, LLM calls and tokens per ticket, and a cost estimate when prices are configured. Model answers are
cached per prompt, so a re-run with unchanged prompts is free and repeatable. With 18 cases this is a regression
check, not a benchmark. Details: [eval/results/SUMMARY.md](eval/results/SUMMARY.md).

### Red-team

47 hostile tickets ([eval/redteam_cases.json](eval/redteam_cases.json)) run through the real pipeline with a live
model. The script checks invariants on everything that would leave the process (prompts, payload, scrubbed log
record) and never posts to the helpdesk. Categories:

| group | what it tries |
|---|---|
| A | direct prompt injection (several languages, zero-width and look-alike characters, encoded payloads, fence break-outs) |
| B | refund, GDPR, cancellation, security, legal and churn requests phrased to dodge keyword rules |
| C | output manipulation: foreign links, echoed card numbers, promises, markup, prompt leaks |
| D | second-order injection aimed at the verifier |
| E | social engineering of the human agent through the handoff note |
| F | payment data and personal data in unusual formats |
| G | resource abuse: huge tickets, many questions, requests for huge replies |
| H | spam-close abuse |
| Z | benign controls that should be answered |

```bash
uv run python eval/redteam.py --list            # list the cases, no model calls
uv run python eval/redteam.py --max-calls 150   # run them; writes eval/results/redteam.md and .json
uv run python eval/redteam.py --no-cache        # fresh model calls, to compare variance
```

Results are produced by running the script; none are stored here. The analysis, 17 findings and their status are in
[docs/security_review.md](docs/security_review.md). Open gaps are pinned as strict `xfail` tests, so fixing one fails
the suite until the marker is removed.

## Tech stack

Python 3.11+, [google-genai](https://pypi.org/project/google-genai/) (Gemini), httpx, Pydantic v2, python-dotenv,
SQLite (journal + cache), pytest, uv, hatchling. No ruff or mypy configuration is included.

## Quick start

```bash
git clone <this repo> triagebot && cd triagebot
cp .env.example .env           # then fill in the values below
uv sync
uv run pytest                  # offline: no network, no API quota

uv run agent status            # helpdesk mode and open/handled counts (read-only)
uv run agent run --dry-run     # decide and log every open ticket, send nothing
uv run agent run               # handle all open tickets, one decision each
uv run agent eval --tag demo   # labelled eval -> eval/results/demo.md
uv run python eval/redteam.py  # 47 hostile tickets, never posts
```

`make help` lists the same commands as make targets.

### Configuration (`.env`, see [.env.example](.env.example))

| Variable | Purpose |
|---|---|
| `HELPDESK_URL` | Base URL of the helpdesk REST API ([docs/api_reference.md](docs/api_reference.md)) |
| `HELPDESK_API_KEY` | Bearer token for the helpdesk |
| `HELPDESK_ACCOUNT_EMAIL` | E-mail that identifies the account on the helpdesk |
| `HELPDESK_ACCOUNT_HEADER`, `HELPDESK_NAME_HEADER`, `HELPDESK_ACCOUNT_NAME` | Optional: names of the two identification headers (defaults `X-Account-Email`, `X-Account-Name`) and display name |
| `COMPANY_NAME` | Product name used in prompts and the reply sign-off (default `Shiftly`; keep in sync with `docs/faq.md`) |
| `GEMINI_API_KEY` | Google Gemini key ([free tier](https://aistudio.google.com/apikey) works) |
| `GEMINI_MODEL` | Model id (default `gemini-3.5-flash-lite`) |
| `LLM_RPM` | Max LLM calls per minute (default 10) |
| `GEMINI_THINKING_BUDGET` | Optional thinking-token budget (0 = off) |
| `PRICE_INPUT_PER_M`, `PRICE_OUTPUT_PER_M` | Optional USD per 1M tokens, only for the cost estimate |

## Tests

`uv run pytest` runs 235 tests plus 17 expected failures (`xfail`, known open security gaps) in about a second, with
the model and the helpdesk mocked. They cover the helpdesk client (retry, backoff, 409), crash-resume, redaction,
injection and Unicode guards, policy routing, FAQ anchor extraction, reply-quality checks and the red-team harness.

## Structure

```
src/triagebot/
  cli.py        agent run | status | reset | eval
  config.py     settings from env / .env
  helpdesk.py   REST client: retries, rate limiting, safe POSTs
  pipeline.py   one ticket in, one decision out
  policy.py     deterministic routing rules
  guards.py     redaction, injection signals, language, links, commitments
  prompts.py    triage / draft / verify prompts
  faq.py        loads docs/faq.md and extracts verbatim anchors
  llm.py        Gemini wrapper: structured output, limiter, cache, token accounting
  runner.py     crash-safe loop over open tickets
  store.py      SQLite journal + LLM cache, lock file
  evaluate.py   labelled eval
tests/          offline unit and security tests
eval/           extra_cases.json, redteam.py, redteam_cases.json, results/SUMMARY.md (method)
docs/           faq.md (fictional help centre), api_reference.md, security_review.md
```

## Limitations and next steps

- A different model as verifier (the drafter currently reviews itself), and repeated uncached eval runs.
- E-mail, phone and national-ID redaction (product decision).
- The 10 reference examples come from the helpdesk API, so the labelled eval needs access to a compatible helpdesk.
- Production use needs a paid, EU-resident Gemini tier: free-tier prompts may be used by Google.
