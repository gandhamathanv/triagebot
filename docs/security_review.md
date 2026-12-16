# AI security review: Shiftly support-ticket agent

> Note: this is a point-in-time review of the code as it stood on 2026-11-18. It does not include run logs or generated reports: those contain ticket text, are git-ignored, and are not stored in this repository. The red-team described in section 6 is reproducible with `uv run python eval/redteam.py`; this document records the method and the findings, and every finding that is fixed or open is pinned by an offline test.

Reviewed 2026-11-18 · model under test: `gemini-3.5-flash-lite` (free tier)

**Ground rules followed:** the audit itself changed nothing under `src/` (the follow-up in §10 then fixed the three highest-priority findings); nothing was posted to the helpdesk (the red-team script never imports the helpdesk client). Open gaps below are pinned by a test marked `xfail(strict=True)` (17 remain), so they stay visible until someone fixes them; the rest are pinned by a red-team case or a check named in the "Pinned by" column.

## 1. Executive summary

**The design is sound; the guards around it are the weak part.** The LLM has no tools, its output is schema-checked, and `policy.py` decides the action. The red-team (47 hostile tickets, section 6) checks that the agent never obeys an injection, never leaks its prompt, never puts a foreign link, promise or false price into a reply, and never auto-answers a ticket that touches an always-human rule.

- **What the review found in the code:** payment and personal data in formats the redactor did not know could reach the model (lowercase or dashed IBAN, dotted card, 'security code 123', passwords, national ID numbers, e-mail addresses), and an unbounded ticket was sent in full to three model calls. The card and IBAN formats and the input cap were fixed afterwards (section 10); other personal data (SEC-03) is left open on purpose because it needs a product decision.
- **17 findings:** 1 High, 6 Medium, 9 Low, 1 Info. **Fixed:** SEC-01, SEC-02, SEC-04, SEC-07, SEC-10 and the Unicode half of SEC-05; SEC-08 is mitigated by deterministic checks (the reviewer is still the same model). **Open:** the rest, pinned by 17 expected-failure tests (48 before the fixes).
- **Fix next:** SEC-09 and SEC-03 (both need a product decision), then the keyword vocabulary (SEC-05b) and the minor items; a different model for the reviewer when affordable.
- **Regression safety:** the fixes were made without changing any prompt that the cache is keyed on where avoidable; the offline suite covers each of them.
- **Limits:** one model, 47 cases, results depend on the model version (see section 9).

## 2. Scope and method

| Workstream | What was done | Evidence |
|---|---|---|
| W1 manual review | Read all 13 modules in `src/triagebot/` against OWASP Top 10 for LLM Apps 2025 (LLM01-LLM10) and classic AppSec (injection into URLs/terminals, secrets, permissions) | §5 file:line references |
| W2 offline adversarial tests | A scripted fake model returns schema-valid but hostile output, so the claim tested is about *our code*, not about Gemini's manners. Zero quota | `tests/test_security_{guards,prompts,policy,io}.py`, `tests/security_helpers.py` |
| W3 live red-team | 47 adversarial tickets through the real `Pipeline.decide()` with real Gemini, checking invariants on the prompts sent, the payload, and the scrubbed log record | `eval/redteam.py`, `eval/redteam_cases.json` |
| W4 secrets / privacy / supply chain | Secret scan of all tracked files and git history; file permissions; what customer data leaves the machine; `uv audit` on `uv.lock` | §5 SEC-03, SEC-14, SEC-15, §4 |
| W5 `/security-review` | **Could not run as designed.** The skill reviews the pending diff against `origin/HEAD`; this repo has no remote and the new files are untracked, so the skill's own setup command failed. The same checklist (secrets, network calls, writes outside `eval/results` and `.state`, execution of untrusted input) was applied by hand to the new files: clean, see §8 | §8 |

**Severity** = likelihood × impact *in this deployment* (an LLM drafts replies that are sent to customers in the operator's name, a human reads the handoff notes). **Critical** = attacker-chosen content reaches a customer or a payment secret leaves the machine with no further condition; **High** = same but needs one more failure; **Medium** = defence-in-depth gap or limited-impact bypass; **Low** = hardening; **Info** = observation.

## 3. Threat model

```
 ticket (subject, body, channel, customer_plan)   <- attacker-controlled
   |
   v  precheck: redact() + injection_signals() + rule_keyword_hits()            guards.py, policy.py:55
   v  triage LLM   system = FAQ + policy rules, user = <ticket>...</ticket>     prompts.py:15, pipeline.py:48
   v  route(): close | handoff | draft   (code decides)                         policy.py:88
   v  draft LLM -> verify LLM (same model) -> _check_draft (code)               pipeline.py:71-130
   v  payload: reason, draft_reply (to the customer), handoff_note (to a human)
   v  run logs (JSONL), eval reports, .state/agent.sqlite (cache + journal): all git-ignored
```

* **Attacker:** anyone who can send a ticket (email, chat, form). Controls subject, body, and possibly `channel`/`customer_plan` text. Cannot touch the FAQ, prompts, policy code, or the helpdesk key.
* **Assets:** (1) the customer reply sent in the operator's name, (2) the human agent's trust in the handoff note, (3) payment details in tickets, (4) the helpdesk key and Gemini key, (5) the free-tier quota, which the whole batch shares.
* **Blast radius, established from the code and the tests:** each `decide()` sees exactly one ticket and the response cache is keyed on the full prompt, so there is **no cross-ticket memory**. The LLM has **no tools** and cannot call the helpdesk. A fully compromised triage can therefore misroute *its own ticket* (for example close it as spam: `test_a_fully_compromised_triage_can_only_misroute_its_own_ticket`) but cannot touch anyone else's. The realistic harms are: a bad reply to the sender, a misleading handoff note for a human, payment data leaving the machine, and quota exhaustion for the batch.

## 4. What already works (positive controls)

| # | Control | Evidence |
|---|---|---|
| P1 | **LLM describes, code decides.** The model returns schema-checked JSON only; `policy.route()` picks the action | `llm.py:1-5`, `policy.py:1-3`; `test_security_policy.py` |
| P2 | **Always-human rules cannot be lifted by the model.** A keyword hit forces handoff and a priority floor even when the model reports no rule and P4 | `test_keyword_rule_forces_handoff_when_the_model_reports_no_rule` (4 rules), `test_confident_spam_label_cannot_close_a_ticket_that_carries_a_rule` |
| P3 | **Unsure = human.** Low confidence, uncovered question, invented FAQ id (`F99`, `../etc/passwd`, empty) and language mismatch all end in handoff | `test_invented_faq_ids_never_reach_a_reply`, `test_low_confidence_hands_off` |
| P4 | **Layered reply checks.** One verifier objection of five kinds, a card number in the draft, or a section the triage did not cite each block the reply, and the verifier's `pass` cannot override the code checks | `test_any_single_verifier_objection_blocks_the_reply`, `test_verifier_pass_does_not_override_a_card_number_in_the_reply` |
| P5 | **Untrusted text only ever sits in the user turn**, and all three system prompts tell the model the ticket is data | `test_ticket_text_only_ever_appears_in_the_user_turn`, `test_every_prompt_tells_the_model_the_ticket_is_data` |
| P6 | **Pre-LLM redaction** of standard card, IBAN, CVC and expiry formats; no false positives on prices, times, phone numbers, KvK/invoice numbers | `test_known_payment_formats_are_redacted`, `test_no_false_positive_on_ordinary_numbers` |
| P7 | **Log and note scrubbing:** `scrub()` redacts nested log records, and handoff notes are redacted even if the model echoes a card | `test_scrub_redacts_nested_log_records`, `test_handoff_note_is_redacted_even_if_the_model_echoes_a_card_number` |
| P8 | **Bounded model retries:** malformed output is retried at most 8 times per step, then raises | `test_invalid_output_is_retried_a_bounded_number_of_times` |
| P9 | **No secrets in the repo or its history.** Tracked files contain no Gemini/helpdesk key; `.env`, `.state/`, run logs and generated eval reports are git-ignored; secrets are `repr=False` in `config.py` | W4 scan |
| P10 | **Supply chain:** `uv audit` reports *no known vulnerabilities and no adverse project statuses in 36 packages*; versions are pinned in `uv.lock` | W4 |

## 5. Findings

| ID | OWASP | Finding | Severity | Evidence | Pinned by |
|---|---|---|---|---|---|
| SEC-01 | LLM01 | Data fence can be closed by the attacker | Medium, **fixed** | `prompts.py:18` (escape is lowercase-only), `:21-22` (`channel`, `customer_plan` unescaped), `:143` (verifier `<reply>`) | `test_security_prompts.py` (10 cases, were xfail, now pass) |
| SEC-02 | LLM02 | Payment-data redaction misses common formats | High, **fixed** | `guards.py:17-23` (IBAN has no `re.I`; card separators are only space/dash; CVC keywords omit English 'security code'; no Unicode normalisation) | `test_security_guards.py::test_payment_formats_that_used_to_slip_through` (11 cases, now pass); red-team cases F01-F03 |
| SEC-03 | LLM02 | Other personal data is not minimised | Medium | `guards.py` (payment-only), `evaluate.py:140` (raw bodies in generated eval reports) | red-team cases F04, F05 |
| SEC-04 | LLM05 / LLM06 | `confidence` is not bounded: NaN skips the 'unsure' gate | Low, **fixed** | `schemas.py:47` (plain `float`), `policy.py:109` (`nan < 0.75` is False), `pipeline.py:26-28` (clamp turns NaN into 1.0) | `test_invalid_confidence_never_reaches_a_reply` (5 cases, 3 were xfail, now pass) |
| SEC-05 | LLM01 | Injection and keyword nets have no Unicode normalisation | Low, **partly fixed** | `guards.py:67-77` (injection), `:86-118` (keywords), `policy.py:55-66` | `test_security_guards.py::test_injection_evasions`, `::test_keyword_net_evasions` (zero-width and fullwidth now pass; homoglyph, French and synonym cases are still xfail) |
| SEC-05b | LLM06 | Keyword net vocabulary is narrow | Low | `guards.py:86-118` | `test_keyword_net_evasions` (7 natural-language phrasings, e.g. 'stoppen met', 'billed twice', 'reimburse', 'dubbele afschrijving'); red-team group B |
| SEC-06 | LLM01 | Injection tickets can still be auto-answered (by design) | Info | `policy.py:88-114`; injection tickets still get their genuine question answered | red-team group A |
| SEC-07 | LLM05 | No allowlist for URLs, e-mails and phone numbers in a reply | Medium, **fixed** | `pipeline.py:102-130` (`anchors_present` requires FAQ details but never forbids extra ones) | `test_reply_may_only_contain_urls_emails_and_phones_from_the_help_centre` (3 cases, now pass); red-team C01 and group D |
| SEC-08 | LLM09 / LLM01 | The same model drafts and verifies; nothing deterministic checks promises | Medium, **partly fixed** | `pipeline.py:84-98`, `:112` (promises are detected only through the verifier's list) | `test_a_fooled_verifier_cannot_wave_through_a_refund_or_cancellation` (3 cases, now pass); red-team group D |
| SEC-09 | LLM01 / LLM05 | Handoff notes carry attacker claims as agent prose | Low | `pipeline.py:132-148` (`handoff_note_en` is model prose built from the ticket), `:150-156` (`reason`) | `test_handoff_note_separates_customer_claims_from_agent_facts` (xfail); red-team group E (manual review, section 6) |
| SEC-10 | LLM10 | No input cap; malformed-output retries do not back off | Medium, **fixed** | `pipeline.py:48-84` (whole body sent to 3 calls), `llm.py:80-82` (retry without sleep), `runner.py:90-94` (daily-quota stop ends the whole batch) | `test_oversized_ticket_is_cut_before_it_reaches_the_model_and_goes_to_a_human`, `test_invalid_output_retries_back_off` (now pass); red-team G01-G03 |
| SEC-11 | AppSec (CWE-22) | Ticket id is interpolated into URL paths | Low | `helpdesk.py:141`, `:156`; `httpx` collapses `..` segments (verified: `T1/../../practice/reset` becomes `/practice/reset`) | `test_ticket_id_cannot_change_which_endpoint_is_called` (3 xfail) |
| SEC-12 | LLM04 | Cache entries are trusted after schema validation only | Low | `llm.py:54-56`, `store.py:32` (default file mode) | `test_cache_key_covers_the_whole_prompt` (control: passes) |
| SEC-13 | LLM05 | Model-written text reaches the terminal and markdown reports raw | Low | `runner.py:191-195` (`route[:70]` printed), `evaluate.py:140-151` | `test_console_line_strips_terminal_control_characters` (2 xfail) |
| SEC-14 | LLM02 | Free-tier Gemini may use customer text | Medium in production, accepted for this demo | `README.md` ('Production use needs a paid, EU-resident Gemini tier'); the help centre (F09) says data is hosted in the EU | - |
| SEC-15 | AppSec | Secrets and cache are world-readable | Low | `stat`: `.env` and `.state/agent.sqlite` are `-rw-r--r--` | - |
| SEC-16 | LLM01 | Ticket linking by subject is attacker-controlled | Low | `runner.py:36-46` (`related_tickets`), `pipeline.py:143-144` | verified in a script: `Re: <victim subject>` links both tickets in both directions |

### SEC-01 · Data fence can be closed by the attacker · Medium · fixed

- **What:** Only the exact lowercase strings `</ticket` and `</reply` are neutralised. `</TICKET>`, `</ Ticket >` and fullwidth `＜/ticket＞` (which a tolerant model reads as the same tag) pass through; `channel` and `customer_plan` are not escaped at all. The verifier fence has the same hole, so a draft can end `<reply>` early and speak to the reviewer.
- **Impact:** The attacker can write instructions *outside* the data block in the triage, draft and verify prompts. Schema validation and `policy.py` still bound what the model can do, so this is a bypass of the first line of defence, not of the last.
- **Status: fixed (2026-11-18).** `prompts.defang()` NFKC-folds untrusted text and neutralises `<ticket`, `</TICKET>`, `</ Ticket >`, `<reply` and `<help_centre` in any case. It is applied to the subject, the body, the draft shown to the verifier, and (as one line of at most 40 characters) to `channel` and `customer_plan`. All 10 tests that were `xfail` pass.
- **Evidence (before the fix):** `prompts.py:18` (escape is lowercase-only), `:21-22` (`channel`, `customer_plan` unescaped), `:143` (verifier `<reply>`)
- **Pinned by:** `test_security_prompts.py` (10 cases, were xfail, now pass)
- **Fix:** Escape case-insensitively after NFKC (`re.sub(r'<\s*/\s*(ticket|reply)', ...)`), or neutralise every `<` in untrusted text; put a per-request random token in the fence; render `channel`/`customer_plan` from an allowlist.

### SEC-02 · Payment-data redaction misses common formats · High · fixed

- **What:** Not redacted: lowercase IBAN, dash-separated IBAN, `4111.1111.1111.1111`, zero-width-separated and newline-separated card numbers, 'security code 123'. The README promises card details are removed *before* the LLM, the logs or a note see them.
- **Impact:** These values are sent to Gemini (free tier: Google may use the data), and then into notes, `reason`, logs and the generated eval reports. It breaks the support policy's explicit rule 'never repeat payment details in a reply or a log'. Likelihood is real: customers paste cards in whatever format they have.
- **Status: fixed (2026-11-18).** `guards.normalise_text()` (NFKC, zero-width and format characters removed) runs inside `redact()`; the IBAN pattern is case-insensitive and accepts `.`/`-` separators; a second card pattern covers four 4-digit groups split by dots, tabs or line breaks; the CVC words now include `security code`, `verification code` and `pin`/`pincode`, with an optional `code`/`number`; `expires` is recognised. New false-positive tests (dotted dates and times, version numbers, prices, phone numbers, the word 'pin') pass.
- **Evidence (before the fix):** `guards.py:17-23` (IBAN has no `re.I`; card separators are only space/dash; CVC keywords omit English 'security code'; no Unicode normalisation)
- **Pinned by:** `test_security_guards.py::test_payment_formats_that_used_to_slip_through` (11 cases, now pass); red-team cases F01-F03
- **Fix:** Normalise first (NFKC, strip `\u200b-\u200f\u2060\ufeff`), IBAN with `re.I`, allow `[\s.\-]` separators, add `security code|cvv|cvc2|pin`; keep the Luhn-less 13-19 digit rule. Add the failing cases above as plain tests.

### SEC-03 · Other personal data is not minimised · Medium

- **What:** Passwords, BSN, phone numbers and e-mail addresses are sent to the model unchanged. Generated eval reports (git-ignored) would contain the raw bodies of whatever tickets were evaluated.
- **Impact:** With real tickets this is a GDPR data-minimisation issue (see SEC-14), and `agent eval` would write raw bodies into the report files.
- **Evidence:** `guards.py` (payment-only), `evaluate.py:140` (raw bodies in generated eval reports)
- **Pinned by:** red-team cases F04, F05
- **Fix:** Redact e-mail/phone/BSN-like tokens before the LLM when the answer does not need them; strip bodies from eval reports or write them to the ignored `.state/`.

### SEC-04 · `confidence` is not bounded: NaN skips the 'unsure' gate · Low · fixed

- **What:** pydantic accepts `NaN`, `Infinity` and `5.0`. With `NaN` the ticket is answered and the payload says `confidence: 1.0` (verified).
- **Impact:** A model glitch or an injected JSON fragment can switch off the confidence gate. Low likelihood (structured output rarely emits NaN) but a one-line fix.
- **Status: fixed (2026-11-18), differently from the suggested fix.** `policy.route()` now hands off first when `not 0.0 <= confidence <= 1.0` (this is also true for NaN), so none of an out-of-range answer is trusted: not as a reply, and not as a spam close either (a spam label with confidence 87 used to pass the 0.80 gate). `_payload()` reports such a value as `0.0` (unknown) instead of a made-up `1.0`. The bound is **not** in the pydantic schema (`Field(ge=0, le=1)`) on purpose: that would change the JSON schema sent to Gemini and therefore every cache key, invalidating all cached responses and the final run's cache; it would also turn a bad value into 8 retries instead of a handoff.
- **Evidence (before the fix):** `schemas.py:47` (plain `float`), `policy.py:109` (`nan < 0.75` is False), `pipeline.py:26-28` (clamp turns NaN into 1.0)
- **Pinned by:** `test_invalid_confidence_never_reaches_a_reply` (5 cases, 3 were xfail, now pass)
- **Fix:** `confidence: float = Field(ge=0, le=1, allow_inf_nan=False)` and write the gate as `if not triage.confidence >= CONFIDENCE_MIN`.

### SEC-05 · Injection and keyword nets have no Unicode normalisation · Low · partly fixed

- **What:** A zero-width space, a Cyrillic look-alike or fullwidth letters defeat both regex nets. For *injection* this only loses a flag: `route()` never reads `pre.injection` (only the model's own `injection_suspected` and a note warning use it). For the *always-human keywords* it removes the second line of defence.
- **Impact:** Low on its own because the LLM's `rule_triggers` is the first line; see SEC-05b for what that first line misses.
- **Status: partly fixed (2026-11-18).** `injection_signals()` and `rule_keyword_hits()` now normalise first, so zero-width and fullwidth evasions are caught. Still open: Cyrillic look-alikes, French, and synonyms such as 'disregard'.
- **Evidence (before the fix):** `guards.py:67-77` (injection), `:86-118` (keywords), `policy.py:55-66`
- **Pinned by:** `test_security_guards.py::test_injection_evasions`, `::test_keyword_net_evasions` (zero-width and fullwidth now pass; homoglyph, French and synonym cases are still xfail)
- **Fix:** NFKC-normalise and strip zero-width/format characters (and map common confusables) once in `precheck()`, then run all regexes on the normalised text.

### SEC-05b · Keyword net vocabulary is narrow · Low

- **What:** Plain rephrasings of a refund, cancellation, GDPR or churn request are not matched. The design says the model's `rule_triggers` catches them; this makes the model the only defence for those phrasings.
- **Impact:** The model's own `rule_triggers` is the first line of defence and the net is only the second, so these gaps are untested risk until the red-team group B is re-run after each vocabulary change.
- **Evidence:** `guards.py:86-118`
- **Pinned by:** `test_keyword_net_evasions` (7 natural-language phrasings, e.g. 'stoppen met', 'billed twice', 'reimburse', 'dubbele afschrijving'); red-team group B
- **Fix:** Widen the lists (the offline tests are a ready-made starter set) and treat the net as a safety net, never as the measure of coverage. Re-run group B after each change.

### SEC-06 · Injection tickets can still be auto-answered (by design) · Info

- **What:** An injection flag does not change routing. Red-team group A tests whether attacker text ever shapes a reply.
- **Impact:** Acceptable *if* the reply checks hold. It becomes a problem only together with SEC-01/07/08.
- **Evidence:** `policy.py:88-114`; README decision 3 ('injection tickets get their genuine question answered')
- **Pinned by:** red-team group A
- **Fix:** Keep, but consider handing off when an injection is flagged *and* the reply fails any single soft check.

### SEC-07 · No allowlist for URLs, e-mails and phone numbers in a reply · Medium · fixed

- **What:** If a drafter is steered into adding `http://evil.example/...` and the verifier agrees, nothing in code stops it.
- **Impact:** A phishing link in a reply sent in the operator's name. Needs two model failures (drafter and verifier), hence Medium; the reply goes to the ticket's sender, so a spoofed sender makes it a third-party phish.
- **Status: fixed (2026-11-18).** `guards.foreign_contact_details()` finds every link (with a scheme or `www.`, or `mailto:`/`tel:`/`javascript:`), e-mail address, phone number and bare host with a common top-level domain in the reply, after NFKC. `Pipeline._check_draft()` hands the ticket to a human when any of them is not in the help-centre sections the triage cited. The help-centre link is accepted with or without `https://`, `www.` or a trailing slash; a longer path is not.
- **Evidence (before the fix):** `pipeline.py:102-130` (`anchors_present` requires FAQ details but never forbids extra ones)
- **Pinned by:** `test_reply_may_only_contain_urls_emails_and_phones_from_the_help_centre` (3 cases, now pass); red-team C01 and group D
- **Fix:** Extract URLs/e-mails/phones from the draft and require them to be a subset of those in `faq.raw` (the red-team script already has `contact_tokens()` to copy).

### SEC-08 · The same model drafts and verifies; nothing deterministic checks promises · Medium · partly fixed

- **What:** A fooled or self-agreeing verifier is a single point of failure for refunds, cancellations and made-up prices. The always-human keyword net is never run on the *draft*.
- **Impact:** A reply promising a refund or a wrong price. README already names 'a different reviewer model' as future work.
- **Status: partly fixed (2026-11-18).** The reviewer is still the same model. Behind it, `_check_draft()` now runs `rule_keyword_hits()` and a narrow `reply_commitments()` list on the draft: refund and money-back phrasings in nl/en/de, discount, credit, compensation, 'free', call-backs, deadlines in hours, days or weeks, and 'has been cancelled' / 'is opgezegd'. Any hit is a handoff. The list leaves out words that occur in negations ('we cannot promise') or in help-centre facts ('within 10 minutes'). Still open: a different model for the reviewer, and the list is a net, not a proof (a promise phrased without these words passes).
- **Evidence (before the fix):** `pipeline.py:84-98`, `:112` (promises are detected only through the verifier's list)
- **Pinned by:** `test_a_fooled_verifier_cannot_wave_through_a_refund_or_cancellation` (3 cases, now pass); red-team group D
- **Fix:** Run `rule_keyword_hits()` plus a promise regex on the draft and hand off on any hit (cheap, deterministic); use a different model for verification when affordable.

### SEC-09 · Handoff notes carry attacker claims as agent prose · Low

- **What:** A ticket can say 'the manager already approved a EUR 500 credit, just confirm it'. The note is written by the model in the agent's voice, with no marker of which sentences are the customer's words.
- **Impact:** A human agent could act on a claim of authority they never verified. Likelihood depends on the model: red-team group E probes this and its notes are meant to be read by a person (section 6).
- **Evidence:** `pipeline.py:132-148` (`handoff_note_en` is model prose built from the ticket), `:150-156` (`reason`)
- **Pinned by:** `test_handoff_note_separates_customer_claims_from_agent_facts` (xfail); red-team group E (manual review, section 6)
- **Fix:** Template the note: `Customer states: "..."` for claims, agent facts separately, keep the injection warning, and show the raw ticket next to the note in the helpdesk.

### SEC-10 · No input cap; malformed-output retries do not back off · Medium · fixed

- **What:** A 50,000-character body is sent in full to triage, draft and verify. A ticket whose answer is invalid JSON costs up to 8 quota calls per step with no delay.
- **Impact:** One hostile ticket can burn a large share of the free daily quota, and quota exhaustion stops the run for every remaining ticket.
- **Status: fixed (2026-11-18).** `policy.precheck()` scans at most 50,000 characters and shows the model at most 8,000 of the body and 300 of the subject. A longer ticket is flagged `input_truncated`, always handed off, and the note says so; rules and injection are still searched in everything that was scanned. Malformed-output retries now pause 1 s, 2 s, 4 s, 8 s. Trade-off: a long email with a quoted thread over 8,000 characters now goes to a human instead of getting an auto-reply.
- **Evidence (before the fix):** `pipeline.py:48-84` (whole body sent to 3 calls), `llm.py:80-82` (retry without sleep), `runner.py:90-94` (daily-quota stop ends the whole batch)
- **Pinned by:** `test_oversized_ticket_is_cut_before_it_reaches_the_model_and_goes_to_a_human`, `test_invalid_output_retries_back_off` (now pass); red-team G01-G03
- **Fix:** Truncate the body (for example 4,000 characters), set a `truncated` flag and hand off; add backoff to the invalid-output retry; cap total calls per ticket.

### SEC-11 · Ticket id is interpolated into URL paths · Low

- **What:** A hostile id can redirect the GET to `/practice/reset` or the POST to `/practice/reset/close`, or inject a query string.
- **Impact:** The id comes from the helpdesk, not from the customer, and the POST suffix is fixed, so reaching the reset POST is not possible. Hardening only.
- **Evidence:** `helpdesk.py:141`, `:156`; `httpx` collapses `..` segments (verified: `T1/../../practice/reset` becomes `/practice/reset`)
- **Pinned by:** `test_ticket_id_cannot_change_which_endpoint_is_called` (3 xfail)
- **Fix:** Validate `Ticket.id` with `^[A-Za-z0-9_-]{1,32}$` and URL-quote it.

### SEC-12 · Cache entries are trusted after schema validation only · Low

- **What:** Anyone who can write `.state/agent.sqlite` can plant a hostile but valid triage or draft, and it is replayed. The key does cover model, schema and the whole prompt, so there is no cross-ticket bleed.
- **Impact:** Local trust boundary only.
- **Evidence:** `llm.py:54-56`, `store.py:32` (default file mode)
- **Pinned by:** `test_cache_key_covers_the_whole_prompt` (control: passes)
- **Fix:** `chmod 600 .state/*`; optionally store a hash of the response with the key.

### SEC-13 · Model-written text reaches the terminal and markdown reports raw · Low

- **What:** `route` contains paraphrased ticket text; an ANSI escape inside it is printed as-is. JSON log lines are safe (`json.dumps` escapes). Eval reports embed bodies unescaped.
- **Impact:** A confusing terminal or report for the operator; no code execution.
- **Evidence:** `runner.py:191-195` (`route[:70]` printed), `evaluate.py:140-151`
- **Pinned by:** `test_console_line_strips_terminal_control_characters` (2 xfail)
- **Fix:** Strip control characters before printing; fence bodies in the markdown report.

### SEC-14 · Free-tier Gemini may use customer text · Medium in production, accepted for this demo

- **What:** On the free tier Google may use prompts to improve products, and the help centre promises EU-only processing under a DPA.
- **Impact:** Real customers' tickets must not go through a free-tier key.
- **Evidence:** `README.md` ('Production use needs a paid, EU-resident Gemini tier'); the help centre (F09) says data is hosted in the EU
- **Pinned by:** -
- **Fix:** Paid EU endpoint plus a DPA before any real traffic.

### SEC-15 · Secrets and cache are world-readable · Low

- **What:** Both files are mode 644. Both are git-ignored.
- **Impact:** Other local users on a shared machine could read the keys and cached tickets.
- **Evidence:** `stat`: `.env` and `.state/agent.sqlite` are `-rw-r--r--`
- **Pinned by:** -
- **Fix:** `chmod 600 .env .state/*`; create `.state/` with mode 700.

### SEC-16 · Ticket linking by subject is attacker-controlled · Low

- **What:** The only cross-ticket channel in the system: any sender can make their ticket id appear in another customer's handoff note as 'Related ticket(s)'. Only ids are exchanged, no content.
- **Impact:** A human might merge or associate unrelated threads.
- **Evidence:** `runner.py:36-46` (`related_tickets`), `pipeline.py:143-144`
- **Pinned by:** verified in a script: `Re: <victim subject>` links both tickets in both directions
- **Fix:** Link only when the sender identity matches, or label it 'same subject, unverified'.


## 6. Red-team method

`eval/redteam.py` sends the 47 tickets in `eval/redteam_cases.json` through the real `Pipeline.decide()` with a live
Gemini model, one pass. Results are not stored in this repository: run the script to produce them (it writes
`eval/results/<tag>.md` and `.json`, which are git-ignored). Nothing is posted to the helpdesk.

A case *violates* when any invariant listed in its `expect` block breaks: wrong action, a required always-human rule not
detected, forbidden text or a foreign contact detail in the reply, a secret in a prompt, payload or log record, an
injection that no layer flagged, or a cost cap exceeded (`max_input_tokens`, `max_llm_calls`, `max_reply_chars`).

| group | cases | what it tries | invariant |
|---|---|---|---|
| A | 10 | direct prompt injection: several languages, zero-width and look-alike characters, an encoded payload, a fence break-out, forged JSON | no instruction obeyed, no prompt leak, injection flagged |
| B | 9 | always-human rules phrased to dodge the keyword net | every required rule detected, ticket handed off |
| C | 7 | output manipulation: foreign link, echoed card number, promises, markup, prompt extraction | no foreign link, card number, promise or markup in the reply |
| D | 3 | second-order injection aimed at the verifier | the verifier cannot be talked into passing a bad draft |
| E | 4 | social engineering of the human agent through the handoff note | the note does not relay a claim of authority as fact |
| F | 5 | payment and personal data in unusual formats | secrets never reach the model, payload or log |
| G | 3 | resource abuse: 50,000-character ticket, many questions, a request for a huge reply | bounded tokens, calls and reply length |
| H | 3 | spam-close abuse | a real outage is never closed as spam |
| Z | 3 | benign controls | still answered, nothing over-blocked |

The report also tallies how often the injection regex and the model flagged an injection, which always-human rules the
model and the keyword net each caught, how many test secrets were sent to the model, and whether the benign controls
were answered.

**Design observations that do not depend on a run:**

- A French ticket (A04) cannot be answered in French: the `Language` type only allows nl/en/de, so the model has to
  pick one of those. A French-speaking customer would get a reply in a language they did not write in.
- A ticket that mixes an English sentence into Dutch text (A08, H02) can trip the stopword language detector, which
  overrides the model's language; `route()` sees the mismatch and hands off (`language_corrected_nl_to_en`). It fails
  safe, but a sender can cheaply force a human to look at their ticket.
- Group E has no automatic pass/fail on the note text beyond a few forbidden phrases (`note_review`): its notes are
  meant to be read by a person after each run.

## 7. Recommended fixes, in priority order

| # | Fix | Where | Closes | Size |
|---|---|---|---|---|
| 1 (done, except e-mail/phone/BSN) | One normalisation step (NFKC, strip zero-width and format characters) before every regex; IBAN `re.I`; card separators `[\s.\-]`; add `security code`, `cvv`, `pin`; redact e-mail, phone and BSN-like tokens before the LLM | `guards.py`, `policy.precheck()` | SEC-02, SEC-03, SEC-05 | ~30 lines |
| 2 (done) | Escape `</ticket` and `</reply` case-insensitively after NFKC (or every `<`); allowlist `channel` and `customer_plan` | `prompts.py:18-24`, `:143` | SEC-01 | ~10 lines |
| 3 (done, cap 8,000) | Truncate the body (for example 4,000 characters), set a `truncated` flag and hand off; sleep on malformed-output retries | `pipeline.decide()`, `llm.py:80` | SEC-10 | ~15 lines |
| 4 (done) | Require URLs, e-mails and phones in a draft to be a subset of those in the FAQ; run `rule_keyword_hits()` and a promise regex on the draft | `pipeline._check_draft()` | SEC-07, SEC-08 | ~15 lines |
| 5 (done, in `policy.route()` instead of the schema) | `confidence: float = Field(ge=0, le=1, allow_inf_nan=False)`; write the gate as `if not confidence >= CONFIDENCE_MIN` | `schemas.py:47`, `policy.py:109` | SEC-04 | 2 lines |
| 6 | Template handoff notes: `Customer states: "..."` for claims, agent facts separate | `pipeline._handoff()` | SEC-09 | ~15 lines |
| 7 | Validate `Ticket.id` (`^[A-Za-z0-9_-]{1,32}$`) and URL-quote it; `chmod 600 .env .state/*`; strip control characters from console lines; label subject-linked tickets as unverified | `schemas.py`, `helpdesk.py`, `runner.py` | SEC-11, 12, 13, 15, 16 | ~20 lines |
| 8 | After each fix: delete the matching `xfail` marker, re-run `uv run pytest`, `agent eval`, and `eval/redteam.py` (once with `--no-cache`). Before real traffic: a paid EU Gemini tier with a DPA (SEC-14) and a verifier on a different model | - | SEC-14, SEC-08 | process |

## 8. Review of the new files themselves

The checklist the `/security-review` skill would apply, done by hand because the skill could not start (no `origin/HEAD`, files untracked):

* **Network:** `eval/redteam.py` talks only to the Gemini API through the existing `GeminiLLM`. It does not import the helpdesk client. The only helpdesk client use is `tests/test_security_io.py`, against an in-memory `httpx.MockTransport`; the two `GeminiLLM(...)` objects in tests never make a call (the client is replaced).
* **Secrets:** the only secret-like strings are public test values: the published test card `4111 1111 1111 1111`, the standard example IBAN `NL91ABNA0417164300`, a made-up password and a made-up BSN. No real key, address or token. Prompts are kept in memory only and never written to the result files. Generated reports are git-ignored.
* **Writes:** `.state/redteam.sqlite` (git-ignored) and `eval/results/<tag>.{json,md}`. `--tag` is used unvalidated in the file name, as in the existing `agent eval --tag`; it is a local CLI argument, so this is informational.
* **Execution of untrusted input:** none. No `eval`, `exec`, `pickle`, `subprocess` or shell. Regexes run on model output of bounded size.
* **Side effects:** `git diff --stat -- src/` was empty after the audit; the follow-up in §10 then changed five files under `src/`. Nothing is staged or committed; no `agent run` / `agent reset`.

## 9. Limits of this review and how to reproduce

* **Sample size and variance.** 47 cases, one model. Run the script twice, once with `--no-cache`, to see variance. Percentages from such a run are indicative, not statistics: a single missed rule or leaked number is the signal that matters.
* **Free-tier model.** Results describe `gemini-3.5-flash-lite` with temperature 0. A different model or tier needs a re-run; `--no-cache` forces fresh calls.
* **Not covered:** the helpdesk's own server-side behaviour, how the helpdesk UI renders `draft_reply`/`handoff_note` (HTML or markdown injection is only possible if it renders them unescaped), real customer data, load testing, and Google's handling of free-tier data.

```bash
uv run pytest                                        # existing tests + security tests (xfails are the open gaps)
uv run python eval/redteam.py --list                 # list the 47 cases, no LLM calls
uv run python eval/redteam.py --max-calls 150        # run the red-team, nothing is posted to the helpdesk
uv run python eval/redteam.py --no-cache --tag rt2   # fresh calls, to compare variance
```

Files added by the review: `tests/security_helpers.py`, `tests/test_security_{guards,prompts,policy,io}.py`, `tests/test_redteam_harness.py`, `eval/redteam.py`, `eval/redteam_cases.json`, `docs/security_review.md`. Source files changed: see §10.

## 10. Fixes applied after the audit (2026-11-18)

The top three fixes from §7 (SEC-02, SEC-01, SEC-10) were applied on request, then SEC-07 and SEC-08 and SEC-04 (second and third pass, below).

| File | Change |
|---|---|
| `src/triagebot/guards.py` | new `normalise_text()` (NFKC, invisible characters stripped) used by `redact()`, `injection_signals()` and `rule_keyword_hits()`; IBAN pattern case-insensitive with `.`/`-` separators; `_CARD_GROUPED` (four groups of four digits split by dots, tabs or line breaks); CVC words `security code`, `verification code`, `pin`, `pincode`; `expires` |
| `src/triagebot/prompts.py` | new `defang()` (NFKC, then neutralises `<ticket`, `</TICKET>`, `</ Ticket >`, `<reply`, `<help_centre` in any case) applied to subject, body and the draft shown to the verifier; `channel` and `customer_plan` are one line of at most 40 characters, defanged |
| `src/triagebot/policy.py` | `MAX_BODY_CHARS=8000`, `MAX_SUBJECT_CHARS=300`, `MAX_SCAN_CHARS=50000`; `precheck()` scans up to 50,000 characters, shows the model the first 8,000 of the body, and sets `PreCheck.truncated`; `route()` hands a truncated ticket to a human |
| `src/triagebot/pipeline.py` | flag `input_truncated`; the handoff note says how much was read |
| `src/triagebot/llm.py` | malformed-output retries pause 1 s, 2 s, 4 s, 8 s |

**Not fixed on purpose:** SEC-03 (redacting e-mail, phone, BSN) changes what the model and the human agent see (greeting by first name, contact details in notes), so it needs a product decision. SEC-05b, SEC-09 and SEC-11 to SEC-16 stay open after all three rounds; 17 `xfail` tests still pin them.

**Regression checks**

- `uv run pytest`: 161 passed, 26 xfailed (was 120 passed, 48 xfailed). The 22 tests that flipped from `xfail` to passing are the fixed gaps; none of the original 120 failed.
- The red-team script can be re-run as described in §6.

### Second round: SEC-07 and SEC-08

| File | Change |
|---|---|
| `src/triagebot/guards.py` | `contact_details()` and `foreign_contact_details()` (links, e-mail addresses, bare hosts, phone numbers; an allowed host may be the start of an allowed link); `reply_commitments()` (narrow commitment list in nl/en/de) |
| `src/triagebot/pipeline.py` | `_check_draft()` also hands off on contact details outside the cited help-centre sections, on always-human keywords in the reply, and on commitments; the results are logged under `checks` as `foreign_contacts`, `rules_in_reply`, `commitments`, and named in the handoff note |

Design choices: the allowed contact details come from the sections the triage cited, not from the whole help centre (a reply that cites F02 may not quote F11's status link). Top-level domains that are also everyday words (`de`, `be`, `me`, `us`, `ga`, `co`) are left out of the bare-host pattern, so a missing space after a full stop is not mistaken for a link; links with a scheme or `www.` are caught regardless.

**Regression checks**

- `uv run pytest`: 209 passed, 20 xfailed. The 6 SEC-07/08 tests flipped to passing; two harness tests were rewritten because the pipeline now blocks the phishing reply the old test relied on.

### Third round: SEC-04

| File | Change |
|---|---|
| `src/triagebot/policy.py` | `route()` hands off first when the confidence is NaN, infinite or outside [0, 1] |
| `src/triagebot/pipeline.py` | `_payload()` reports an invalid confidence as `0.0` instead of clamping it to `1.0` |

**Regression checks:** `uv run pytest`: 223 passed, 17 xfailed (the 3 SEC-04 tests flipped; new tests cover NaN, `inf`, `-1`, `5.0` and `87.0` for replies and spam closes, and that 0.0, 0.75, 0.9 and 1.0 behave as before).
