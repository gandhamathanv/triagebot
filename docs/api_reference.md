# Helpdesk REST API: the contract this client expects

TriageBot does not ship a helpdesk. It talks to one over HTTP and JSON, and this page describes the contract that the
client in [`src/triagebot/helpdesk.py`](../src/triagebot/helpdesk.py) is written against. Any service that honours it
can be plugged in with `HELPDESK_URL`. Everything below is what the client sends and the response fields it reads;
anything else a server returns is ignored.

In short: the agent lists the open tickets, decides on each one, and posts exactly one decision (reply, handoff or
close) per ticket. Posting a second decision for the same ticket must be refused by the server (`409`).

## Connection and headers

`HELPDESK_URL` is the base URL (a trailing slash is removed). Paths below are relative to it. Every request carries:

| Header | Value | Configured by |
|---|---|---|
| `Authorization` | `Bearer <HELPDESK_API_KEY>` | `HELPDESK_API_KEY` |
| account header | the account e-mail address | header name `HELPDESK_ACCOUNT_HEADER` (default `X-Account-Email`), value `HELPDESK_ACCOUNT_EMAIL` |
| `Accept` | `application/json` | fixed |
| name header (only when a display name is set) | display name | header name `HELPDESK_NAME_HEADER` (default `X-Account-Name`), value `HELPDESK_ACCOUNT_NAME` |

POST bodies are JSON (`Content-Type: application/json`). The HTTP timeout is 20 seconds per request. Keep the key in
`.env` (git-ignored), never in the repository.

## Endpoints

| Method | Path | Used for | Response fields the client reads |
|---|---|---|---|
| `GET` | `/status` | `agent status`: mode and open/handled counts | everything is printed except a key called `endpoints` |
| `GET` | `/examples` | labelled eval (`agent eval`) | `examples`: a list of labelled tickets (see below) |
| `GET` | `/tickets` | list tickets | `tickets` (list) and `next_cursor` (string or `null`) |
| `GET` | `/tickets/{id}` | re-check one ticket right before posting | `handled` (truthy when a decision already exists) |
| `POST` | `/tickets/{id}/reply` | send the answer to the customer | none (a 2xx is enough) |
| `POST` | `/tickets/{id}/handoff` | pass the ticket to the human support team | none |
| `POST` | `/tickets/{id}/close` | close a ticket without a reply (spam, empty) | none |
| `POST` | `/practice/reset` | `agent reset`: re-open the tickets of a sandbox helpdesk | printed as returned |

### Listing tickets

`GET /tickets?limit=10&status=open[&cursor=<cursor>]`

The client always asks for pages of 10 with `status=open`, and follows `next_cursor` (passed back as `cursor`) until it
is missing or `null`. `status=all` is also supported by the client method but the agent does not use it.

### Ticket object

The client copies these fields into its `Ticket` model; missing ones default to an empty string.

```json
{
  "id": "T1042",
  "received_at": "2026-11-18T09:00:00+00:00",
  "channel": "email",
  "customer_plan": "Basis",
  "subject": "Medewerker toevoegen",
  "body": "Hoe voeg ik een nieuwe medewerker toe aan ons rooster?",
  "handled": false
}
```

`handled` is only read from `GET /tickets/{id}`.

### Labelled example (`GET /examples`)

Used for the labelled evaluation only; no decision is ever posted for an example. Each entry has the ticket fields
above plus a `label`:

```json
{
  "id": "E01",
  "subject": "Extra location",
  "body": "We are opening a second shop. How do we add it?",
  "label": {
    "language": "en",
    "category": "question",
    "priority": "P4",
    "action": "reply",
    "reason": "How-to question answered by F07."
  }
}
```

`reason` may name help-centre sections as `F` plus two digits (for example `F07`); the evaluator uses them as the
expected sections. The `/examples` endpoint is optional for running the agent, but `agent eval` needs it for its
reference set.

## Posting a decision

`POST /tickets/{id}/{action}` with `action` one of `reply`, `handoff`, `close`. The client refuses any other action
before sending anything. The body is built by the pipeline:

```json
{
  "language": "nl",
  "category": "question",
  "priority": "P4",
  "reason": "How-to question answered by F02.",
  "draft_reply": "Hoi, ga naar Personen → Persoon toevoegen ...",
  "confidence": 0.93
}
```

| Field | Sent for | Values |
|---|---|---|
| `language` | all actions | `nl`, `en` or `de`: the language of the customer's message |
| `category` | all actions | `bug`, `billing`, `feature_request`, `question` or `other` |
| `priority` | all actions | `P1` (most urgent) to `P4` |
| `reason` | all actions | one or two sentences on why this category, priority and action |
| `draft_reply` | `reply` | the answer, in the customer's language |
| `handoff_note` | `handoff` | what the support agent needs to know, in English |
| `confidence` | all actions | number from 0 to 1 (0.0 when the model's value was invalid) |

## Errors and how the client reacts

Error bodies are expected as `{"error": "<code>", "message": "...", "problems": ["..."]}`; all three keys are optional
and a non-JSON body is tolerated.

| Status | Client exception | Behaviour |
|---|---|---|
| 2xx | | success; an empty body is treated as `{}` |
| 400, 401 | `FatalError` | configuration problem (key or account header); not retried, the run stops |
| 404 | `NotFound` | unknown path or ticket; not retried |
| 409 | `AlreadyHandled` | the ticket already has a decision; never retried, the ticket is marked done locally |
| 422 | `ValidationFailed` | the body was rejected (`problems` lists why); not retried |
| 429 | | wait the `Retry-After` header (seconds, plus 0.1 s; 1.1 s if absent or invalid), then retry. After more than 10 rate-limit responses for one request: `Unavailable` |
| 503 | | retry with exponential backoff: 0.5 s, 1 s, 2 s, 4 s, then 8 s, each plus up to 50% jitter. After 6 failed attempts: `Unavailable` |
| other | `HelpdeskError` | raised as is |

Network errors and timeouts:

- On a `GET` (and on `/practice/reset`) they are retried like a 503.
- On a decision `POST` they are never blindly re-sent, because the server may have stored the decision before the
  connection dropped. The client first calls `GET /tickets/{id}`: if `handled` is true the decision counts as
  delivered; otherwise it posts again, up to 6 attempts in total, then raises `Unavailable`.

The client also spaces its own calls at most 4 per second, so a server limit of 5 per second is rarely reached.

## Trying it by hand

```bash
export HELPDESK_URL=https://helpdesk.example.com/api
KEY=...                         # HELPDESK_API_KEY
ME=you@example.com              # HELPDESK_ACCOUNT_EMAIL
AUTH=(-H "Authorization: Bearer $KEY" -H "X-Account-Email: $ME")

curl -s "${AUTH[@]}" "$HELPDESK_URL/status"
curl -s "${AUTH[@]}" "$HELPDESK_URL/tickets?limit=10&status=open"
curl -s -X POST "${AUTH[@]}" -H "Content-Type: application/json" \
  -d '{"language":"nl","category":"question","priority":"P4","reason":"FAQ F02","draft_reply":"Hoi, ...","confidence":0.9}' \
  "$HELPDESK_URL/tickets/T1042/reply"
```
