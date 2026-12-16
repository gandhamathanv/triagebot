.DEFAULT_GOAL := help
.PHONY: help install env test test-v status dry-run run reset eval eval-fresh redteam redteam-list redteam-fresh logs last-log clean-cache check

TAG    ?= latest
LIMIT  ?=
TICKET ?=

RUN_ARGS = $(if $(LIMIT),--limit $(LIMIT)) $(foreach t,$(TICKET),--ticket $(t))

help: ## Show this list
	@echo "TriageBot: AI support-ticket triage agent"
	@echo ""
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  make %-14s %s\n", $$1, $$2}'
	@echo ""
	@echo "Options: TAG=name (eval)  LIMIT=n  TICKET=\"T005 T003\" (dry-run, run)"

install: ## Install dependencies (uv sync)
	uv sync

env: ## Create .env from .env.example if it does not exist
	@test -f .env && echo ".env already exists, left unchanged" || (cp .env.example .env && echo "Created .env: now fill in HELPDESK_URL, HELPDESK_API_KEY, HELPDESK_ACCOUNT_EMAIL, GEMINI_API_KEY")

test: ## Run the offline tests (no network, no quota)
	uv run pytest -q

test-v: ## Run the offline tests, verbose
	uv run pytest -v

status: ## Show helpdesk mode and open/handled ticket counts (read-only)
	uv run agent status

dry-run: ## Decide and log every open ticket, send nothing
	uv run agent run --dry-run $(RUN_ARGS)

run: ## Handle all open tickets for real (one decision each)
	uv run agent run $(RUN_ARGS)

reset: ## Re-open the sandbox tickets and clear the local journal (asks first)
	@echo "This re-opens ALL sandbox tickets in the helpdesk and clears the local journal."
	@read -p "Type 'reset' to continue: " ans; [ "$$ans" = "reset" ] || (echo "Aborted."; exit 1)
	uv run agent reset

eval: ## Labelled eval, cached model answers (TAG=name -> eval/results/NAME.md)
	uv run agent eval --tag $(TAG)

eval-fresh: ## Labelled eval, always call the model (uses quota)
	uv run agent eval --tag $(TAG) --no-cache

redteam-list: ## List the 47 red-team cases (no model calls)
	uv run python eval/redteam.py --list

redteam: ## Run the red-team (cached; never posts to the helpdesk)
	uv run python eval/redteam.py

redteam-fresh: ## Run the red-team with fresh model calls (uses quota)
	uv run python eval/redteam.py --no-cache --tag redteam-fresh

logs: ## List run logs, newest last
	@ls -1 logs/

last-log: ## Print the newest log file, pretty-printed
	@f=$$(ls -1t logs/*.jsonl | head -1); echo "$$f"; python3 -c "import json,sys; [print(json.dumps(json.loads(l), ensure_ascii=False, indent=2)) for l in open(sys.argv[1])]" "$$f"

clean-cache: ## Clear only the cached model answers (keeps the crash journal)
	@test -f .state/agent.sqlite && sqlite3 .state/agent.sqlite "DELETE FROM llm_cache;" && echo "LLM cache cleared. The next eval/run will use real quota." || echo "No .state/agent.sqlite yet"

check: test redteam-list ## Quick offline check: tests plus red-team case list
