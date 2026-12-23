.DEFAULT_GOAL := help
PY ?= python3
EXPORT := PYTHONPATH=src

.PHONY: help install run-api migrate test test-postgres coverage lint audit lock demo pki tls-server tls-client clean

help: ## Show commands
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  %-14s %s\n",$$1,$$2}'

install: ## Install project with development tools
	$(PY) -m pip install -e '.[dev]'

run-api: ## Start the relay on loopback (development settings)
	secure-chat-api

migrate: ## Create or upgrade the database schema
	secure-chat-admin migrate

test: ## Run automated security and behavior tests (SQLite)
	$(EXPORT) $(PY) -m pytest -q

test-postgres: ## Run the tests against a throwaway PostgreSQL container
	docker run -d --rm --name sc-test-pg -e POSTGRES_PASSWORD=test-only-password -p 127.0.0.1:55432:5432 postgres:17-alpine
	until docker exec sc-test-pg pg_isready -U postgres -q; do sleep 1; done
	SECURE_CHAT_TEST_DATABASE_URL=postgresql+psycopg://postgres:test-only-password@127.0.0.1:55432/postgres $(EXPORT) $(PY) -m pytest -q; status=$$?; docker stop sc-test-pg >/dev/null; exit $$status

coverage: ## Run the tests with branch coverage
	$(EXPORT) $(PY) -m pytest -q --cov --cov-report=term

lint: ## Run Ruff (lint and format check) and mypy
	ruff check .
	ruff format --check .
	mypy --strict src scripts/ai_review.py scripts/ai_review_eval.py

audit: ## Run source and dependency checks
	bandit -q -r src
	pip-audit
	pip-audit -r requirements/dev.txt --disable-pip --require-hashes
	pip-audit -r requirements/build.txt --disable-pip --require-hashes

lock: ## Re-pin the container's dependencies with hashes (needs uv)
	uv pip compile pyproject.toml --extra server --universal --python-version 3.12 --generate-hashes --no-header --quiet -o requirements/runtime.txt
	printf 'setuptools>=77\n' | uv pip compile - --universal --python-version 3.12 --generate-hashes --no-header --quiet -o requirements/build.txt
	uv pip compile pyproject.toml --all-extras -c requirements/runtime.txt --universal --python-version 3.12 --generate-hashes --no-header --quiet -o requirements/dev.txt

demo: ## Run the complete in-process Alice/Bob demo
	$(EXPORT) $(PY) scripts/demo_in_process.py

pki: ## Generate local TLS-lab certificates
	bash tls_lab/pki/make_pki.sh

tls-server: pki ## Start Bob's one-exchange TLS 1.3/mTLS peer
	$(EXPORT) $(PY) -m secure_chat_foundation.tls_lab.cli serve --cert tls_lab/pki/out/bob.crt --key tls_lab/pki/out/bob.key --ca tls_lab/pki/out/root-ca.crt

tls-client: ## Connect Alice to Bob's TLS peer
	$(EXPORT) $(PY) -m secure_chat_foundation.tls_lab.cli connect --connect-host 127.0.0.1 --server-name bob.local --cert tls_lab/pki/out/alice.crt --key tls_lab/pki/out/alice.key --ca tls_lab/pki/out/root-ca.crt

clean: ## Remove generated local artifacts
	rm -rf .pytest_cache .ruff_cache .mypy_cache .local-state tls_lab/pki/out secure_chat.db
