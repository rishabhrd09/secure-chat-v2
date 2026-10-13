.DEFAULT_GOAL := help
PY ?= python3
EXPORT := PYTHONPATH=src

.PHONY: help install run-api test lint audit demo pki tls-server tls-client clean

help: ## Show commands
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  %-14s %s\n",$$1,$$2}'

install: ## Install project with development tools
	$(PY) -m pip install -e '.[dev]'

run-api: ## Start the FastAPI ciphertext relay on loopback
	$(EXPORT) $(PY) -m uvicorn secure_chat_foundation.api.app:app --host 127.0.0.1 --port 8000

test: ## Run automated security and behavior tests
	$(EXPORT) $(PY) -m pytest -q

lint: ## Run Ruff and mypy
	ruff check .
	mypy src

audit: ## Run source and dependency checks
	bandit -q -r src
	pip-audit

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
