# Makefile - Supply Chain Security GitLab CI Reference Implementation
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c

.DEFAULT_GOAL := help

REGISTRY_NAME := sgc-local-registry
REGISTRY_PORT := 5577
REGISTRY_HOST := localhost:$(REGISTRY_PORT)
CLEAN_IMAGE := $(REGISTRY_HOST)/sgc-clean-app:latest
VULN_IMAGE := $(REGISTRY_HOST)/sgc-vulnerable-app:latest
TAMPERED_IMAGE := $(REGISTRY_HOST)/sgc-tampered:latest

.PHONY: all help prereqs prereqs-lint prereqs-test prereqs-demo test demo lint clean clean-cache registry-start registry-stop keygen-runtime

all: help

help: ## Show this help message
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "%s - %s\n", $$1, $$2}'

prereqs: ## Check every tool used by lint, test and demo
	@scripts/check-prereqs.sh all

prereqs-lint prereqs-test prereqs-demo: prereqs-%:
	@scripts/check-prereqs.sh $*

lint: prereqs-lint ## Run linters on Python, Dockerfiles, YAML, workflows, and shell scripts
	@echo ">>> [1/5] Linting Python source files with ruff..."
	ruff check .
	@echo ">>> [2/5] Linting Dockerfile (clean-app; vulnerable-app excluded due to intentional CVE baseline)..."
	hadolint apps/clean-app/Dockerfile
	@echo ">>> [3/5] Linting shell scripts with shellcheck..."
	shellcheck scripts/*.sh
	@echo ">>> [4/5] Linting YAML files with yamllint..."
	yamllint -c .yamllint .
	@echo ">>> [5/5] Linting GitHub Actions workflows with actionlint..."
	actionlint .github/workflows/*.yml

test: prereqs-test lint ## Run unit tests, template validation, and gitleaks scans
	@echo ">>> [1/3] Running Python unit tests for policy gate..."
	python3 -m unittest discover -s tests -v
	@echo ">>> [2/3] Validating GitLab CI pipeline configurations..."
	gitlab-ci-local --file templates/pipeline.yml --preview > /dev/null
	gitlab-ci-local --file .gitlab-ci.clean.yml --list
	gitlab-ci-local --file .gitlab-ci.vulnerable.yml --list
	@echo ">>> [3/3] Scanning repository for leaked secrets with Gitleaks..."
	gitleaks detect --source . --no-banner
	gitleaks detect --source . --no-git --no-banner
	@echo "=============================================================================="
	@echo ">>> ALL TESTS AND VALIDATIONS PASSED <<<"

registry-start: ## Start isolated local OCI registry on port 5577
	@if docker ps --filter "name=$(REGISTRY_NAME)" --format '{{.Names}}' | grep -q "$(REGISTRY_NAME)"; then \
		echo "Registry $(REGISTRY_NAME) is already running."; \
	else \
		echo "Starting local OCI registry container $(REGISTRY_NAME) on port $(REGISTRY_PORT)..."; \
		docker run -d --rm --name $(REGISTRY_NAME) -p $(REGISTRY_PORT):5000 registry:2 >/dev/null; \
		sleep 1; \
	fi

registry-stop: ## Stop local OCI registry
	@if docker ps --filter "name=$(REGISTRY_NAME)" --format '{{.Names}}' | grep -q "$(REGISTRY_NAME)"; then \
		echo "Stopping registry container $(REGISTRY_NAME)..."; \
		docker stop $(REGISTRY_NAME) >/dev/null 2>&1 || true; \
	fi

keygen-runtime: ## Generate ephemeral Cosign keypair for local signing (gitignored)
	@if [ ! -f "cosign.key" ] || [ ! -f "cosign.pub" ]; then \
		echo "Generating ephemeral Cosign keypair..."; \
		COSIGN_PASSWORD="" cosign generate-key-pair >/dev/null 2>&1; \
		chmod 600 cosign.key; \
	fi

demo: prereqs-demo clean registry-start keygen-runtime ## Run full supply chain demonstration (clean app pass vs vulnerable app fail)
	@if [ -d "$$HOME/Library/Caches/trivy/db" ] && [ ! -d ".trivycache/db" ]; then \
		mkdir -p .trivycache; \
		cp -R "$$HOME/Library/Caches/trivy/db" .trivycache/db; \
	elif [ -d "$$HOME/.cache/trivy/db" ] && [ ! -d ".trivycache/db" ]; then \
		mkdir -p .trivycache; \
		cp -R "$$HOME/.cache/trivy/db" .trivycache/db; \
	fi
	@echo "=============================================================================="
	@echo "STEP 1: RUNNING PIPELINE AGAINST CLEAN APPLICATION"
	@echo "=============================================================================="
	@echo "Running gitlab-ci-local on .gitlab-ci.clean.yml..."
	gitlab-ci-local \
		--force-shell-executor \
		--variable APP_IMAGE=$(CLEAN_IMAGE) \
		--file .gitlab-ci.clean.yml
	@echo ""
	@echo ">>> Verifying clean application artifacts..."
	@test -f sbom.cdx.json && echo "[+] CycloneDX SBOM verified: sbom.cdx.json"
	@test -f policy-gate-summary.json && echo "[+] Policy gate summary verified: policy-gate-summary.json"
	@echo "[+] Verifying Cosign cryptographic signature on registry image..."
	cosign verify --key cosign.pub --allow-http-registry --allow-insecure-registry $(CLEAN_IMAGE)
	@echo "[+] Clean app signature verification SUCCEEDED."
	@echo ""
	@echo "=============================================================================="
	@echo "STEP 2: TESTING TAMPERED / UNSIGNED IMAGE VERIFICATION FAILURE"
	@echo "=============================================================================="
	@echo "Pushing unsigned image $(TAMPERED_IMAGE) to simulate supply chain tampering..."
	docker tag alpine:latest $(TAMPERED_IMAGE)
	docker push $(TAMPERED_IMAGE) >/dev/null 2>&1
	@echo "Attempting Cosign signature verification on unsigned image (MUST FAIL)..."
	@if cosign verify --key cosign.pub --allow-http-registry --allow-insecure-registry $(TAMPERED_IMAGE) 2>/dev/null; then \
		echo "ERROR: Unsigned image verified! Verification gate failure expected."; exit 1; \
	else \
		echo "[+] Tampered/unsigned image signature verification FAILED as expected (Error: no signatures found)."; \
	fi
	@echo ""
	@echo "=============================================================================="
	@echo "STEP 3: RUNNING PIPELINE AGAINST VULNERABLE APPLICATION (POLICY GATE FAILURE)"
	@echo "=============================================================================="
	@echo "Materializing synthetic fake secret at runtime in apps/vulnerable-app/.env.planted..."
	@echo "SLACK_WEBHOOK=https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX" > apps/vulnerable-app/.env.planted
	@echo "Executing gitlab-ci-local on .gitlab-ci.vulnerable.yml (EXPECTED TO FAIL AT GATE)..."
	@if gitlab-ci-local \
		--force-shell-executor \
		--variable APP_IMAGE=$(VULN_IMAGE) \
		--file .gitlab-ci.vulnerable.yml; then \
		echo "ERROR: Vulnerable pipeline unexpectedly succeeded!"; \
		rm -f apps/vulnerable-app/.env.planted; \
		exit 1; \
	else \
		echo "[+] Vulnerable app pipeline FAILED at policy:gate job as expected!"; \
		rm -f apps/vulnerable-app/.env.planted; \
	fi
	@echo ""
	@echo "=============================================================================="
	@echo ">>> DEMO COMPLETE: ALL CONTRASTS AND POLICY GATES VERIFIED SUCCESSFULLY <<<"
	@echo "=============================================================================="

clean: registry-stop ## Remove test containers, runtime keys, and build artifacts
	@echo "Cleaning up local artifacts and containers..."
	@rm -f cosign.key cosign.pub
	@rm -f gitleaks-report.json trivy-*-report.json sbom.cdx.json policy-gate-summary.json
	@rm -f apps/vulnerable-app/.env.planted apps/vulnerable-app/.env*
	@rm -rf .gitlab-ci-local
	@docker rmi $(CLEAN_IMAGE) $(VULN_IMAGE) $(TAMPERED_IMAGE) >/dev/null 2>&1 || true
	@echo "Clean completed. Zero lingering resources."

clean-cache: ## Remove cached Trivy vulnerability database (.trivycache)
	@echo "Removing cached Trivy vulnerability database..."
	@rm -rf .trivycache
	@echo "Trivy cache removed."
