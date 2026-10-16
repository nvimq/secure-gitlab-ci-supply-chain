#!/usr/bin/env bash
# scripts/check-prereqs.sh - Verify required tools for demo, test, and lint
set -euo pipefail

MISSING=0

check_tool() {
  local tool="$1"
  local install_hint="$2"
  local version_cmd="${3:-}"

  if command -v "$tool" >/dev/null 2>&1; then
    local version="installed"
    if [ -n "$version_cmd" ]; then
      version=$(eval "$version_cmd" 2>/dev/null | head -n 1 || echo "installed")
    fi
    printf "  [OK] %-18s (%s)\n" "$tool" "$version"
  else
    printf "  [MISSING] %-14s -> install: %s\n" "$tool" "$install_hint"
    MISSING=1
  fi
}

echo "Checking required tools for secure-gitlab-ci-supply-chain..."

check_tool "docker" "brew install --cask docker" "docker --version"
check_tool "gitlab-ci-local" "brew install gitlab-ci-local (or npm install -g gitlab-ci-local)" "gitlab-ci-local --version"
check_tool "gitleaks" "brew install gitleaks" "gitleaks version"
check_tool "trivy" "brew install trivy" "trivy --version | head -n 1"
check_tool "syft" "brew install syft" "syft --version"
check_tool "cosign" "brew install cosign" "cosign version 2>&1 | grep 'GitVersion:' | awk '{print \$2}'"
check_tool "python3" "brew install python3" "python3 --version"
check_tool "shellcheck" "brew install shellcheck" "shellcheck --version | grep 'version:'"
check_tool "yamllint" "brew install yamllint" "yamllint --version"
check_tool "actionlint" "brew install actionlint" "actionlint -version"
check_tool "hadolint" "brew install hadolint" "hadolint --version"
check_tool "ruff" "brew install ruff" "ruff --version"

echo ""
echo "Checking Docker daemon connectivity..."
if command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1; then
    printf "  [OK] Docker daemon is running and reachable\n"
  else
    printf "  [MISSING] Docker daemon is not reachable (start Docker Desktop or dockerd)\n"
    MISSING=1
  fi
fi

if [ "$MISSING" -ne 0 ]; then
  echo ""
  echo "Prerequisite check failed. Please install missing tools and retry."
  exit 1
fi

echo ""
echo "All prerequisites satisfied."
