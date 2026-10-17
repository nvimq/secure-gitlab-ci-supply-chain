#!/usr/bin/env bash
# Check that the tools a make target needs are installed.
#
#   scripts/check-prereqs.sh [lint|test|demo|scan|all]     (default: all)
#
# lint: what `make lint` runs.   test: what `make test` runs.
# demo: what `make demo` runs (cluster and container tools are only needed here).
# scan: what the gitleaks targets run.   all: every profile.
set -euo pipefail

profile="${1:-all}"
case "${profile}" in
  lint|test|demo|scan|all) ;;
  *)
    echo "usage: $0 [lint|test|demo|scan|all]" >&2
    exit 2
    ;;
esac

missing=0

# wanted <profile>...: true when the selected profile is one of the arguments (or all).
wanted() {
  [[ "${profile}" == "all" ]] && return 0
  local p
  for p in "$@"; do
    [[ "${p}" == "${profile}" ]] && return 0
  done
  return 1
}

# check_tool "<profiles>" <tool> "<install hint>" "<version command>"
check_tool() {
  local profiles="$1" tool="$2" install_cmd="$3" ver_cmd="$4"
  # shellcheck disable=SC2086
  wanted ${profiles} || return 0
  if ! command -v "${tool}" >/dev/null 2>&1; then
    printf "  %-15s [MISSING] -> install: %s\n" "${tool}" "${install_cmd}"
    missing=$((missing + 1))
    return 0
  fi
  local version
  version=$(eval "${ver_cmd}" 2>&1 | head -n 1) || true
  printf "  %-15s [OK] (%s)\n" "${tool}" "${version}"
}

# docker daemon must be reachable for the demo profile
check_docker_daemon() {
  wanted demo || return 0
  command -v docker >/dev/null 2>&1 || return 0
  if docker info >/dev/null 2>&1; then
    printf "  %-15s [OK] (daemon reachable)\n" "docker daemon"
  else
    printf "  %-15s [MISSING] -> ensure Docker Desktop / daemon is running\n" "docker daemon"
    missing=$((missing + 1))
  fi
}

echo "Checking prerequisites for secure-gitlab-ci-supply-chain (profile: ${profile})..."

check_tool "lint test" "ruff" "brew install ruff" "ruff --version"
check_tool "lint test" "hadolint" "brew install hadolint" "hadolint --version | awk '{print \$NF}'"
check_tool "lint test" "shellcheck" "brew install shellcheck" "shellcheck --version | awk '/version:/ {print \$2}'"
check_tool "lint test" "yamllint" "brew install yamllint" "yamllint --version | awk '{print \$NF}'"
check_tool "lint test" "actionlint" "brew install actionlint" "actionlint -version"
check_tool "test demo" "python3" "brew install python3" "python3 --version | awk '{print \$2}'"
check_tool "test demo" "gitlab-ci-local" "npm install -g gitlab-ci-local" "gitlab-ci-local --version"
check_tool "test demo" "gitleaks" "brew install gitleaks" "gitleaks version"
check_tool "demo" "docker" "brew install --cask docker" "docker --version | awk '{print \$3}' | tr -d ','"
check_tool "demo" "trivy" "brew install trivy" "trivy --version | head -n 1"
check_tool "demo" "syft" "brew install syft" "syft --version"
check_tool "demo" "cosign" "brew install cosign" "cosign version 2>&1 | awk '/GitVersion:/ {print \$2}'"
check_docker_daemon

if [ "${missing}" -ne 0 ]; then
  echo ""
  echo "Error: ${missing} required prerequisite(s) missing for profile '${profile}'." >&2
  exit 1
fi

echo "All prerequisites satisfied for profile '${profile}'."
