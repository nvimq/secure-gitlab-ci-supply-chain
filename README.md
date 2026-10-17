# Secure GitLab CI Supply Chain - Reference Implementation

> Reference implementation, not client code.

A reusable GitLab CI/CD supply chain security pipeline demonstrating secret detection, multi-layer vulnerability scanning, CycloneDX Software Bill of Materials (SBOM) generation, Sigstore Cosign cryptographic container signing and verification, and a centralized policy gate with time-bounded exception allowlisting.

---

## 1. What This Proves

- **Centralized policy gate without premature pipeline failure**: Scanners output structured JSON reports (`gitleaks-report.json`, `trivy-fs-report.json`, `trivy-image-report.json`) while `policy:gate` evaluates findings centrally against severity thresholds. Backed by `make demo` Step 1 and Step 3, and unit test `test_clean_reports_pass`.
- **Deterministic time-bounded exception waivers**: Waivers in `policy-exceptions.json` enforce mandatory expiration dates (`expires_on: YYYY-MM-DD`). Expired waivers are rejected by the gate. Backed by unit tests `test_expired_exception_fails_to_exempt` and `test_cli_expired_exceptions_fail`.
- **Reproducible security contrast between clean and vulnerable apps**: Clean application (`apps/clean-app`) passes all checks and is signed. Vulnerable application (`apps/vulnerable-app`) is blocked at `policy:gate` due to 5 CRITICAL vulnerabilities and 1 runtime-planted secret. Backed by `make demo` Step 1 and Step 3.
- **Tampered and unsigned image rejection**: Pushing an unsigned container image and attempting verification fails with `Error: no signatures found`. Backed by `make demo` Step 2.
- **Cryptographic signing and verification**: Container images are signed with Sigstore Cosign after image build and verified before release. Backed by `make demo` Step 1.

---

## 2. Architecture

```mermaid
graph TD
    Commit[GitLab Commit or MR] --> ScanStage[Stage: scan]
    ScanStage --> Gitleaks[gitleaks:scan<br/>Secret Detection]
    ScanStage --> TrivyFS[trivy:fs<br/>Source Manifest Vulnerabilities]
    ScanStage -.-> Sonar[sonarqube:scan<br/>Optional SAST: OFF by default]

    Commit --> BuildStage[Stage: build]
    BuildStage --> DockerBuild[build:image<br/>Build and Push Container to OCI Registry]

    DockerBuild --> SbomStage[Stage: sbom]
    SbomStage --> Syft[syft:sbom<br/>CycloneDX SBOM Generation]
    SbomStage --> TrivyImage[trivy:image<br/>Container OS and Layer Vulnerabilities]

    DockerBuild --> SignStage[Stage: sign]
    SignStage --> CosignSign[cosign:sign<br/>Cryptographic Signature on Registry Image]

    Gitleaks -.->|gitleaks-report.json| GateStage[Stage: gate]
    TrivyFS -.->|trivy-fs-report.json| GateStage
    TrivyImage -.->|trivy-image-report.json| GateStage
    GateStage --> PolicyGate[policy:gate<br/>Python Stdlib Policy Evaluator]

    PolicyGate -->|Pass or Fail Decision| GateDecision{Gate Check}
    GateDecision -->|Violations Found| FailPipeline[FAIL Pipeline and Block Release]
    GateDecision -->|Threshold Met or Waived| VerifyStage[Stage: verify]

    VerifyStage --> CosignVerify[cosign:verify<br/>Signature and Integrity Verification]
    CosignVerify --> Deployment[Ready for Admission Control or Deployment]
```

Detailed architectural specifications, data flow diagrams, and exception schema definitions are documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## 3. Quickstart

### Prerequisites
Run the prerequisite verification script to ensure all local tools are present:
```bash
make prereqs
```
Each target checks only what it uses (`scripts/check-prereqs.sh lint|test|demo`); `make prereqs` checks all of them:

- `make lint`: `ruff`, `hadolint`, `shellcheck`, `yamllint`, `actionlint`
- `make test` (runs lint first): the lint tools plus `python3`, `gitlab-ci-local`, `gitleaks`
- `make demo`: `docker` (daemon running), `gitlab-ci-local`, `gitleaks`, `trivy`, `syft`, `cosign`, `python3`

> **Network Access Notice**: `make demo` requires network connectivity on its initial execution to download base container images (`python:3.11-alpine`, `alpine:3.10`, `registry:2`, `alpine:latest`) and fetch the Trivy vulnerability database.
>
> **Offline Execution**: Trivy stores its database in `.trivycache/db`. Once populated, you can run offline reruns using:
> ```bash
> TRIVY_SKIP_DB_UPDATE=true make demo
> ```
> To clear the database cache, run `make clean-cache`. Regular `make clean` preserves `.trivycache` so cached databases remain usable.

### Fast Verification
```bash
# 1. Run linters, unit tests, and pipeline schema validation
make test

# 2. Run full end-to-end supply chain contrast demonstration
make demo

# 3. Clean up test containers, runtime keys, and build artifacts
make clean
```

### Real Output: `make test`
```
$ make test
Checking prerequisites for secure-gitlab-ci-supply-chain (profile: test)...
  ruff            [OK] (ruff 0.17.1)
  hadolint        [OK] (2.15.1)
  shellcheck      [OK] (0.11.0)
  yamllint        [OK] (1.38.0)
  actionlint      [OK] (1.7.12)
  python3         [OK] (3.15.0)
  gitlab-ci-local [OK] (4.73.0)
  gitleaks        [OK] (8.30.1)
All prerequisites satisfied for profile 'test'.
(the lint profile is checked again, then:)
>>> [1/5] Linting Python source files with ruff...
All checks passed!
>>> [2/5] Linting Dockerfile (clean-app; vulnerable-app excluded due to intentional CVE baseline)...
>>> [3/5] Linting shell scripts with shellcheck...
>>> [4/5] Linting YAML files with yamllint...
>>> [5/5] Linting GitHub Actions workflows with actionlint...
>>> [1/3] Running Python unit tests for policy gate...
Ran 16 tests in 0.198s
OK
>>> [2/3] Validating GitLab CI pipeline configurations...
>>> [3/3] Scanning repository for leaked secrets with Gitleaks...
0 leaks found
>>> ALL TESTS AND VALIDATIONS PASSED <<<
```

### Real Output: `make demo`
```
$ make demo
STEP 1: RUNNING PIPELINE AGAINST CLEAN APPLICATION
Running gitlab-ci-local on .gitlab-ci.clean.yml...
PASS  gitleaks:scan
PASS  trivy:fs
PASS  build:image
PASS  trivy:image
PASS  syft:sbom
PASS  cosign:sign
PASS  policy:gate
PASS  cosign:verify
[+] CycloneDX SBOM verified: sbom.cdx.json
[+] Policy gate summary verified: policy-gate-summary.json
[+] Clean app signature verification SUCCEEDED.

STEP 2: TESTING TAMPERED / UNSIGNED IMAGE VERIFICATION FAILURE
Pushing unsigned image localhost:5577/sgc-tampered:latest to simulate supply chain tampering...
[+] Tampered/unsigned image signature verification FAILED as expected (Error: no signatures found).

STEP 3: RUNNING PIPELINE AGAINST VULNERABLE APPLICATION (POLICY GATE FAILURE)
Materializing synthetic fake secret at runtime in apps/vulnerable-app/.env.planted...
FAIL  policy:gate
VERDICT: FAILED (5 blocking vulnerabilities, 1 blocking secrets)
[+] Vulnerable app pipeline FAILED at policy:gate job as expected!
>>> DEMO COMPLETE: ALL CONTRASTS AND POLICY GATES VERIFIED SUCCESSFULLY <<<
```

---

## 4. Repo Layout

```
secure-gitlab-ci-supply-chain/
├── Makefile                     # Standard entry points: help, prereqs, lint, test, demo, clean, clean-cache
├── .editorconfig                # Indentation and encoding settings
├── .gitignore                   # Ignores runtime keys, cache dirs, planted secrets, reports
├── .gitleaks.toml               # Gitleaks rule configuration and test fixture allowlist
├── .tool-versions               # Pinned Python and Node tool versions
├── .yamllint                    # YAML lint configuration with relaxed line lengths
├── LICENSE                      # MIT license
├── README.md                    # This document
├── SECURITY.md                  # Security and disclosure policy
├── .github/
│   ├── actions/setup-tools/     # Composite action that installs scanners, signing tools and linters for CI
│   └── workflows/ci.yml         # CI: lint and test on push and pull request; full demo only on manual dispatch
├── apps/
│   ├── clean-app/               # Secure microservice: non-root user, clean dependencies, Dockerfile
│   └── vulnerable-app/          # Intentionally vulnerable sample: outdated pillow/urllib3, alpine:3.10
├── docs/
│   ├── ARCHITECTURE.md          # Architecture specification, stage matrix, exception ledger format
│   ├── adoption-guide.md        # Downstream project onboarding and template inclusion patterns
│   └── threat-model.md          # Threat matrix, signing boundaries, and admission control guide
├── examples/
│   ├── clean-app-gitlab-ci.yml  # Downstream pipeline configuration for clean microservices
│   ├── policy-exceptions.json   # Sample policy exception ledger with active and expired rules
│   ├── remote-include-example.yml # Remote template inclusion example
│   └── vulnerable-app-gitlab-ci.yml # Downstream pipeline configuration demonstrating gate rejection
├── scripts/
│   ├── check-prereqs.sh         # Prerequisite checker verifying all 12 tools and Docker daemon
│   └── policy_gate.py           # Zero-dependency Python standard library security policy gate
├── templates/
│   ├── cosign.yml               # Reusable template for container image signing and verification
│   ├── gitleaks.yml             # Reusable template for secret detection
│   ├── pipeline.yml             # Composed end-to-end supply chain security pipeline
│   ├── policy-gate.yml          # Reusable template for centralized policy evaluation
│   ├── sbom.yml                 # Reusable template for Syft CycloneDX SBOM generation
│   ├── sonarqube.yml            # Optional SAST template (disabled by default)
│   └── trivy.yml                # Reusable template for filesystem and image vulnerability scans
└── tests/
    ├── test_policy_gate.py      # Unit tests for policy gate evaluation logic and CLI
    └── fixtures/                # Synthetic scan reports and exception ledgers for testing
```

---

## 5. Design Decisions

- **Centralized policy gate (`scripts/policy_gate.py`) rather than early exit per scanner**:
  - *Why*: Allows developers and security teams to view the full posture (vulnerabilities and secrets together) in a unified summary artifact (`policy-gate-summary.json`).
  - *Tradeoff*: Pipeline jobs run even if an earlier scan detected an issue, consuming slightly more runner compute during scan stages.
- **Standard library Python evaluator with zero third-party dependencies**:
  - *Why*: Executes reliably across lightweight container images (`python:3.11-alpine`) or developer workstations without needing virtualenv or pip installs.
  - *Tradeoff*: Parsing and evaluation logic must be maintained in-tree rather than relying on external policy engines like Open Policy Agent (OPA).
- **Pinned, time-bounded exception ledger (`policy-exceptions.json`) rather than unversioned tool ignore files**:
  - *Why*: Replaces unstructured `.trivyignore` files with auditable entries requiring ticket numbers, reasons, and mandatory expiration dates enforced by the gate.
  - *Tradeoff*: Waivers require active maintenance and explicit renewal tickets before expiration dates arrive.
- **Ephemeral local registry and Cosign keypair for self-contained demonstration**:
  - *Why*: Enables immediate local execution without cloud KMS access, external container registries, or paid services.
  - *Tradeoff*: Uses HTTP transport (`--allow-http-registry`) and local file keys; production pipelines should use TLS registries and Sigstore OIDC keyless signing or cloud KMS.

---

## 6. STATUS

| Command | Result | Date |
| :--- | :--- | :--- |
| `make prereqs` (profile all) | All 12 tools OK, Docker daemon reachable | 2026-10-17 |
| `make clean` | Exited 0, local artifacts and test registry removed | 2026-10-17 |
| `make demo` | Exited 0, all 3 contrast and tampering steps passed | 2026-10-17 |
| `TRIVY_SKIP_DB_UPDATE=true make demo` | Exited 0, offline-style run verified with cached DB | 2026-10-17 |
| `make test` | Exited 0, 16 unit tests, preview, and scans passed | 2026-10-17 |
| `make lint` | Exited 0, ruff, hadolint, shellcheck, yamllint, actionlint passed | 2026-10-17 |
| `gitleaks detect --source . --no-git --no-banner` | Exited 0, 0 leaks found in working tree | 2026-10-17 |
| `gitleaks detect --source . --no-banner` | Exited 0, 13 commits scanned, 0 leaks found in history | 2026-10-17 |
| `actionlint .github/workflows/*.yml` | Exited 0, workflow syntax and action references valid | 2026-10-17 |

### Not Verified
- GitHub Actions workflow execution on GitHub hosted runners (validated locally with actionlint and yamllint; not executed on GitHub).
- Keyless Sigstore OIDC signing with Fulcio and Rekor (documented in `templates/cosign.yml` and `docs/ARCHITECTURE.md`; requires public Sigstore or corporate infrastructure and was not run locally).
- SonarQube SAST scanning with an external server (template `templates/sonarqube.yml` disabled by default via `ENABLE_SONARQUBE: "false"`; requires an active SonarQube instance).

---

## 7. Limitations

- **Network access on initial run**: `make demo` requires network access on its initial run to pull base container images (`python:3.11-alpine`, `alpine:3.10`, `registry:2`, `alpine:latest`) and download the Trivy vulnerability database. Once downloaded, cached database files in `.trivycache` support offline reruns via `TRIVY_SKIP_DB_UPDATE=true make demo`.
- **Intentional vulnerable baseline**: `apps/vulnerable-app/Dockerfile` intentionally uses `alpine:3.10` and outdated libraries (`pillow==8.1.0`, `urllib3==1.26.4`) to produce reproducible CRITICAL vulnerabilities for gate failure demonstration. It is excluded from hadolint checks for this reason.
- **Local registry on localhost**: The demonstration runs an ephemeral local OCI registry container on port 5577 using plaintext HTTP. Production deployments must use TLS registries with proper authentication.
- **Ephemeral Cosign keypair**: Keys (`cosign.key`, `cosign.pub`) are generated on the fly for local demonstration. Production deployments should use Sigstore OIDC keyless signing or cloud KMS.
- **Sample secret materialization**: A synthetic Slack webhook is planted into `apps/vulnerable-app/.env.planted` at runtime during `make demo` Step 3 and removed immediately upon completion. It is never committed to git.
- **Admission control**: Container signature verification in this pipeline occurs at CI stage (`cosign:verify`). In Kubernetes clusters, verification should also occur at admission time via Kyverno or policy-controller.

---

## 8. License

MIT License. See [LICENSE](LICENSE) for details.

Reference implementation, not client code.
