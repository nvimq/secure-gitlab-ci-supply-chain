# Secure GitLab CI Supply Chain - Reference Implementation

> **Notice**: Reference implementation, not client code. Built on public examples and open standards.

A production-grade, reusable GitLab CI/CD supply chain security pipeline implementing shift-left secret detection, multi-layer vulnerability scanning, independent CycloneDX Software Bill of Materials (SBOM) generation, Sigstore Cosign cryptographic container signing and verification, and a centralized, zero-dependency policy gate with time-bounded exception allowlisting.

---

## 1. Architecture Overview

```mermaid
graph TD
    Commit[GitLab Commit / MR] --> ScanStage[Stage: scan]
    ScanStage --> Gitleaks[gitleaks:scan<br/>Secret Detection]
    ScanStage --> TrivyFS[trivy:fs<br/>Source Manifest Vulnerabilities]
    ScanStage -.-> Sonar[sonarqube:scan<br/>Optional SAST - OFF by default]

    Commit --> BuildStage[Stage: build]
    BuildStage --> DockerBuild[build:image<br/>Build & Push Container to OCI Registry]

    DockerBuild --> SbomStage[Stage: sbom]
    SbomStage --> Syft[syft:sbom<br/>CycloneDX SBOM Generation]
    SbomStage --> TrivyImage[trivy:image<br/>Container OS & Layer Vulnerabilities]

    DockerBuild --> SignStage[Stage: sign]
    SignStage --> CosignSign[cosign:sign<br/>Cryptographic Signature on Registry Image]

    Gitleaks -.->|gitleaks-report.json| GateStage[Stage: gate]
    TrivyFS -.->|trivy-fs-report.json| GateStage
    TrivyImage -.->|trivy-image-report.json| GateStage
    GateStage --> PolicyGate[policy:gate<br/>Python Stdlib Policy Evaluator]

    PolicyGate -->|Pass / Fail Decision| GateDecision{Gate Check}
    GateDecision -->|Violations Found| FailPipeline[FAIL Pipeline & Block Release]
    GateDecision -->|Threshold Met / Waived| VerifyStage[Stage: verify]

    VerifyStage --> CosignVerify[cosign:verify<br/>Signature & Integrity Verification]
    CosignVerify --> Deployment[Ready for Admission Control / Deployment]
```

---

## 2. Reusable Templates (`templates/`)

All templates are designed to be included via standard GitLab CI `include: local:`, `include: project:`, or `include: remote:` syntax:

- **`templates/gitleaks.yml`**: High-speed secret scanning across commits and worktrees; emits `gitleaks-report.json`.
- **`templates/trivy.yml`**: Filesystem (`trivy:fs`) and container image (`trivy:image`) vulnerability scanning with `.trivyignore` support; emits standard Trivy JSON reports.
- **`templates/sbom.yml`**: Toolchain-independent CycloneDX JSON SBOM generator using Syft (`sbom.cdx.json`).
- **`templates/sonarqube.yml`**: Optional SAST scanner template, disabled by default via `ENABLE_SONARQUBE: "false"`. Requires zero servers for local execution.
- **`templates/cosign.yml`**: Signs container images using Cosign and verifies signatures against public keys or keyless Sigstore OIDC identities.
- **`templates/policy-gate.yml`**: Centralized security evaluator implemented by `scripts/policy_gate.py` (Python stdlib only) evaluating vulnerability severity thresholds and secrets with time-bounded expiration waivers.
- **`templates/pipeline.yml`**: Composing end-to-end pipeline wiring stages: `scan`, `build`, `sbom`, `sign`, `gate`, `verify`.

---

## 3. Quickstart (Under 5 Minutes)

### Prerequisites
- Docker (Docker Desktop or daemon)
- `gitlab-ci-local` (`npm install -g gitlab-ci-local`)
- Python 3.8+ (no pip dependencies required)
- `cosign`, `syft`, `trivy`, `gitleaks`

### Fast Verification
```bash
# 1. Run unit tests, template linting, and offline validation (1-2 seconds)
make test

# 2. Run end-to-end demonstration (clean app pass vs vulnerable app fail)
make demo

# 3. Clean up all test containers, runtime keys, and generated artifacts
make clean
```

---

## 4. What It Proves

1. **Shift-Left Security with Centralized Enforcement**:
   Scanners output structured reports without prematurely breaking pipelines. The centralized gate evaluates all scanner outputs concurrently, allowing security teams to review the full threat posture in a single summary.
2. **Deterministic Time-Bounded Waivers**:
   Waivers in `policy-exceptions.json` enforce strict expiration dates (`expires_on: YYYY-MM-DD`). Expired waivers are automatically rejected.
3. **Reproducible Contrast**:
   - `apps/clean-app`: Built on `python:3.11-alpine` under non-root UID 10001, passes all scans, generates valid CycloneDX SBOM, signs with Cosign, and passes the gate.
   - `apps/vulnerable-app`: Pinned to vulnerable libraries (`pillow==8.1.0`, `urllib3==1.26.4`) and unpatched base image (`alpine:3.10`), fails the gate with 5 CRITICAL vulnerabilities and 1 planted secret finding.
4. **Tamper Rejection**:
   Attempting to verify an unsigned or modified image fails with `Error: no signatures found`.

---

## 5. Limitations & Honest Boundaries

- **Local Registry vs Production OCI Registry**: The demo runs an ephemeral local OCI registry on port 5577 using HTTP (`--allow-http-registry`). Production environments should use TLS-secured registries (GitLab Container Registry, Harbor, AWS ECR).
- **Keyless Sigstore Verification**: The keyless Sigstore workflow (`id_tokens` with audience `sigstore`) is documented in `templates/cosign.yml` and `docs/threat-model.md`, but requires GitLab.com / Sigstore Fulcio and was not executed offline.
- **Admission Control**: Verification in this pipeline occurs in the CI pipeline (`cosign:verify`). In Kubernetes, enforcement should be duplicated at the admission controller level (e.g. Kyverno ClusterPolicy).

---

## 6. STATUS (Empirically Verified)

All verification steps were executed locally from a clean state on macOS arm64:

```
$ make test
>>> Checking YAML syntax across templates and consumer configs...
YAML syntax valid for all configuration files.
>>> [1/3] Running Python unit tests for policy gate...
Ran 16 tests in 0.272s
OK
>>> [2/3] Validating GitLab CI pipeline configurations...
gitlab-ci-local --file templates/pipeline.yml --preview > /dev/null
gitlab-ci-local --file .gitlab-ci.clean.yml --list
gitlab-ci-local --file .gitlab-ci.vulnerable.yml --list
[+] All 8 pipeline jobs validated against official GitLab CI schema.
>>> [3/3] Scanning repository for leaked secrets with Gitleaks...
gitleaks detect --source . --no-banner --verbose
gitleaks detect --source . --no-git --no-banner --verbose
[+] 10 commits scanned, 0 leaks found.
>>> ALL TESTS AND VALIDATIONS PASSED <<<

$ make demo
STEP 1: RUNNING PIPELINE AGAINST CLEAN APPLICATION
PASS  gitleaks:scan (0 leaks)
PASS  trivy:fs      (0 critical)
PASS  build:image   (built & pushed localhost:5577/sgc-clean-app:latest)
PASS  trivy:image   (0 critical)
PASS  syft:sbom     (valid CycloneDX JSON generated)
PASS  cosign:sign   (signed with runtime cosign.key)
PASS  policy:gate   (VERDICT: PASSED - 0 blocking findings)
PASS  cosign:verify (claims and signatures validated)

STEP 2: TESTING TAMPERED / UNSIGNED IMAGE VERIFICATION FAILURE
Pushing unsigned image localhost:5577/sgc-tampered:latest...
[+] Tampered/unsigned image signature verification FAILED as expected (Error: no signatures found).

STEP 3: RUNNING PIPELINE AGAINST VULNERABLE APPLICATION
Materializing fake secret in apps/vulnerable-app/.env.planted...
PASS  gitleaks:scan (1 leak found: slack-webhook-url)
PASS  trivy:fs      (CRITICAL CVEs detected: pillow)
PASS  build:image   (built & pushed localhost:5577/sgc-vulnerable-app:latest)
PASS  trivy:image   (CRITICAL CVE detected: apk-tools)
PASS  syft:sbom     (CycloneDX SBOM generated)
PASS  cosign:sign   (signed)
FAIL  policy:gate   (VERDICT: FAILED - 5 blocking vulnerabilities, 1 blocking secret)
[+] Vulnerable app pipeline FAILED at policy:gate job as expected!
>>> DEMO COMPLETE: ALL CONTRASTS AND POLICY GATES VERIFIED SUCCESSFULLY <<<

$ make clean
Stopping registry container sgc-local-registry...
Cleaning up local artifacts and containers...
Clean completed. Zero lingering resources.

$ gitleaks detect --source . --no-banner
0 leaks found.

$ gitleaks detect --source . --no-git --no-banner
0 leaks found.
```

Unverified items:
- Keyless Sigstore OIDC signing with Fulcio/Rekor: Documented for reference; requires public Sigstore or connected infrastructure and was not run locally.
