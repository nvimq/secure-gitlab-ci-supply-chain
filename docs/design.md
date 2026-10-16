# Supply Chain Security Architecture & Design

## 1. Architectural Philosophy

Modern DevSecOps pipelines often suffer from **scanner fragmentation** and **gate brittleness**:
- Scanners run independently and fail the pipeline immediately without consolidating findings.
- Security teams cannot audit waivers because exemptions are hardcoded in bash scripts or developer `.trivyignore` files without expiry dates.
- Signing and verification are decoupled from vulnerability assessment, resulting in signed vulnerable images.

This reference architecture solves these problems through three principles:

```mermaid
graph TD
    A[Source Commit] --> B[Stage 1: Scan]
    B -->|Secret Check| B1[gitleaks:scan]
    B -->|Dependency Check| B2[trivy:fs]
    B -->|Optional SAST| B3[sonarqube:scan]
    B1 -->|gitleaks-report.json| G[Stage 5: Policy Gate]
    B2 -->|trivy-fs-report.json| G
    
    A --> C[Stage 2: Build]
    C -->|Build & Push| C1[build:image]
    C1 -->|OCI Image| D[Stage 3: SBOM & Image Scan]
    
    D -->|Package Inventory| D1[syft:sbom]
    D -->|OS / Layer CVEs| D2[trivy:image]
    D1 -->|sbom.cdx.json| G
    D2 -->|trivy-image-report.json| G
    
    C1 --> E[Stage 4: Sign]
    E -->|Cosign Key| E1[cosign:sign]
    E1 -->|Signed OCI Reference| G
    
    G -->|Evaluate Policy & Waivers| G1{Policy Decision}
    G1 -->|Blocking Violations| H[FAIL Pipeline & Block Release]
    G1 -->|Compliant / Waived| I[Stage 6: Verify]
    
    I -->|Verify Public Key & Claims| I1[cosign:verify]
    I1 --> J[Ready for Deployment]
```

1. **Separation of Scanners (Producers) and Policy Gate (Enforcer)**:
   Scanners (`gitleaks`, `trivy:fs`, `trivy:image`, `syft`) are configured as report producers. They output structured, standard machine-readable JSON artifacts.
2. **Centralized, Deterministic Policy Gate**:
   A dedicated Python 3 standard library script (`scripts/policy_gate.py`) evaluates all findings across all scanners against organizational policies. It is self-contained with **zero pip dependencies**, ensuring it runs reliably in any container or host environment.
3. **Time-Bounded Exception Ledger**:
   Exceptions are declared in a version-controlled ledger (`policy-exceptions.json`) requiring Jira/ticket numbers, approval metadata, and strict `expires_on` dates. Expired exceptions are immediately rejected by the gate.

---

## 2. Stage Breakdown & Execution Lifecycle

| Stage | Job | Tool | Image | Input | Output / Artifact |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `scan` | `gitleaks:scan` | Gitleaks v8 | `zricethezav/gitleaks:latest` | Source code & git tree | `gitleaks-report.json` |
| `scan` | `trivy:fs` | Trivy v0.74+ | `aquasec/trivy:latest` | Source manifests (`requirements.txt`, etc.) | `trivy-fs-report.json` |
| `scan` | `sonarqube:scan` | SonarScanner | `sonarsource/sonar-scanner-cli` | Source code (opt-in via `ENABLE_SONARQUBE`) | SonarQube dashboard link |
| `build` | `build:image` | Docker CLI | `docker:cli` | Dockerfile & context | OCI image in registry |
| `sbom` | `syft:sbom` | Syft v1.54+ | `anchore/syft:debug` | Built image or context | `sbom.cdx.json` (CycloneDX JSON) |
| `sbom` | `trivy:image` | Trivy v0.74+ | `aquasec/trivy:latest` | Built OCI image | `trivy-image-report.json` |
| `sign` | `cosign:sign` | Cosign v3.1+ | `bitnami/cosign:latest` | OCI image + Cosign key | Signed OCI artifact in registry |
| `gate` | `policy:gate` | Policy Gate | `python:3.11-alpine` | All scan reports + exceptions ledger | `policy-gate-summary.json` (Exit 0 or 1) |
| `verify`| `cosign:verify`| Cosign v3.1+ | `bitnami/cosign:latest` | OCI image + Cosign public key | Verified signature log |

---

## 3. Policy Gate Design (`scripts/policy_gate.py`)

The gate script is written using only the Python standard library (`json`, `argparse`, `sys`, `os`, `datetime`, `pathlib`, `typing`, `dataclasses`).

### Severity Hierarchy
```python
SEVERITY_WEIGHTS = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "UNKNOWN": 0,
}
```

### Exception Ledger Specification
```json
{
  "version": "1.0",
  "exceptions": [
    {
      "id": "CVE-2021-25289",
      "type": "vulnerability",
      "package": "pillow",
      "expires_on": "2026-12-31",
      "reason": "Upstream patch in progress; reverse-proxy sanitization enabled.",
      "ticket": "SEC-801",
      "approved_by": "secops-lead@company.example"
    },
    {
      "id": "slack-webhook-url",
      "type": "secret",
      "file": "tests/fixtures/sample.env",
      "expires_on": "2026-11-30",
      "reason": "Synthetic unit test fixture.",
      "ticket": "SEC-802",
      "approved_by": "secops-lead@company.example"
    }
  ]
}
```

### Expiry Evaluation Rule
$$\text{If } \text{current\_date} > \text{expires\_on} \implies \text{Status} = \text{EXPIRED (Rejected)}$$
$$\text{If } \text{current\_date} \le \text{expires\_on} \implies \text{Status} = \text{ACTIVE (Exempted)}$$

When an exception has expired, the script logs an explicit warning and treats the finding as a blocking violation.

---

## 4. Cryptographic Provenance with Cosign

Image signatures are stored directly in the OCI registry as `.sig` image tags associated with the digest of the container image. 
- During `cosign:sign`, Cosign computes the manifest digest:
  $$\text{Digest} = \text{SHA256}(\text{Image Manifest})$$
  and pushes the cryptographic payload to `registry:port/repository:sha256-<digest>.sig`.
- During `cosign:verify`, Cosign queries the registry for the signature tag, verifies the digital signature using the public key (`cosign.pub`), and validates that the claim matches the exact manifest digest.
- If an unsigned or altered image is pushed, Cosign fails immediately with `Error: no signatures found`.
