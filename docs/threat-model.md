# Software Supply Chain Threat Model & Security Boundaries

## 1. What Cryptographic Signing Proves vs What It Does NOT Prove

A common misconception in supply chain security is that a digitally signed container image is inherently "safe". It is essential to distinguish between **cryptographic authenticity** and **software safety**:

| Dimension | What Image Signing Proves | What Image Signing DOES NOT Prove |
| :--- | :--- | :--- |
| **Integrity** | The image manifest has not been altered since the signature was generated. | The code inside does not contain zero-day exploits or logic bugs. |
| **Origin / Provenance** | The signature was created by a holder of the private key (or an authorized CI OIDC identity). | The build runner itself was not compromised during compilation. |
| **Non-Repudiation** | The specific build pipeline / signer produced the artifact at that point in time. | The application dependencies are free of critical vulnerabilities (CVEs). |
| **Replay Defense** | Verifying against an immutable digest ensures tag mutation is detected. | Secrets or tokens were not accidentally packaged into the container layer. |

> **Key Rule**: Signing is only as trustworthy as the gate that preceded it. By positioning `policy:gate` in the pipeline and requiring successful evaluation before deployment, we guarantee that only artifacts meeting security thresholds are signed and released.

---

## 2. Supply Chain Threat Matrix

```
       +-------------------------------------------------------------------------+
       |                           SUPPLY CHAIN THREATS                          |
       +-------------------+-------------------+-------------------+-------------+
       |   Source Threats  |   Build Threats   | Dependency Threats| Deploy Risks|
       +-------------------+-------------------+-------------------+-------------+
       | - Leaked Secrets  | - Tampered Script | - Known CVEs      | - Unsigned  |
       | - Untracked Deps  | - Poisoned Cache  | - Malicious Pkgs  |   Images    |
       | - Unauthorized MR | - Unsigned Image  | - Typo-squatting  | - By-passed |
       |                   |                   |                   |   Gate      |
       +-------------------+-------------------+-------------------+-------------+
```

| Threat Vector | Attack Scenario | Pipeline Mitigation | Residual Risk |
| :--- | :--- | :--- | :--- |
| **T1: Credential Leak** | Developer commits API tokens or private keys to source or config. | `gitleaks:scan` detects API keys, tokens, and webhooks in source and commits. | High-entropy random data not matching regex or entropy thresholds. |
| **T2: Vulnerable Libraries** | Outdated libraries with known RCE/DoS vulnerabilities imported. | `trivy:fs` and `trivy:image` scan dependency trees and base images. Blocked by `policy:gate`. | Zero-day vulnerabilities with no published CVE IDs in National Vulnerability Database. |
| **T3: Tampered Build Artifact** | Man-in-the-middle or malicious registry admin swaps image binary. | `cosign:sign` signs manifest digest; Kubernetes admission controller verifies signature before scheduling. | Compromise of the Cosign private key or CI signing credentials. |
| **T4: Undocumented Components** | Legal or SecOps audit cannot identify components in production. | `syft:sbom` generates standard CycloneDX JSON SBOM attached as CI artifact. | Dynamic runtime code downloads (e.g. `curl | sh` executed inside container). |
| **T5: Stale / Forgotten Waivers** | Vulnerability waiver granted 2 years ago remains permanently active. | `policy:gate` parses `expires_on` dates; automatically rejects expired waivers. | SecOps engineer blindly extending expiration date without technical review. |

---

## 3. Key Management Architecture & Trade-Offs

### A. Local / CI Variable Keypair (This Reference Implementation)
- **Mechanism**: `cosign generate-key-pair` creates `cosign.key` and `cosign.pub`. In GitLab CI, `cosign.key` is stored as a protected/masked File Variable (`$COSIGN_PRIVATE_KEY`), with `$COSIGN_PASSWORD`.
- **Pros**: 100% self-contained; works completely offline; requires no external cloud KMS or public internet access.
- **Risks**: Key exfiltration if CI runner host or GitLab administrative access is compromised. Key rotation must be performed manually.

### B. Hardware Security Module / Cloud KMS (AWS KMS, GCP KMS, HashiCorp Vault)
- **Mechanism**: `cosign sign --key awskms://arn:aws:kms:...` or `hashivault://`. The private key never leaves the secure cryptographic module; signing operations occur within KMS.
- **Pros**: Hardware-grade key protection, automated audit logging (CloudTrail), IAM-based access policies.
- **Risks**: Requires cloud connectivity and paid KMS per-request pricing.

### C. Keyless Sigstore via OIDC (Production Gold Standard)
- **Mechanism**: GitLab CI issues a short-lived OIDC JSON Web Token (`id_tokens` with audience `sigstore`). Cosign exchanges this JWT with Sigstore Fulcio for an ephemeral X.509 certificate and records the signing event in the Rekor transparency log.
- **Pros**: **No private keys to manage, store, rotate, or leak.** The signature identity is cryptographically tied to the exact GitLab project, ref, and pipeline ID.
- **Limitations for Offline Testing**: Requires connection to public Sigstore infrastructure (or self-hosted Fulcio/Rekor instances) and GitLab.com / Enterprise OIDC issuer.

---

## 4. Admission Control Enforcement (Kubernetes Integration)

In a production Kubernetes cluster, image verification occurs at the API server admission webhook layer before any container is scheduled:

```mermaid
sequenceDiagram
    participant CI as GitLab CI Pipeline
    participant Reg as OCI Container Registry
    participant K8s as Kubernetes API Server
    participant AC as Admission Controller (Kyverno / Ratify)
    participant Node as Kubelet Worker Node

    CI->>Reg: Push image: localhost:5577/app:v1
    CI->>Reg: Sign & push signature: sha256-...sig
    K8s->>AC: AdmissionReview request for Pod app:v1
    AC->>Reg: Fetch Cosign signature and public key
    alt Signature Valid & Matches cosign.pub
        AC-->>K8s: AdmissionResponse: ALLOW
        K8s->>Node: Schedule Pod and run container
    else Unsigned / Tampered Image
        AC-->>K8s: AdmissionResponse: DENY ("Image signature verification failed")
        K8s-->>CI: Deployment rejected
    end
```

### Example Kyverno ClusterPolicy:
```yaml
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: verify-image-signatures
spec:
  validationFailureAction: Enforce
  webhookTimeoutSeconds: 30
  rules:
    - name: verify-cosign-signature
      match:
        any:
          - resources:
              kinds:
                - Pod
      verifyImages:
        - imageReferences:
            - "registry.company.internal/apps/*"
          attestors:
            - entries:
                - keys:
                    publicKeys: |
                      -----BEGIN PUBLIC KEY-----
                      MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...
                      -----END PUBLIC KEY-----
```
