# Template Adoption & Migration Guide

This guide describes how platform and engineering teams can adopt, customize, and extend the reusable supply chain security templates across their GitLab projects.

---

## 1. Inclusion Strategies

GitLab CI supports multiple mechanisms to include external template definitions:

### Method A: Project Include with Semantic Version Pinning (Recommended)
This is the standard pattern for organizational platform engineering. The template repository resides in a central security or platform group, and downstream projects include it pinned to a specific Git release tag or commit SHA.

```yaml
# In consumer repository .gitlab-ci.yml:
include:
  - project: 'platform-security/secure-gitlab-ci-supply-chain'
    ref: 'v1.0.0' # Always pin to an immutable tag or release ref
    file: 'templates/pipeline.yml'

variables:
  APP_DIR: "src"
  APP_IMAGE: "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA"
  POLICY_FAIL_SEVERITY: "CRITICAL"
```

### Method B: Remote HTTPS Include
For multi-instance setups (e.g. migrating between self-hosted GitLab and GitLab.com) or external consumers:

```yaml
include:
  - remote: 'https://gitlab.example.com/api/v4/projects/1042/repository/files/templates%2Fpipeline.yml/raw?ref=v1.0.0'
```

### Method C: Selective Component Inclusion
If a downstream project already has an established build and test workflow and only wishes to adopt specific security controls:

```yaml
include:
  - project: 'platform-security/secure-gitlab-ci-supply-chain'
    ref: 'v1.0.0'
    file:
      - 'templates/gitleaks.yml'
      - 'templates/trivy.yml'
      - 'templates/policy-gate.yml'
```

### Method D: GitLab CI/CD Catalog Migration (GitLab 16+)
To publish these templates to the official private GitLab CI/CD Catalog:
1. Ensure the repository has a description, `README.md`, and semantic version tags (e.g., `1.0.0`).
2. Mark the project as a CI/CD Catalog Resource in **Settings > General > Visibility**.
3. Downstream pipelines can consume components using the catalog syntax:
   ```yaml
   include:
     - component: '$CI_SERVER_FQDN/platform-security/secure-gitlab-ci-supply-chain/pipeline@1.0.0'
       inputs:
         fail_severity: "CRITICAL"
   ```

---

## 2. CI/CD Variable Reference

All templates are fully parameterized with sensible defaults that can be overridden in downstream `.gitlab-ci.yml` or GitLab CI/CD Settings:

| Variable | Default Value | Description |
| :--- | :--- | :--- |
| `APP_DIR` | `"."` | Directory containing application source code and Dockerfile. |
| `APP_IMAGE` | `"$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA"` | Fully qualified container image reference to build, scan, and sign. |
| `POLICY_FAIL_SEVERITY` | `"CRITICAL"` | Minimum vulnerability severity that triggers a gate failure (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`). |
| `POLICY_FAIL_ON_SECRETS`| `"true"` | When `"true"`, any unexempted secret leak triggers an immediate gate failure. |
| `POLICY_EXCEPTIONS_PATH`| `"policy-exceptions.json"` | Path to the repository's time-bounded security exceptions ledger. |
| `POLICY_SUMMARY_PATH` | `"policy-gate-summary.json"`| Output path for machine-readable JSON evaluation summary artifact. |
| `TRIVY_SEVERITY` | `"CRITICAL,HIGH"` | Severities analyzed during Trivy filesystem and image scans. |
| `TRIVY_IGNORE_FILE` | `".trivyignore"` | Path to optional `.trivyignore` file. |
| `TRIVY_CACHE_DIR` | `".trivycache"` | Cache directory for Trivy vulnerability database. |
| `GITLEAKS_SOURCE` | `"."` | Source directory scanned by Gitleaks. |
| `GITLEAKS_EXTRA_ARGS` | `"--no-git"` | Additional flags passed to Gitleaks (e.g. `--no-git` for directory scans). |
| `ENABLE_SONARQUBE` | `"false"` | When `"true"`, executes the optional SonarQube SAST scanner job. |
| `SONAR_HOST_URL` | `""` | SonarQube server URL (configured via masked CI variable). |
| `SONAR_TOKEN` | `""` | SonarQube authentication token (configured via masked CI variable). |
| `COSIGN_KEY` | `"cosign.key"` | Path or File Variable pointing to the private Cosign signing key. |
| `COSIGN_PUB` | `"cosign.pub"` | Path or File Variable pointing to the public Cosign verification key. |
| `COSIGN_PASSWORD` | `""` | Password for the private Cosign key (configured via masked CI variable). |

---

## 3. Managing Policy Exceptions

To grant a time-bounded exception for an unpatchable CVE or a test credential:
1. Create or edit `policy-exceptions.json` in the consumer repository.
2. Require code review and approval from the SecOps or AppSec team via Merge Request approval rules (`CODEOWNERS` targeting `policy-exceptions.json`).
3. Set an explicit `expires_on` date (maximum 30 to 90 days).

```json
{
  "version": "1.0",
  "exceptions": [
    {
      "id": "CVE-2023-45803",
      "type": "vulnerability",
      "package": "urllib3",
      "expires_on": "2026-12-31",
      "reason": "Vulnerability mitigated by upstream WAF header filtering. Tracking upgrade in SEC-1042.",
      "ticket": "SEC-1042",
      "approved_by": "appsec-architect@company.example"
    }
  ]
}
```

When `2026-12-31` passes, the policy gate automatically detects the expired status, ignores the waiver, and fails the build.

---

## 4. Runner & Executor Compatibility

### Docker-in-Docker (`dind`) vs Socket Binding
- **Docker-in-Docker**: Standard for multi-tenant GitLab SaaS runners. Requires `privileged = true` in runner configuration.
- **Docker Socket Binding (`/var/run/docker.sock`)**: Faster builds via shared image cache, suitable for single-tenant internal runners. In `gitlab-ci-local`, mount using:
  ```bash
  gitlab-ci-local --volume /var/run/docker.sock:/var/run/docker.sock
  ```
- **Shell Executor**: Runs jobs directly on the runner host. When tools are installed natively, use `gitlab-ci-local --force-shell-executor` for lightweight local execution.
