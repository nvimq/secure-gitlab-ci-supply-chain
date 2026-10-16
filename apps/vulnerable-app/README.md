# Vulnerable Reference Application

This directory contains an intentionally vulnerable application designed to demonstrate
supply chain security gating and failure semantics.

### Intentional Flaws:
1. **Outdated Dependencies**:
   - `urllib3==1.26.4` (CVE-2021-33503 ReDoS, CVE-2023-43804 Cookie Leak)
   - `pillow==8.1.0` (CVE-2021-25289 CRITICAL Memory Corruption, CVE-2023-50447)
2. **Vulnerable Base Image**:
   - `alpine:3.10` containing unpatched base OS vulnerability `CVE-2021-36159` (CRITICAL) in `apk-tools`.
3. **Planted Secret (Demo Runtime Only)**:
   - During the pipeline demo, a dummy secret file (`.env.planted`) is materialized at runtime.
   - It is strictly gitignored to guarantee the repository history and working tree remain 100% clean of credentials.
4. **Gate Outcome**:
   - The security policy gate blocks pipeline progression and reports all critical findings.
