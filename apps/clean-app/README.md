# Clean Reference Application

A reference microservice demonstrating supply chain security best practices:
- **Base Image**: Pinned `python:3.11-alpine` with 0 known CRITICAL vulnerabilities.
- **Dependencies**: Standard library only; zero vulnerable third-party packages.
- **Execution**: Runs under an explicit non-root user (`UID 10001:10001`).
- **Secrets**: Zero embedded or committed secrets.
- **Gate Outcome**: Passes the supply chain policy gate with 0 blocking findings.
