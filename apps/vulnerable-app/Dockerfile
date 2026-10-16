# syntax=docker/dockerfile:1
# Intentionally uses an unpatched legacy base image with known CVEs (e.g. CVE-2021-36159 in apk-tools)
FROM alpine:3.10

WORKDIR /app

# Copy application files and intentionally vulnerable requirements
COPY requirements.txt .
COPY app.py .

# Run as root in demo (bad practice contrast with clean-app)
CMD ["sh", "-c", "cat requirements.txt"]
