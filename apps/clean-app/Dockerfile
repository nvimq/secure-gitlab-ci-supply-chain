# syntax=docker/dockerfile:1
FROM python:3.11-alpine

# Set secure working directory
WORKDIR /app

# Create non-root dedicated application user and group
RUN addgroup -g 10001 appgroup && \
    adduser -u 10001 -G appgroup -s /sbin/nologin -D appuser && \
    chown -R appuser:appgroup /app

# Copy application source code
COPY --chown=appuser:appgroup app.py .

# Switch to non-root user
USER 10001:10001

EXPOSE 8080

CMD ["python3", "app.py"]
