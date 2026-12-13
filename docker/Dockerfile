# Container image for secscan-gate.
# Every base image digest, scanner version, and SHA-256 checksum was verified
# in SECURITY-REVIEW.md (2026-12-13).

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb

ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6

ARG OPENGREP_VERSION=2.1.0
ARG OPENGREP_SHA256=d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0 \
    OPENGREP_SEND_METRICS=off

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        tar \
    && rm -rf /var/lib/apt/lists/* \
    && rm -rf /usr/local/lib/python3.13/site-packages/pip* \
              /usr/local/lib/python3.13/ensurepip \
              /usr/local/bin/pip*

# Install Gitleaks (verified by SHA-256)
RUN set -eux; \
    url="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"; \
    curl -fsSL "$url" -o /tmp/gitleaks.tar.gz; \
    echo "${GITLEAKS_SHA256}  /tmp/gitleaks.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks; \
    chmod 755 /usr/local/bin/gitleaks; \
    rm -f /tmp/gitleaks.tar.gz

# Install Trivy (verified by SHA-256)
RUN set -eux; \
    url="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"; \
    curl -fsSL "$url" -o /tmp/trivy.tar.gz; \
    echo "${TRIVY_SHA256}  /tmp/trivy.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy; \
    chmod 755 /usr/local/bin/trivy; \
    rm -f /tmp/trivy.tar.gz

# Install Opengrep (verified by SHA-256)
RUN set -eux; \
    url="https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_linux_x86"; \
    curl -fsSL "$url" -o /usr/local/bin/opengrep; \
    echo "${OPENGREP_SHA256}  /usr/local/bin/opengrep" | sha256sum -c -; \
    chmod 755 /usr/local/bin/opengrep

WORKDIR /app
COPY gate-policy.toml /app/gate-policy.toml
COPY rules /app/rules
COPY src /app/src

RUN groupadd --gid 10001 secscan \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin secscan \
    && chown -R secscan:secscan /app

USER secscan

ENTRYPOINT ["python", "-m", "secscan_gate"]
CMD ["--help"]
