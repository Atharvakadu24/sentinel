# ==============================================================================
# Sentinel — Isolated Static Analysis Scanner Image
# ==============================================================================
# Runs Semgrep and Gitleaks inside an ephemeral, network-disabled, read-only,
# non-root container spawned by the Sentinel worker.
#
# Security properties:
# - Base image pinned by immutable SHA-256 digest
# - Explicitly pinned Semgrep and Gitleaks versions
# - Gitleaks archive verified against official release SHA-256 checksum
# - Dedicated non-root user (UID/GID 10001)
# - Operates with --read-only rootfs and writable /tmp tmpfs
# - Contains zero backend source code, credentials, or Docker socket
# ==============================================================================

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

ARG TARGETARCH
ARG SEMGREP_VERSION=1.187.0
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256_AMD64=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG GITLEAKS_SHA256_ARM64=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HOME=/tmp \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl tar \
    && rm -rf /var/lib/apt/lists/*

# Install pinned Semgrep CLI
RUN python -m pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}"

# Install pinned Gitleaks CLI and verify official release SHA-256 checksum
RUN set -eux; \
    arch="${TARGETARCH:-amd64}"; \
    case "${arch}" in \
        amd64) gl_arch="x64"; expected_sha="${GITLEAKS_SHA256_AMD64}" ;; \
        arm64) gl_arch="arm64"; expected_sha="${GITLEAKS_SHA256_ARM64}" ;; \
        *) echo "Unsupported architecture: ${arch}" >&2; exit 1 ;; \
    esac; \
    tarball="gitleaks_${GITLEAKS_VERSION}_linux_${gl_arch}.tar.gz"; \
    url="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${tarball}"; \
    curl -fsSL "${url}" -o "/tmp/${tarball}"; \
    echo "${expected_sha}  /tmp/${tarball}" | sha256sum -c -; \
    tar -xzf "/tmp/${tarball}" -C /usr/local/bin gitleaks; \
    chmod 0755 /usr/local/bin/gitleaks; \
    rm -f "/tmp/${tarball}"

# Create dedicated non-root user and immutable scan mountpoints
RUN groupadd --gid 10001 sentinel \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin sentinel \
    && mkdir -p /scan/src /scan/rules /scan/out \
    && chown -R 10001:10001 /scan

USER 10001:10001
WORKDIR /scan
