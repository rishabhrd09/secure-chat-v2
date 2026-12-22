# syntax=docker/dockerfile:1
# The relay image: slim, non-root, read-only friendly, with hash-pinned dependencies.
#   docker build -t secure-chat-relay .
# Base images are pinned by digest; Dependabot proposes updates (.github/dependabot.yml).
# Alpine rather than Debian slim: on 2026-10-14 Trivy found 1 medium issue here against
# 166 (44 high, none fixable) in python:3.12-slim-trixie, mostly in OS packages the relay never uses.
# The official image is rebuilt less often than Alpine ships security fixes (on 2026-12-21 the
# newest one still had 34 fixable high findings), so the runtime stage applies them.
ARG PYTHON_IMAGE=python:3.12-alpine3.24@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89

FROM ${PYTHON_IMAGE} AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_ROOT_USER_ACTION=ignore
WORKDIR /build
COPY requirements/ requirements/
# Every runtime dependency is pinned by version and SHA-256, and must be a prebuilt wheel.
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --require-hashes --no-deps --only-binary=:all: -r requirements/runtime.txt \
 && pip install --require-hashes --no-deps -r requirements/build.txt
COPY pyproject.toml README.md LICENSE ./
COPY src/ src/
RUN pip wheel --no-deps --no-build-isolation --wheel-dir /dist . \
 && /opt/venv/bin/pip install --no-deps /dist/*.whl \
 && /opt/venv/bin/pip check \
 && /opt/venv/bin/pip uninstall --yes pip

FROM ${PYTHON_IMAGE} AS runtime
ARG VERSION=dev
LABEL org.opencontainers.image.title="secure-chat-relay" \
      org.opencontainers.image.description="Server-blind ciphertext relay for Secure Chat v2 (educational E2EE protocol)" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}"
# Alpine's security fixes first. The base image's pip is not used at runtime; removing it
# also removes its scanner findings.
RUN apk upgrade --no-cache \
 && python -m pip uninstall --yes --root-user-action=ignore pip \
 && addgroup -S -g 10001 relay \
 && adduser -S -D -H -u 10001 -G relay -s /sbin/nologin relay
COPY --from=build /opt/venv /opt/venv
# Production is the default, so a container that is missing its settings refuses to start
# instead of serving anyone who can reach it.
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SECURE_CHAT_ENV=production \
    SECURE_CHAT_HOST=0.0.0.0 \
    SECURE_CHAT_PORT=8000 \
    SECURE_CHAT_LOG_FORMAT=json
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/readyz', timeout=2)"]
CMD ["secure-chat-api"]
