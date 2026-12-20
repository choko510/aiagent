# aiagent-md Docker-first backend images (D3-F, D4-D, R1-01, R1-09, CAMP-G R1).
# Multi-stage, reproducible, multi-arch (linux/amd64, linux/arm64) build.
# Each service image carries ONLY its required package set:
#   - runtime, sentinel, migrate do NOT depend on playwright/camoufox (/opt/venv/bin/camoucat absent)
#     and therefore install neither libatomic1 nor Camoufox.
#   - api, gateways, and all include aiagent-browser -> playwright + camoufox:
#       * libatomic1 (~9 KB) is ALWAYS installed when Playwright's Node driver is present.
#       * Camoufox is installed under /opt/camoufox when INSTALL_BROWSER=auto (default) or INSTALL_BROWSER=1.
#       * api passes INSTALL_BROWSER=0 to skip Firefox deps and /opt/camoufox while keeping driver deps.
#   - api, gateways, and all include aiagent-multimodal / aiagent-artifact-generation and install:
#       * tesseract-ocr + tesseract-ocr-eng + tesseract-ocr-jpn (OCR runtime)
#       * poppler-utils (pdftoppm / PDF rasterization utilities)
#       * fonts-ipafont-gothic (~12.2 MiB installed, IPA Font License v1.0, static .ttf for ReportLab/Matplotlib;
#         chosen over fonts-noto-cjk ~91.0 MiB .ttc to keep images lean while ensuring full Japanese glyph coverage).
#   - runtime, sentinel, and migrate do NOT include aiagent-multimodal or aiagent-artifact-generation
#     and therefore stay lean without OCR, Poppler, or CJK font packages.
ARG PYTHON_IMAGE=python:3.13-slim@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90
ARG RUST_IMAGE=rust:1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc

FROM ${PYTHON_IMAGE} AS build
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
RUN pip install --no-cache-dir uv==0.12.3
WORKDIR /src
COPY backend/pyproject.toml backend/uv.lock backend/.python-version ./
COPY backend/packages ./packages
# Fail the build unless the vendored nihongo bundle matches its pinned upstream commit byte for byte.
COPY backend/tools/sync_nihongo.py ./tools/sync_nihongo.py
RUN python ./tools/sync_nihongo.py
ARG PACKAGES
# --locked: the lockfile is authoritative; a drift fails the build.
RUN uv export --locked --no-dev --no-hashes --no-editable $(for p in ${PACKAGES}; do printf -- "--package %s " "$p"; done) \
      --format requirements-txt -o /tmp/req.txt && \
    python -m venv /opt/venv && \
    /opt/venv/bin/pip install --no-cache-dir --no-deps -r /tmp/req.txt && \
    find /opt/venv -type d -name "__pycache__" -prune -exec rm -rf {} + && \
    find /opt/venv -type d -name "tests" -prune -exec rm -rf {} +

FROM ${PYTHON_IMAGE} AS runtime-base
ARG INSTALL_BROWSER=auto
ARG OCI_REVISION=dev
ARG OCI_CREATED=unknown
LABEL org.opencontainers.image.source="https://github.com/choko510/aiagent-md" \
      org.opencontainers.image.revision="${OCI_REVISION}" \
      org.opencontainers.image.created="${OCI_CREATED}" \
      org.opencontainers.image.title="aiagent-md-backend"
RUN groupadd -g 10001 aiagent && useradd -u 10001 -g 10001 -M -s /usr/sbin/nologin aiagent && \
    install -d -o 10001 -g 10001 -m 0750 /var/lib/aiagent/memory-tombstones /var/lib/aiagent/privacy-storage /var/lib/aiagent/embedding-models
COPY --from=build /opt/venv /opt/venv
COPY backend/migrations /opt/aiagent/migrations
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MALLOC_ARENA_MAX=2 \
    AIAGENT_PROFILE=production \
    AIAGENT_DEPLOYMENT_MODE=docker \
    AIAGENT_MIGRATIONS_DIR=/opt/aiagent/migrations \
    AIAGENT_MEMORY_EMBEDDING_CACHE_DIR=/var/lib/aiagent/embedding-models \
    CAMOUCAT_INSTALL_ROOT=/opt/camoufox \
    HOME=/tmp
RUN --mount=type=secret,id=github_token,required=false \
    if [ -x /opt/venv/bin/camoucat ]; then \
      apt-get update && apt-get install -y --no-install-recommends libatomic1 && \
      if [ "${INSTALL_BROWSER}" = "auto" ] || [ "${INSTALL_BROWSER}" = "1" ]; then \
        /opt/venv/bin/playwright install-deps firefox && \
        mkdir -p /opt/camoufox && \
        if [ -f /run/secrets/github_token ]; then export GITHUB_TOKEN="$(cat /run/secrets/github_token)"; fi && \
        fetched=0 && \
        for attempt in 1 2 3; do \
          if XDG_CACHE_HOME=/opt/camoufox /opt/venv/bin/camoucat fetch; then fetched=1; break; fi; \
          echo "camoucat fetch retry ${attempt}/3..." >&2; \
          sleep $((attempt * 5)); \
        done && \
        [ "${fetched}" = "1" ] && \
        chmod -R a+rX /opt/camoufox; \
      fi && \
      rm -rf /var/lib/apt/lists/* /tmp/*; \
    fi
RUN if /opt/venv/bin/python -c "import importlib.util, sys; sys.exit(0 if (importlib.util.find_spec('aiagent_multimodal') or importlib.util.find_spec('aiagent_artifact_generation')) else 1)"; then \
      apt-get update && apt-get install -y --no-install-recommends \
        tesseract-ocr \
        tesseract-ocr-eng \
        tesseract-ocr-jpn \
        poppler-utils \
        fonts-ipafont-gothic && \
      rm -rf /var/lib/apt/lists/* /tmp/*; \
    fi
USER 10001:10001

# Multi-stage React-free Rust/WASM Web Client builder (R10 / CAMP-J R4 0097).
# Built ONLY when targeting api-runtime (BuildKit skips this stage for runtime/gateways/sentinel/migrate).
FROM --platform=$BUILDPLATFORM ${RUST_IMAGE} AS rust-web-builder
ARG WASM_BINDGEN_VERSION=0.2.130
ARG BUILDARCH
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add wasm32-unknown-unknown \
    && ARCH="${BUILDARCH:-$(dpkg --print-architecture)}" \
    && if [ "${ARCH}" = "amd64" ]; then \
         WB_TARGET="x86_64-unknown-linux-musl"; \
         WB_SHA256="9687f3bb551b9f66f37ed32a40d7913a00f7962db653054e56857bc306c3227f"; \
       elif [ "${ARCH}" = "arm64" ]; then \
         WB_TARGET="aarch64-unknown-linux-musl"; \
         WB_SHA256="99ffc93ce80081b91632e2b539b782821a8f3439ab0fddc645287462b2f55d3d"; \
       else \
         WB_TARGET=""; \
         WB_SHA256=""; \
       fi \
    && if [ -n "${WB_TARGET}" ]; then \
         curl -fsSL -o /tmp/wasm-bindgen.tar.gz "https://github.com/wasm-bindgen/wasm-bindgen/releases/download/${WASM_BINDGEN_VERSION}/wasm-bindgen-${WASM_BINDGEN_VERSION}-${WB_TARGET}.tar.gz" \
         && echo "${WB_SHA256}  /tmp/wasm-bindgen.tar.gz" | sha256sum -c - \
         && tar -xzf /tmp/wasm-bindgen.tar.gz -C /usr/local/bin --strip-components=1 "wasm-bindgen-${WASM_BINDGEN_VERSION}-${WB_TARGET}/wasm-bindgen" \
         && rm -f /tmp/wasm-bindgen.tar.gz; \
       else \
         cargo install --locked wasm-bindgen-cli --version "${WASM_BINDGEN_VERSION}" --root /usr/local; \
       fi \
    && wasm-bindgen --version
WORKDIR /src
COPY client /src/client
RUN bash /src/client/scripts/build-web-wasm.sh --out-dir /opt/aiagent/rust-web-dist

FROM runtime-base AS api-runtime
USER root
COPY --from=rust-web-builder --chown=10001:10001 /opt/aiagent/rust-web-dist /opt/aiagent/rust-web-dist
RUN chmod -R a+rX /opt/aiagent/rust-web-dist
ENV AIAGENT_RUST_WEB_DIST_DIR=/opt/aiagent/rust-web-dist
USER 10001:10001

# Single unified distribution image (ghcr.io/choko510/aiagent:<tag>).
# Bundles all backend services, Rust/WASM web UI, Playwright/Chromium, OCR/fonts,
# untrusted execution cell supervisor (uid 10002), and device-gateway into one image.
FROM api-runtime AS unified
LABEL org.opencontainers.image.title="aiagent-md"
USER root
RUN groupadd -g 10002 cell && useradd -u 10002 -g 10002 -M -s /usr/sbin/nologin cell
COPY backend/device_gateway/__init__.py \
     backend/device_gateway/agent_store.py \
     backend/device_gateway/attestation.py \
     backend/device_gateway/connections.py \
     backend/device_gateway/gates.py \
     backend/device_gateway/maintenance.py \
     backend/device_gateway/pairing.py \
     backend/device_gateway/pyproject.toml \
     backend/device_gateway/registry.py \
     backend/device_gateway/relay_rpc.py \
     backend/device_gateway/server.py \
     backend/device_gateway/wss.py \
     /tmp/device_gateway/
COPY backend/device_gateway/schemas /tmp/device_gateway/schemas
RUN /opt/venv/bin/pip install --no-cache-dir PyNaCl==1.6.2 && \
    (/opt/venv/bin/pip install --no-cache-dir --no-deps --no-build-isolation /tmp/device_gateway || \
      (/opt/venv/bin/pip install --no-cache-dir setuptools wheel && \
       /opt/venv/bin/pip install --no-cache-dir --no-deps --no-build-isolation /tmp/device_gateway && \
       /opt/venv/bin/pip uninstall -y setuptools wheel)) && \
    rm -rf /tmp/device_gateway && \
    find /opt/venv -type d -name "__pycache__" -prune -exec rm -rf {} +
USER 10001:10001
