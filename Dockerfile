# syntax=docker/dockerfile:1
# hds-shl image: Node 24, configured by environment only, `node src/server.ts` on PORT 4451, uid 32767.
#
# The single-instance lock lives in /var/lib/hds-shl (SHL_LOCK_DIR). Mount a host directory there so that every
# container of the app sees the same lock file (with Dokku: `dokku storage:mount <app> <host dir>:/var/lib/hds-shl`).
# No VOLUME instruction: an anonymous volume is per container, which would defeat the lock, and piles up per deploy.

# Node 24.24.0 on Debian 13 trixie; keep NODE_VERSION in build-image.yml equal to it.
ARG NODE_IMAGE=node:24.24.0-trixie-slim@sha256:dba4ec110a0d6a2f5c030319586a231e634325e344b80577e25f9cbf303aa6f7

# --- deps -------------------------------------------------------------------
FROM ${NODE_IMAGE} AS deps

# git: hds-observability-js is a git dependency (public). No native module, so no compiler.
RUN apt-get update && apt-get install -y --no-install-recommends \
      git ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY package.json package-lock.json .npmrc ./

# Lockfile `resolved` URLs may be git+ssh: read them over anonymous HTTPS (the dependency is public, no token).
RUN export GIT_CONFIG_COUNT=2 \
      GIT_CONFIG_KEY_0="url.https://github.com/.insteadOf" GIT_CONFIG_VALUE_0="ssh://git@github.com/" \
      GIT_CONFIG_KEY_1="url.https://github.com/.insteadOf" GIT_CONFIG_VALUE_1="git@github.com:" \
 && npm ci --omit=dev \
 && test -f node_modules/hds-observability-js/dist/index.js

# --- runtime ----------------------------------------------------------------
FROM ${NODE_IMAGE}

# Debian security updates published after the base digest are applied at build time; npm, npx and corepack are
# removed (the service starts with `node`, and the bundled npm ships its own vulnerable dependencies).
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/* \
 && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
           /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack

RUN groupadd -g 32767 app && useradd -u 32767 -g 32767 -d /app -M app \
 && mkdir -p /var/lib/hds-shl && chown 32767:32767 /var/lib/hds-shl && chmod 700 /var/lib/hds-shl

WORKDIR /app
ENV NODE_ENV=production \
    HOME=/app \
    SHL_LOCK_DIR=/var/lib/hds-shl

COPY --from=deps /app/node_modules ./node_modules
COPY package.json ./
# Deploy-time healthcheck on /status: Dokku reads app.json from the image WORKDIR only.
COPY app.json ./
COPY src ./src

ARG SOURCE_COMMIT=unknown
ARG IMAGE_VERSION=unknown
ARG BUILD_DATE=unknown
ENV SOURCE_COMMIT=${SOURCE_COMMIT} \
    IMAGE_VERSION=${IMAGE_VERSION} \
    BUILD_DATE=${BUILD_DATE}

LABEL org.opencontainers.image.revision=${SOURCE_COMMIT} \
      org.opencontainers.image.version=${IMAGE_VERSION} \
      org.opencontainers.image.source=https://github.com/healthdatasafe/hds-shl

USER 32767

ARG PORT=4451
ENV PORT=${PORT}
EXPOSE ${PORT}

CMD ["node", "src/server.ts"]
