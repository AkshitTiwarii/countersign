# syntax=docker/dockerfile:1.7
#
# Countersign decision server.
# Build from the repo root:
#   docker build -f deploy/docker/Dockerfile -t countersign:local .
# (deploy/docker/Dockerfile.dockerignore keeps node_modules, .git, etc. out of the context.)

ARG NODE_IMAGE=node:22-slim

# ---------- stage 1: install production dependencies for the server and its workspace deps ----------
FROM ${NODE_IMAGE} AS deps
ENV PNPM_HOME=/pnpm \
    PATH=/pnpm:$PATH \
    COREPACK_ENABLE_DOWNLOAD_PROMPT=0 \
    CI=true
RUN corepack enable
WORKDIR /app

# Manifests first so the install layer is cached until dependencies change.
# Every workspace manifest is copied so --frozen-lockfile sees the same workspace the lockfile describes.
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY packages/core/package.json        packages/core/
COPY packages/sdk/package.json         packages/sdk/
COPY packages/server/package.json      packages/server/
COPY apps/web/package.json             apps/web/
COPY examples/refund-demo/package.json examples/refund-demo/

# Install only @countersign/server and the workspace packages it depends on (core), production deps only.
RUN --mount=type=cache,id=pnpm-store,target=/pnpm/store \
    pnpm install --frozen-lockfile --prod --filter "@countersign/server..."

# Sources (v0.1 runs TypeScript directly through tsx, so there is no compile step).
COPY packages/core/tsconfig.json   packages/core/
COPY packages/core/src             packages/core/src
COPY packages/server/tsconfig.json packages/server/
COPY packages/server/src           packages/server/src
COPY packages/server/bin           packages/server/bin

# ---------- stage 2: minimal runtime ----------
FROM ${NODE_IMAGE} AS runtime
ENV NODE_ENV=production \
    NODE_OPTIONS=--disable-warning=ExperimentalWarning
WORKDIR /app

# Application files are owned by root and not writable by the runtime user.
COPY --from=deps /app /app
COPY deploy/docker/docker-entrypoint.sh /usr/local/bin/countersign-entrypoint
RUN chmod 0755 /usr/local/bin/countersign-entrypoint \
 && mkdir -p /data /config \
 && chown node:node /data

# SQLite audit log and decisions live here. Mount a volume so they survive restarts.
VOLUME ["/data"]

USER node
EXPOSE 7070

HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.COUNTERSIGN_PORT||7070)+'/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]

ENTRYPOINT ["/usr/local/bin/countersign-entrypoint"]
CMD ["serve", "--config", "/config/countersign.yaml"]
