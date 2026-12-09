# syntax=docker/dockerfile:1
FROM node:24-bookworm-slim AS frontend
WORKDIR /build/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/index.html web/tsconfig.json web/vite.config.ts ./
COPY web/src/ ./src/
RUN npm run build

FROM python:3.12-slim-bookworm AS python-deps
COPY --from=ghcr.io/astral-sh/uv:0.12.0 /uv /usr/local/bin/uv
WORKDIR /opt/antigravity-proxy
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project
COPY README.md ./
COPY packaging/managed-proxy-assets.lock.json ./packaging/
COPY src/ ./src/
RUN uv sync --locked --no-dev
COPY deploy/docker/managed-proxy-check.py ./deploy/docker/
ARG TARGETARCH
# The lock currently has one Linux architecture. Keep direct mode on other CPUs.
RUN mkdir /build-assets \
    && if [ "$TARGETARCH" = amd64 ]; then \
         .venv/bin/python deploy/docker/managed-proxy-check.py --install /build-assets/sing-box; \
       fi

FROM python-deps AS linux-egress
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev
COPY deploy/docker/managed-egress.c /build/managed-egress.c
RUN .venv/bin/python -c 'import json; from antigravity_proxy.managed_proxy.sing_box import management_bypass; print("".join(json.dumps(cidr) + ",\n" for cidr in management_bypass()))' > /build/managed-egress-networks.h \
    && cc -O2 -Wall -Wextra -Werror /build/managed-egress.c -o /build/managed-egress

FROM python:3.12-slim-bookworm AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl dbus \
       gnome-keyring gzip libcap2-bin libglib2.0-bin nftables tar unzip util-linux xz-utils \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 proxy \
    && useradd --uid 1000 --gid proxy --home-dir /srv/antigravity-proxy/data/cli-home \
       --no-create-home proxy \
    && install -d -o proxy -g proxy -m 0700 /srv/antigravity-proxy/data \
       /srv/antigravity-proxy/data/cli-home \
       /srv/antigravity-proxy/data/cli-home/.run \
       /srv/antigravity-proxy/data/cli-home/.local \
       /srv/antigravity-proxy/data/cli-home/.local/bin \
       /srv/antigravity-proxy/data/cli-home/.local/share \
       /srv/antigravity-proxy/data/cli-home/.local/share/keyrings \
    && install -d -o root -g root -m 0555 /opt/antigravity-proxy/namespace-authority \
    && install -o root -g root -m 0444 /dev/null /opt/antigravity-proxy/namespace-authority/host-net \
    && mkdir -p /workspaces

WORKDIR /opt/antigravity-proxy
ENV PATH="/opt/antigravity-proxy/.venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    ANTIGRAVITY_PROXY_DATA_DIR=/srv/antigravity-proxy/data \
    HOME=/srv/antigravity-proxy/data/cli-home \
    XDG_DATA_HOME=/srv/antigravity-proxy/data/cli-home/.local/share \
    XDG_CONFIG_HOME=/srv/antigravity-proxy/data/cli-home/.config \
    XDG_STATE_HOME=/srv/antigravity-proxy/data/cli-home/.local/state \
    XDG_CACHE_HOME=/srv/antigravity-proxy/data/cli-home/.cache \
    XDG_RUNTIME_DIR=/srv/antigravity-proxy/data/cli-home/.run \
    DBUS_SESSION_BUS_ADDRESS=unix:path=/srv/antigravity-proxy/data/cli-home/.run/bus

COPY --from=python-deps /opt/antigravity-proxy/.venv ./.venv
COPY src/ ./src/
COPY packaging/managed-proxy-assets.lock.json ./packaging/
COPY --from=python-deps --chown=1000:1000 /build-assets/ ./managed-proxy-assets/
COPY --from=linux-egress --chmod=0555 /build/managed-egress ./managed-proxy-assets/managed-egress
RUN chown 1000:1000 managed-proxy-assets && chmod 0555 managed-proxy-assets \
    && find / -xdev -type f -perm /6000 -exec chmod a-s {} + \
    && setcap cap_net_admin=ep managed-proxy-assets/managed-egress \
    && if [ -f managed-proxy-assets/sing-box ]; then \
         chmod 0555 managed-proxy-assets/sing-box \
         && setcap cap_net_admin=ep managed-proxy-assets/sing-box; \
       fi
COPY alembic.ini ./
COPY migrations/ ./migrations/
COPY --from=frontend /build/web/dist ./web/dist
COPY deploy/docker/asgi.py deploy/docker/healthcheck.py deploy/docker/managed-proxy-check.py ./deploy/docker/
COPY --chmod=0555 deploy/docker/entrypoint.sh /usr/local/bin/proxy-entrypoint

USER 1000:1000
EXPOSE 8000
ENTRYPOINT ["/usr/bin/setpriv", "--inh-caps=-all", "--ambient-caps=-all", "--", "/usr/local/bin/proxy-entrypoint"]
CMD ["uvicorn", "deploy.docker.asgi:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-proxy-headers", "--ws-max-size", "8192", "--timeout-graceful-shutdown", "15"]
