FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates dbus \
       gnome-keyring libglib2.0-bin \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 agy \
    && useradd --uid 1000 --gid agy --home-dir /srv/agy/cli-home --create-home agy \
    && install -d -o agy -g agy -m 0700 /srv/agy/cli-home/.run \
    && install -d -m 0755 /opt/agy/bin

ENV HOME=/srv/agy/cli-home \
    XDG_DATA_HOME=/srv/agy/cli-home/.local/share \
    XDG_CONFIG_HOME=/srv/agy/cli-home/.config \
    XDG_STATE_HOME=/srv/agy/cli-home/.local/state \
    XDG_CACHE_HOME=/srv/agy/cli-home/.cache \
    XDG_RUNTIME_DIR=/srv/agy/cli-home/.run \
    DBUS_SESSION_BUS_ADDRESS=unix:path=/srv/agy/cli-home/.run/bus

COPY --chmod=0555 entrypoint.sh /usr/local/bin/keyring-entrypoint
USER agy
WORKDIR /srv/agy/cli-home
ENTRYPOINT ["/usr/local/bin/keyring-entrypoint"]
CMD ["sleep", "infinity"]
