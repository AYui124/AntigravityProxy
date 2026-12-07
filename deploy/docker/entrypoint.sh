#!/bin/sh
set -eu
umask 077

fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

unlocked() {
    # Check the collection's lock flag without enumerating or reading items.
    state=$(timeout 3 gdbus call --session --dest org.freedesktop.secrets \
        --object-path /org/freedesktop/secrets/collection/login \
        --method org.freedesktop.DBus.Properties.Get \
        org.freedesktop.Secret.Collection Locked 2>/dev/null) || return 1
    [ "$state" = '(<false>,)' ]
}

if [ "$#" -eq 1 ] && [ "$1" = '--check' ]; then
    unlocked
    exit
fi

secret=/run/secrets/keyring_unlock
case "${ANTIGRAVITY_DOCKER_MANAGED_TUN:-0}" in
    0) ;;
    1) python /opt/antigravity-proxy/deploy/docker/managed-proxy-check.py \
        || fail 'Managed TUN preflight failed. Check the profile, helper, device and resolver mount.' ;;
    *) fail 'Invalid managed TUN profile setting.' ;;
esac
[ -f "$secret" ] && [ -r "$secret" ] && [ -s "$secret" ] \
    || fail 'Set AGY_KEYRING_SECRET_FILE to the original nonempty unlock file readable by container UID 1000.'
[ "$#" -gt 0 ] || fail 'A command is required.'
mkdir -p "$XDG_DATA_HOME/keyrings" "$XDG_CONFIG_HOME" "$XDG_STATE_HOME" "$XDG_CACHE_HOME"
[ -d "$XDG_RUNTIME_DIR" ] && [ -w "$XDG_RUNTIME_DIR" ] \
    || fail 'Mount the CLI home .run directory as a private tmpfs owned by UID 1000.'

# Use the keyring spike's private session bus, stdin unlock and default alias.
dbus-daemon --session --fork --nopidfile --address="$DBUS_SESSION_BUS_ADDRESS" 2>/dev/null \
    || fail 'Session bus startup failed. Check the private CLI home .run tmpfs.'
export GNOME_KEYRING_CONTROL="$XDG_RUNTIME_DIR/keyring"
mkdir -p "$GNOME_KEYRING_CONTROL"
timeout 10 gnome-keyring-daemon --unlock --components=secrets \
    --control-directory="$GNOME_KEYRING_CONTROL" < "$secret" >/dev/null 2>&1 \
    || fail 'Keyring unlock failed. Check the original unlock file and the keyring volume permissions.'
timeout 10 gnome-keyring-daemon --start --components=secrets \
    --control-directory="$GNOME_KEYRING_CONTROL" </dev/null >/dev/null 2>&1 \
    || fail 'Secret Service startup failed. Check the CLI home and keyring volume permissions.'
unlocked || fail 'Login keyring is unavailable or locked. Restore the matching unlock file and keyring volume.'
timeout 3 gdbus call --session --dest org.freedesktop.secrets \
    --object-path /org/freedesktop/secrets --method org.freedesktop.Secret.Service.SetAlias \
    default /org/freedesktop/secrets/collection/login >/dev/null 2>&1 \
    || fail 'Default keyring selection failed.'

exec "$@"
