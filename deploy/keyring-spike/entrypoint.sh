#!/bin/sh
set -eu
umask 077

fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

unlocked() {
    # Inspect the collection's boolean lock state. No item or credential is read.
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
[ -f "$secret" ] && [ -r "$secret" ] && [ -s "$secret" ] \
    || fail 'Keyring unlock secret is missing or unreadable.'
[ "$#" -gt 0 ] || fail 'A command is required.'
mkdir -p "$XDG_DATA_HOME/keyrings" "$XDG_CONFIG_HOME" "$XDG_STATE_HOME" "$XDG_CACHE_HOME"
[ -d "$XDG_RUNTIME_DIR" ] && [ -w "$XDG_RUNTIME_DIR" ] || fail 'Private runtime directory is unavailable.'

# The container owns one session bus. Its address is shared by PID 1 and docker exec.
dbus-daemon --session --fork --nopidfile --address="$DBUS_SESSION_BUS_ADDRESS" 2>/dev/null \
    || fail 'Session bus startup failed.'
export GNOME_KEYRING_CONTROL="$XDG_RUNTIME_DIR/keyring"
mkdir -p "$GNOME_KEYRING_CONTROL"
timeout 10 gnome-keyring-daemon --unlock --components=secrets \
    --control-directory="$GNOME_KEYRING_CONTROL" < "$secret" >/dev/null 2>&1 \
    || fail 'Keyring unlock failed.'
timeout 10 gnome-keyring-daemon --start --components=secrets \
    --control-directory="$GNOME_KEYRING_CONTROL" </dev/null >/dev/null 2>&1 \
    || fail 'Secret Service startup failed.'
unlocked || fail 'Login keyring is unavailable or locked.'
timeout 3 gdbus call --session --dest org.freedesktop.secrets \
    --object-path /org/freedesktop/secrets --method org.freedesktop.Secret.Service.SetAlias \
    default /org/freedesktop/secrets/collection/login >/dev/null 2>&1 \
    || fail 'Default keyring selection failed.'

exec "$@"
