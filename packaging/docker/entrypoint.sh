#!/bin/sh
# Replaces, inside the container, what systemd handles on the target system:
# StateDirectory=/RuntimeDirectory=/WorkingDirectory= and starting as user luradb.
set -e

CONFIG=/etc/luradb/luradb.toml

# The Dockerfile restores the placeholder that postinst set during the image
# build, so the live key is generated here instead of baked into a layer.
# Idempotent like postinst: a populated etc volume (second start onward) has
# no placeholder left, so this is a no-op and nothing is re-logged.
if grep -q '@GENERATED_ON_INSTALL@' "$CONFIG"; then
    # The allowed characters go through sed into the TOML string as they are.
    if [ -n "${LURADB_ADMIN_KEY:-}" ] && ! (
        LC_ALL=C
        case $LURADB_ADMIN_KEY in *[!A-Za-z0-9_.~+-]*) exit 1 ;; esac
        [ "${#LURADB_ADMIN_KEY}" -ge 32 ]
    ); then
        echo 'luradb: LURADB_ADMIN_KEY needs at least 32 characters of A-Z a-z 0-9 _ - . ~ +' >&2
        exit 1
    fi
    key="${LURADB_ADMIN_KEY:-lura_$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')}"
    sed -i -e "s/@GENERATED_ON_INSTALL@/$key/" -e '/^# Placeholder/d' "$CONFIG"
    echo "luradb: generated admin api key: $key"
fi
# The server process does not inherit the plaintext key.
unset LURADB_ADMIN_KEY

install -d -o luradb -g luradb -m 0750 /var/lib/luradb /run/luradb

cd /var/lib/luradb

exec setpriv --reuid luradb --regid luradb --clear-groups \
    /usr/bin/luradb --config /etc/luradb/luradb.toml
