#!/bin/sh
# Checks how entrypoint.sh takes LURADB_ADMIN_KEY. Runs without root: only the
# part of the script before `install -d` is executed, on a temporary config.
set -u

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
config="$tmp/luradb.toml"
sed -e "s|^CONFIG=.*|CONFIG=$config|" -e '/^install -d/,$d' "$here/entrypoint.sh" >"$tmp/entrypoint.sh"

message='luradb: LURADB_ADMIN_KEY needs at least 32 characters of A-Z a-z 0-9 _ - . ~ +'
placeholder='api_key = "@GENERATED_ON_INSTALL@"'
k31=$(printf 'k%.0s' $(seq 31))

fail() {
    echo "$1"
    exit 1
}

# run <config line> <key>
run() {
    printf '%s\n' "$1" >"$config"
    LURADB_ADMIN_KEY="$2" sh "$tmp/entrypoint.sh" >"$tmp/out" 2>"$tmp/err"
    status=$?
}

refused() {
    run "$placeholder" "$2"
    [ "$status" -eq 1 ] && grep -qxF "$message" "$tmp/err" && grep -qxF "$placeholder" "$config" || fail "$1"
}

refused 'short key' "$k31"
refused 'key with a non-ASCII character' "${k31}é"
refused 'key with a space' "$k31 "
refused 'key with a quote' "$k31\""
refused 'key with a backslash' "$k31\\"

run "$placeholder" "${k31}k"
[ "$status" -eq 0 ] && grep -qxF "api_key = \"${k31}k\"" "$config" || fail 'key of 32 characters'

run "$placeholder" ''
[ "$status" -eq 0 ] && ! grep -q '@GENERATED_ON_INSTALL@' "$config" && grep -q 'lura_' "$config" ||
    fail 'empty variable'

run 'api_key = "set"' kkkkk
[ "$status" -eq 0 ] && [ "$(cat "$config")" = 'api_key = "set"' ] || fail 'config without placeholder'

echo ok
