#!/bin/sh
set -eu
umask 077
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
archive="$work/sqlite.zip"
curl --fail --silent --show-error --proto '=https' --tlsv1.2 --retry 2 --max-time 60 \
    https://sqlite.org/2024/sqlite-amalgamation-3460100.zip --output "$archive"

/usr/bin/python3 -IB - "$archive" "$work/sqlite3.c" <<'PY'
import base64
import hashlib
import sys
import zipfile
from pathlib import Path

archive = Path(sys.argv[1])
expected = base64.b64decode("d4I8sRCSnCvLD11I5IM7XFmopuQM3qOTa5nhmdu+V4Q=")
assert hashlib.sha256(archive.read_bytes()).digest() == expected, "SQLite archive digest"
with zipfile.ZipFile(archive) as bundle:
    source = bundle.read("sqlite-amalgamation-3460100/sqlite3.c")
assert hashlib.sha3_256(source).hexdigest() == (
    "186a1baa476b6d546de155160ca6d30ff7b7e6ee375f0bb6445e1a3d180a7dad"
), "SQLite official amalgamation digest"
Path(sys.argv[2]).write_bytes(source)
PY

mkdir "$work/lib"
gcc -O2 -fPIC -shared -Wl,-soname,libsqlite3.so.0 \
    -DSQLITE_TRUSTED_SCHEMA=0 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_RTREE \
    -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_DBSTAT_VTAB \
    -DSQLITE_ENABLE_MATH_FUNCTIONS \
    "$work/sqlite3.c" -o "$work/lib/libsqlite3.so.0" -lm -ldl -pthread

system_before="$(/usr/bin/python3 -IB -c 'import sqlite3; print(sqlite3.sqlite_version)')"
loader="$(LC_ALL=C readelf -l /usr/bin/python3 | sed -n 's/.*Requesting program interpreter: \([^]]*\)].*/\1/p')"
test -n "$loader"
test -x "$loader"
"$loader" --library-path "$work/lib" /usr/bin/python3 -IB "$here/probe.py"
system_after="$(/usr/bin/python3 -IB -c 'import sqlite3; print(sqlite3.sqlite_version)')"
test "$system_before" = "$system_after"
printf 'Ordinary Debian Python still uses SQLite %s\n' "$system_after"
