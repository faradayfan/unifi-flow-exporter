#!/usr/bin/env bash
# Tests for check-fixtures.sh. Disallowed values are built at run time so this
# file itself passes the scan without an ignore list.
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
checker="$here/check-fixtures.sh"
fail=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

bad_ip="192.""168.1.10"
bad_ip2="8.8"".8.8"
bad_mac="aa:bb:cc"":dd:ee:ff"
good_ip="192.0.2.7"
good_mac="02:00:00"":aa:bb:cc"

# expect_fail <name> <content> <expected file name in output>
expect_fail() {
  local d="$tmp/$1"; mkdir -p "$d/sub"
  printf '%s\n' "$2" >"$d/sub/$1.txt"
  local out
  if out="$("$checker" "$d" 2>&1)"; then
    echo "FAIL: $1: checker passed but should have failed"; fail=1
  elif ! grep -q "$1.txt" <<<"$out"; then
    echo "FAIL: $1: output does not name the file: $out"; fail=1
  else
    echo "ok: $1"
  fi
}

expect_pass() {
  local d="$tmp/$1"; mkdir -p "$d"
  printf '%s\n' "$2" >"$d/$1.txt"
  if ! "$checker" "$d" >/dev/null 2>&1; then
    echo "FAIL: $1: checker failed but should have passed"; fail=1
  else
    echo "ok: $1"
  fi
}

expect_fail private_ip "host $bad_ip"
expect_fail public_ip "dns $bad_ip2"
expect_fail real_mac "mac $bad_mac"
expect_fail upper_mac "mac $(tr a-f A-F <<<"$bad_mac")"
expect_pass allowed "ip $good_ip mac $good_mac and 10.1.2.3 198.51.100.4 203.0.113.9 0.0.0.0 127.0.0.1"
expect_pass version_like "go 1.27.4 and v0.1.0"

# MACs written without separators or in dotted groups of four (#24). A run of
# twelve hex digits after a hyphen (a UUID's last group, a Go pseudo-version) and
# a run of only decimal digits are not MACs.
expect_fail bare_mac "mac aabb""ccddeeff"
expect_fail bare_mac_upper "mac=AABB""CCDDEEFF;"
expect_fail dotted_mac "mac aabb.ccdd"".eeff"
expect_fail dotted_mac_reordered "mac 0000.02aa"".bbcc"
expect_pass bare_mac_allowed "mac 020000""aabbcc and 020000""AABBCC"
expect_pass dotted_mac_allowed "mac 0200.00aa"".bbcc"
expect_pass uuid_and_pseudo "id 11111111-2222-3333-4444-5555""55555555 v0.0.0-20261201000000-a7dc8b""61c822"
expect_pass decimal_run "bytes 1234567""89012"

# Adjacent addresses, trailing dots, dotted suffixes/prefixes and longer runs.
expect_fail adjacent_space "10.0.0.1 $bad_ip"
expect_fail adjacent_comma "192.0.2.1,172.""16.0.5"
expect_fail good_then_bad "192.0.2.1 $bad_ip2"
expect_fail trailing_dot "gateway at $bad_ip2."
expect_fail dotted_suffix "$bad_ip2.nip.io"
expect_fail ptr_name "4.4.8"".8.in-addr.arpa"
expect_fail dotted_prefix "foo.$bad_ip2"
expect_fail five_part "$bad_ip2.8"

# Non-UTF-8 and NUL-containing files are scanned as text.
d="$tmp/latin1"; mkdir -p "$d"
printf 'caf\351 %s\n' "$bad_ip2" >"$d/latin1.txt"
if "$checker" "$d" >/dev/null 2>&1; then echo "FAIL: latin1 passed"; fail=1; else echo "ok: latin1"; fi
d="$tmp/nul"; mkdir -p "$d"
printf 'a\0b %s\n' "$bad_ip2" >"$d/nul.txt"
if "$checker" "$d" >/dev/null 2>&1; then echo "FAIL: nul passed"; fail=1; else echo "ok: nul"; fi

# A nonexistent root exits 2.
"$checker" "$tmp/does-not-exist" >/dev/null 2>&1
rc=$?
if [[ $rc -eq 2 ]]; then echo "ok: missing root"; else echo "FAIL: missing root rc=$rc"; fail=1; fi

# An unreadable file fails and is named (skipped when running as root).
if [[ "$(id -u)" -ne 0 ]]; then
  d="$tmp/unreadable"; mkdir -p "$d"
  echo "nothing here" >"$d/secret.txt"; chmod 000 "$d/secret.txt"
  out="$("$checker" "$d" 2>&1)"; rc=$?
  chmod 600 "$d/secret.txt"
  if [[ $rc -ne 0 ]] && grep -q secret.txt <<<"$out"; then echo "ok: unreadable"; else echo "FAIL: unreadable rc=$rc"; fail=1; fi
fi

# Only top-level ignored directories are skipped.
expect_fail nested_dist "$bad_ip"
d="$tmp/nested"; mkdir -p "$d/web/dist"
printf '%s\n' "$bad_ip" >"$d/web/dist/x.txt"
if "$checker" "$d" >/dev/null 2>&1; then echo "FAIL: nested dist skipped"; fail=1; else echo "ok: nested dist"; fi
d="$tmp/dist"; mkdir -p "$d"
printf '%s\n' "$bad_ip" >"$d/x.txt"
if "$checker" "$d" >/dev/null 2>&1; then echo "FAIL: root named dist skipped"; fail=1; else echo "ok: root named dist"; fi

# Ignored directories must not be scanned.
d="$tmp/ignored"; mkdir -p "$d/.git" "$d/.superpowers" "$d/.devbox" "$d/dist"
for x in .git .superpowers .devbox dist; do printf '%s\n' "$bad_ip" >"$d/$x/f.txt"; done
if "$checker" "$d" >/dev/null 2>&1; then echo "ok: ignored dirs"; else echo "FAIL: ignored dirs scanned"; fail=1; fi

exit "$fail"
