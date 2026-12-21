#!/usr/bin/env bash
# Fails when any file under ROOT (default: repository root) contains an IPv4
# address outside the documentation ranges (192.0.2.0/24, 198.51.100.0/24,
# 203.0.113.0/24), 10.0.0.0/8, 0.0.0.0 and 127.0.0.0/8, or a MAC address that
# does not start with 02:00:00. MACs are recognised with colons or hyphens
# (02:00:00:aa:bb:cc), in dotted groups (0200.00aa.bbcc) and as twelve bare hex
# digits (020000aabbcc); a bare run after a hyphen (a UUID's last group, a Go
# pseudo-version) or of decimal digits only is not taken as a MAC. Walks the file
# tree; no git required.
# Every file is scanned as bytes (locale independent). Any run of four or more
# dot-separated numbers is checked in every window of four consecutive octets.
# Directories .git, .superpowers, .devbox and dist directly under ROOT are skipped.
# Exit status: 0 clean, 1 findings or unreadable files, 2 bad root.
export LC_ALL=C
set -u
root="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
if [[ ! -d "$root" ]]; then
  echo "check-fixtures: root is not a directory: $root" >&2
  exit 2
fi
[[ "$root" != "/" ]] && root="${root%/}"
status=0

allowed_ip() { # args: four octets
  local o
  for o in "$1" "$2" "$3" "$4"; do
    ((10#$o > 255)) && return 0 # not an address
  done
  case "$1.$2.$3" in
    192.0.2 | 198.51.100 | 203.0.113) return 0 ;;
  esac
  [[ "$1.$2.$3.$4" == "0.0.0.0" ]] && return 0
  ((10#$1 == 10 || 10#$1 == 127)) && return 0
  return 1
}

errf="$(mktemp)"
trap 'rm -f "$errf"' EXIT

while IFS= read -r -d '' file; do
  out="$(grep -aoE '[0-9]+(\.[0-9]+){3,}' "$file" 2>/dev/null)"
  rc=$?
  if ((rc > 1)); then
    echo "$file: cannot read file"
    status=1
    continue
  fi
  while IFS= read -r run; do
    [[ -z "$run" ]] && continue
    IFS=. read -r -a parts <<<"$run"
    n=${#parts[@]}
    i=0
    while ((i + 4 <= n)); do
      if ! allowed_ip "${parts[i]}" "${parts[i + 1]}" "${parts[i + 2]}" "${parts[i + 3]}"; then
        echo "$file: disallowed IPv4 address ${parts[i]}.${parts[i + 1]}.${parts[i + 2]}.${parts[i + 3]} (in $run)"
        status=1
      fi
      i=$((i + 1))
    done
  done <<<"$out"
  while IFS= read -r mac; do
    [[ -z "$mac" ]] && continue
    lower="$(tr 'A-F-' 'a-f:' <<<"$mac")"
    if [[ "$lower" != 02:00:00:* ]]; then
      echo "$file: disallowed MAC address $mac"
      status=1
    fi
  done < <(grep -aoE '([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}' "$file" 2>/dev/null)
  while IFS= read -r run; do
    [[ -z "$run" ]] && continue
    hex="$(tr -cd '0-9A-Fa-f' <<<"$run" | tr 'A-F' 'a-f')"
    hex="${hex: -12}"
    [[ "$hex" =~ ^[0-9]+$ ]] && continue # a number, not a MAC
    if [[ "$hex" != 020000* ]]; then
      echo "$file: disallowed MAC address ${run//[^0-9A-Fa-f.]/}"
      status=1
    fi
  done < <(grep -aoE '(^|[^0-9A-Za-z.-])([0-9A-Fa-f]{12}|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})([^0-9A-Za-z.-]|$)' "$file" 2>/dev/null)
done < <(find "$root" \( -path "$root/.git" -o -path "$root/.superpowers" -o -path "$root/.devbox" -o -path "$root/dist" \) -prune -o -type f -print0 2>"$errf")

if [[ -s "$errf" ]]; then
  cat "$errf"
  status=1
fi
exit "$status"
