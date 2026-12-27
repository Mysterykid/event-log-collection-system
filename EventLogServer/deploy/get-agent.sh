#!/usr/bin/env bash
# Downloads the newest IT-BB Agent files from GitHub Releases into the folder the
# website offers them from. Used by setup.sh and itbb-update.
#
#   sudo bash get-agent.sh [/opt/itbb/downloads]
#
# Every file is checked against the SHA-256 in manifest.json before anything is
# replaced, so a broken download leaves the current files as they are.
set -euo pipefail

DEST="${1:-/opt/itbb/downloads}"
URL="${ITBB_AGENT_URL:-https://github.com/Mysterykid/event-log-collection-system/releases/latest/download}"

mkdir -p "$DEST"
TMP=$(mktemp -d "$DEST/.new.XXXXXX")      # same disk, so the final move is instant
trap 'rm -rf "$TMP"' EXIT

get() { curl -fsSL --retry 3 --connect-timeout 15 --max-time 600 -o "$TMP/$1" "$URL/$1"; }
# prints "sha256 version" of a platform (windows or linux) from the new manifest
entry() {
  python3 -c 'import json, sys
e = json.load(open(sys.argv[1]))[sys.argv[2]]
print(e["sha256"], e["version"])' "$TMP/manifest.json" "$1"
}

get manifest.json || { echo "Could not download the agent files from $URL" >&2; exit 1; }

NEW=()
for item in windows:IT-BB-Agent.exe linux:itbb-agent-linux.tar.gz; do
  platform=${item%%:*}; file=${item#*:}
  info=$(entry "$platform") || { echo "manifest.json has no valid $platform entry" >&2; exit 1; }
  read -r sha version <<<"$info"
  if [ -f "$DEST/$file" ] && echo "$sha  $DEST/$file" | sha256sum -c --status; then
    echo "$file $version is already up to date."
    continue
  fi
  get "$file" || { echo "Could not download $file" >&2; exit 1; }
  echo "$sha  $TMP/$file" | sha256sum -c --status \
    || { echo "$file does not match its SHA-256; the current files were kept." >&2; exit 1; }
  NEW+=("$file")
  echo "$file $version downloaded and checked."
done

for file in "${NEW[@]}" manifest.json; do
  chmod 644 "$TMP/$file"
  mv -f "$TMP/$file" "$DEST/$file"
done
