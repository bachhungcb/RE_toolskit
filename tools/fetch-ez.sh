#!/usr/bin/env bash
# Download Eric Zimmerman's tools into this folder (run on the VPS, from the repo root):
#   bash tools/fetch-ez.sh                       # EvtxECmd MFTECmd RECmd
#   bash tools/fetch-ez.sh LECmd AmcacheParser   # any other EZ tool by name
# EZ_NET picks the build (net9 by default; net6 also works). The tool worker
# runs any of them on its .NET runtime (DOTNET_ROLL_FORWARD=Major).
set -euo pipefail

cd "$(dirname "$0")"
EZ_NET="${EZ_NET:-net9}"
BASE="https://download.ericzimmermanstools.com/$EZ_NET"
TOOLS=("$@")
[ ${#TOOLS[@]} -eq 0 ] && TOOLS=(EvtxECmd MFTECmd RECmd)

command -v unzip >/dev/null || { echo "install unzip first (apt install unzip)"; exit 1; }

for t in "${TOOLS[@]}"; do
  [[ "$t" =~ ^[A-Za-z0-9]+$ ]] || { echo "bad tool name: $t"; exit 1; }
  echo "==> $t ($EZ_NET)"
  tmp="$(mktemp -d)"
  curl -fSL --retry 3 -o "$tmp/$t.zip" "$BASE/$t.zip"
  unzip -q "$tmp/$t.zip" -d "$tmp/x"
  dll="$(find "$tmp/x" -name "$t.dll" | head -1)"
  [ -n "$dll" ] || { echo "   $t.dll not found in the zip"; rm -rf "$tmp"; exit 1; }
  rm -rf "./$t"
  mv "$(dirname "$dll")" "./$t"
  rm -rf "$tmp"
  # The worker runs as uid 10001 and only needs to read.
  chmod -R a+rX "./$t"
  echo "   installed in tools/$t"
done

echo "Done. Enabled tools and their alert rules are in tools/tools.yml."
