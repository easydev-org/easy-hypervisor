#!/bin/bash
# pull_artifact.sh <tag> <outfile>
set -e
TAG=$1; OUT=$2
P=http://mihomo.infra.svc.cluster.local:7890
TOK=$(curl -sS --max-time 25 -x $P "https://ghcr.io/token?scope=repository:easydev-org/easyvm-microvm:pull&service=ghcr.io" | sed -E 's/.*"token":"([^"]+)".*/\1/')
J=$(curl -sS --max-time 25 -x $P -H "Authorization: Bearer $TOK" -H "Accept: application/vnd.oci.image.manifest.v1+json" "https://ghcr.io/v2/easydev-org/easyvm-microvm/manifests/$TAG")
DIG=$(echo "$J" | sed -E 's/.*"digest": ?"([^"]+)".*/\1/' | head -1)
echo "tag=$TAG digest=$DIG -> $OUT"
curl -sSL --max-time 180 -x $P -H "Authorization: Bearer $TOK" -o "$OUT" "https://ghcr.io/v2/easydev-org/easyvm-microvm/blobs/$DIG"
ls -la "$OUT"
