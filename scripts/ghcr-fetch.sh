#!/bin/bash
# ghcr-fetch.sh — download a single-file OCI artifact from GHCR with curl + retries (no oras/crane).
#
# These packages (ghcr.io/easydev-org/easyvm-microvm, easyfsmod, ...) are single-layer OCI artifacts
# whose layer blob IS the raw file (media type application/vnd.easydev.artifact, one layer, title
# annotation). Docker/oras/crane is overkill and has no retry in a CI step, so we speak the registry
# v2 API directly with `curl --retry` at every hop.
#
# Usage: ghcr-fetch.sh <registry/repo> <tag> <outfile>
#   e.g. ghcr-fetch.sh ghcr.io/easydev-org/easyvm-microvm microvm-bzImage /opt/bsdkern/microvm-bzImage
# Auth: uses $GITHUB_TOKEN if set (needed for private packages / higher rate limits); public packages
#       pull anonymously. Set $GHCR_USER for the token username (defaults to $GITHUB_ACTOR or "token").
set -euo pipefail

REPO_TAG="${1:?usage: ghcr-fetch.sh <ghcr.io/owner/repo> <tag> <outfile>}"
TAG="${2:?tag}"
OUT="${3:?outfile}"

# Split registry vs repository, e.g. ghcr.io/easydev-org/easyvm-microvm -> ghcr.io + easydev-org/easyvm-microvm
REG="${REPO_TAG%%/*}"
REST="${REPO_TAG#*/}"            # easydev-org/easyvm-microvm
# OCI layer media types we accept for a manifest.
ACCEPT="application/vnd.oci.image.manifest.v1+json,application/vnd.oci.image.index.v1+json,application/vnd.docker.distribution.manifest.v2+json"

# 1) Bearer token (anonymous or with GITHUB_TOKEN). The Docker v2 auth flow: 401 from /v2/ names the
#    realm; we request a pull-scoped token for this repository.
TOKEN_URL="https://${REG}/token?service=${REG}&scope=repository:${REST}:pull"
if [ -n "${GITHUB_TOKEN:-}" ]; then
  USER="${GHCR_USER:-${GITHUB_ACTOR:-token}}"
  TOKEN="$(curl -fsSL --retry 6 --retry-all-errors --retry-delay 3 -u "${USER}:${GITHUB_TOKEN}" "$TOKEN_URL" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')"
else
  TOKEN="$(curl -fsSL --retry 6 --retry-all-errors --retry-delay 3 "$TOKEN_URL" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')"
fi
[ -n "$TOKEN" ] || { echo "error: could not obtain a GHCR token for ${REST}" >&2; exit 1; }
AUTH="Authorization: Bearer ${TOKEN}"

# 2) Manifest by tag -> the single layer digest (and size).
MANIFEST="$(curl -fsSL --retry 6 --retry-all-errors --retry-delay 3 -H "$AUTH" -H "Accept: ${ACCEPT}" \
  "https://${REG}/v2/${REST}/manifests/${TAG}")"
DIGEST="$(printf '%s' "$MANIFEST" | python3 -c 'import sys,json; m=json.load(sys.stdin); ls=m.get("layers",[]); print(ls[0]["digest"] if ls else "")' 2>/dev/null)"
[ -n "$DIGEST" ] || { echo "error: no layer digest in manifest for ${REST}:${TAG}" >&2; echo "$MANIFEST" >&2; exit 1; }

# 3) Blob by digest. For these artifacts the single blob is the file itself. curl follows the storage
#    redirect (-L) and retries the whole transfer on transient failures.
mkdir -p "$(dirname "$OUT")"
curl -fSL --retry 8 --retry-all-errors --retry-delay 5 --retry-max-time 1800 \
  -H "$AUTH" "https://${REG}/v2/${REST}/blobs/${DIGEST}" -o "$OUT"

echo "fetched ${REST}:${TAG} -> ${OUT} ($(wc -c < "$OUT") bytes, blob ${DIGEST})"
