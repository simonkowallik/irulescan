#!/bin/bash
# Pins the container images of the build tools by digest: writes files/tool-images.mk, which the
# Makefile includes. The tag stays in the reference as a label, docker uses the digest.
#
# usage: make update-tool-images      or: files/update-tool-images.sh
#
# The Chainguard images (melange, apko, cosign, wolfi-base) are pinned only after their keyless
# signature verifies against the identity Chainguard documents for its free public images:
# https://www.chainguard.dev/docs/chainguard/containers/security-and-compliance/verifying-chainguard-images-and-metadata-signatures-with-cosign
# cosign runs from the image of the current pin, so a new cosign image is accepted by the one that
# was reviewed. The digest written is the one whose signature verified (the multi-architecture
# index). registry:2, the local registry of the rehearsal, which never sees the real keys, is
# pinned by digest only: Docker's official images carry no cosign signature.
#
# Review the diff, run "make release-rehearsal" for every architecture, then commit.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
out=$repo/files/tool-images.mk
docker=$(make -C "$repo" --no-print-directory -s print-tool-DOCKER)
issuer=https://token.actions.githubusercontent.com
identity=https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main

die() { echo "ERROR: $*" >&2; exit 1; }
command -v jq > /dev/null 2>&1 || die "jq is needed"

cosign_image=$(make -C "$repo" --no-print-directory -s print-tool-COSIGN_IMAGE)
[[ $cosign_image == *@sha256:* ]] || die "COSIGN_IMAGE is not pinned by digest: $cosign_image"

# verified_digest <image:tag>: the digest of the tag, after its signature verified
verified_digest() {
    local json digest
    json=$($docker run --rm "$cosign_image" verify \
        --certificate-oidc-issuer="$issuer" --certificate-identity="$identity" "$1" 2> /dev/null) \
        || die "the signature of $1 does not verify for $identity"
    digest=$(jq -r '[.[].critical.image."docker-manifest-digest"] | unique | if length == 1 then .[0] else "" end' <<< "$json")
    [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || die "$1: no single verified digest"
    echo "$digest"
}

pin() { # <variable> <image:tag> <digest>
    echo "$1 ?= $2@$3"
    echo "* $1: $2@$3" >&2
}

melange=$(verified_digest cgr.dev/chainguard/melange:latest)
apko=$(verified_digest cgr.dev/chainguard/apko:latest)
cosign=$(verified_digest cgr.dev/chainguard/cosign:latest)
wolfi_base=$(verified_digest cgr.dev/chainguard/wolfi-base:latest)
registry=$($docker buildx imagetools inspect docker.io/library/registry:2 --format '{{json .Manifest}}' | jq -r .digest) \
    || die "cannot resolve registry:2 (docker buildx is needed)"
[[ $registry =~ ^sha256:[0-9a-f]{64}$ ]] || die "registry:2: unexpected digest '$registry'"

{
    echo "# Container images of the build tools, pinned by digest. Written by files/update-tool-images.sh"
    echo "# (make update-tool-images), do not edit by hand. A value given on the command line or in the"
    echo "# environment still wins."
    echo "# Chainguard images: signature verified for $identity"
    pin MELANGE_IMAGE cgr.dev/chainguard/melange:latest "$melange"
    pin APKO_IMAGE cgr.dev/chainguard/apko:latest "$apko"
    pin COSIGN_IMAGE cgr.dev/chainguard/cosign:latest "$cosign"
    # chown and rm of files that melange wrote as root
    pin WOLFI_BASE_IMAGE cgr.dev/chainguard/wolfi-base:latest "$wolfi_base"
    echo "# local registry of the rehearsal, digest only (no cosign signature)"
    pin REGISTRY_IMAGE docker.io/library/registry:2 "$registry"
} > "$out.new"
mv "$out.new" "$out"
git -C "$repo" diff --stat -- files/tool-images.mk
echo "next: review the diff, make release-rehearsal (each architecture), commit"
