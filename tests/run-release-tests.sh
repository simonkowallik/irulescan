#!/bin/bash
# Tests the published container images of a release: pulls <repository>:<version>[-<flavor>] of
# every flavor for this machine's architecture, verifies the signature of each pulled digest with
# signkeys/cosign.pub, and runs tests/run-image-tests.sh against them. Run it from a checkout of
# the release tag: the tests and the expected version come from that checkout.
#
# usage: tests/run-release-tests.sh <repository> <version>
#        tests/run-release-tests.sh ghcr.io/simonkowallik/irulescan 3.1.0
#   COSIGN_PUB           public key, default signkeys/cosign.pub of the checkout
#   COSIGN_VERIFY_FLAGS  extra flags for cosign verify (the rehearsal: --insecure-ignore-tlog=true)
set -euo pipefail

die() { echo "FAIL: $*"; exit 1; }
[[ $# -eq 2 ]] || die "usage: $0 <repository> <version>"
repository=$1
version=$2
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "version '$version' is not X.Y.Z"
[[ $repository =~ ^[a-z0-9.:/_-]+$ ]] || die "repository '$repository' has unexpected characters"

repo_dir=$(cd "$(dirname "$0")/.." && pwd)
checkout_version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$repo_dir/Cargo.toml" | head -n 1)
[[ $checkout_version == "$version" ]] || die "the checkout is version $checkout_version, not $version: check out the tag $version"
cosign_pub=${COSIGN_PUB:-$repo_dir/signkeys/cosign.pub}
[[ -f $cosign_pub ]] || die "no public key $cosign_pub"
# absolute: docker -v takes a relative path for the name of a volume
cosign_pub=$(cd "$(dirname "$cosign_pub")" && pwd)/$(basename "$cosign_pub")
read -r -a verify_flags <<< "${COSIGN_VERIFY_FLAGS:-}"
cosign_image=$(make -C "$repo_dir" --no-print-directory -s print-tool-COSIGN_IMAGE)
[[ $cosign_image == *@sha256:* ]] || die "COSIGN_IMAGE is not pinned by digest: $cosign_image"

case $(uname -m) in
    x86_64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) die "unsupported architecture $(uname -m)" ;;
esac
local_name=irulescan-releasetest
errors=$(mktemp "${TMPDIR:-/tmp}/irulescan-release-test.XXXXXX")
cleanup() {
    rm -f "$errors"
    docker images --format '{{.Repository}}:{{.Tag}}' | grep "^$local_name:" | xargs docker rmi > /dev/null 2>&1 || true
}
trap cleanup EXIT

for flavor in latest apiserver mcpserver dev; do
    tag=$version
    [[ $flavor == latest ]] || tag=$version-$flavor
    reference=$repository:$tag
    docker pull --quiet "$reference" > /dev/null || die "pull $reference"
    image_arch=$(docker image inspect -f '{{.Architecture}}' "$reference")
    [[ $image_arch == "$arch" ]] || die "$reference: pulled $image_arch, expected $arch"
    # the digest docker pulled: the signature is checked for exactly that image index
    # (docker names Docker Hub images without docker.io/)
    digest=$(docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$reference" \
        | awk -v a="$repository@sha256:" -v b="${repository#docker.io/}@sha256:" 'index($0, a) == 1 || index($0, b) == 1 { print; exit }')
    [[ -n $digest ]] || die "$reference: no digest of $repository"
    digest=$repository@${digest#*@}
    docker run --rm --network host -v "$(dirname "$cosign_pub"):/keys:ro" "$cosign_image" \
        verify --key "/keys/$(basename "$cosign_pub")" ${verify_flags[@]+"${verify_flags[@]}"} "$digest" > /dev/null 2> "$errors" \
        || die "the signature of $digest does not verify with $cosign_pub: $(tail -n 3 "$errors")"
    echo "OK: $reference ($digest): $image_arch, signature verified"
    docker tag "$reference" "$local_name:$flavor-$arch"
done

"$repo_dir/tests/run-image-tests.sh" "$local_name"
