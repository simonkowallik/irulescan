#!/bin/bash
# Rehearses the complete release without publishing anything: a scratch copy of the work tree,
# throwaway signing keys and a local registry stand in for the real ones. The real keys are
# not read, nothing reaches a public registry, the transparency log or GitHub.
#
# usage: make release-rehearsal [ARCH=x86_64]      or: files/release-rehearsal.sh
#   ARCH              architecture(s) to build, default: this machine's (no emulation needed)
#   REHEARSAL_PORT    port of the local registry, default 5000
#   REHEARSAL_KEEP=1  keep the scratch copy (build/tmp/rehearsal) and the registry for inspection
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
work=$repo/build/tmp/rehearsal
# melange and apko call it aarch64, macOS says arm64
arch=${ARCH:-$(uname -m | sed 's/^arm64$/aarch64/')}
port=${REHEARSAL_PORT:-5000}
registry=irulescan-rehearsal-registry
image=irulescan-rehearsal
docker=${DOCKER:-docker}
# pinned by digest in files/tool-images.mk
wolfi_base=$(make -C "$repo" --no-print-directory -s print-tool-WOLFI_BASE_IMAGE)
registry_image=$(make -C "$repo" --no-print-directory -s print-tool-REGISTRY_IMAGE)
# files created by melange in a container belong to root
remove_work() { $docker run --rm -v "$repo/build/tmp:/b" --entrypoint rm "$wolfi_base" -rf /b/rehearsal; }

cleanup() {
    status=$?
    if [[ ${REHEARSAL_KEEP:-0} == 1 ]]; then
        echo "kept: $work and the registry container $registry (localhost:$port)"
    else
        $docker rm -f "$registry" > /dev/null 2>&1 || true
        $docker images --format '{{.Repository}}:{{.Tag}}' | grep "^$image:" | xargs -r $docker rmi -f > /dev/null 2>&1 || true
        remove_work || true
    fi
    if [[ $status -eq 0 ]]; then echo "REHEARSAL PASSED"; else echo "REHEARSAL FAILED"; fi
    exit $status
}
trap cleanup EXIT

echo "=== rehearsal: scratch copy in $work, registry on localhost:$port, architecture $arch ==="
[[ -d $work ]] && remove_work
mkdir -p "$work/src"
# the work tree as it is, including uncommitted changes, without ignored files (local/, build/)
# (tar, not cp --parents: that is GNU only)
(cd "$repo" && git ls-files -z --cached --others --exclude-standard | tar --null -T - -cf -) | tar -xf - -C "$work/src"
cd "$work/src"

# CONTAINER_TOOLS=1 unless the caller decided otherwise: the rehearsal then only needs docker.
# The local registry needs no login, the real registry logins stay out of the tool containers.
export CONTAINER_TOOLS=${CONTAINER_TOOLS-1}
export DOCKER_CONFIG_FILE=
tool() { make --no-print-directory -s print-tool-"$1"; }
read -r -a melange <<< "$(tool MELANGE)"
read -r -a cosign <<< "$(tool COSIGN)"

echo "=== rehearsal: throwaway keys ==="
# where the Makefile looks for the real keys, in the scratch copy
keys=$(make --no-print-directory -s print-tool-KEYS_DIR)
mkdir -p "$keys"
"${melange[@]}" keygen "$keys/melange.rsa" 2>&1 | tail -n 2
COSIGN_PASSWORD= "${cosign[@]}" generate-key-pair --output-key-prefix "$keys/cosign" 2>&1 | tail -n 2
make --no-print-directory fix-owner PACKAGES_DIR=.
cp "$keys/melange.rsa.pub" "$keys/cosign.pub" signkeys/

$docker rm -f "$registry" > /dev/null 2>&1 || true
$docker run -d --name "$registry" -p "127.0.0.1:$port:5000" "$registry_image" > /dev/null

# two repositories on the local registry play the two public registries
make release REHEARSAL=1 ARCH="$arch" LOCAL_IMAGE="$image" \
    REGISTRIES="localhost:$port/irulescan localhost:$port/mirror/irulescan"
