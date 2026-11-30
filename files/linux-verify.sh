#!/bin/bash
# Builds the apk packages twice, in two scratch copies of the work tree (paths of different
# length), with one throwaway signing key, and compares them: the Linux counterpart of
# "make macos-verify". The real keys are not read.
#
# usage: make linux-verify [ARCH=x86_64|aarch64]   default: this machine's architecture
#   LINUX_VERIFY_KEEP=1   keep build/tmp/linux-verify for inspection
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd -P)
die() { echo "ERROR: $*" >&2; exit 1; }
tool() { make -C "$repo" --no-print-directory -s print-tool-"$1"; }
# melange and apko call it aarch64, macOS says arm64
arch=${ARCH:-$(uname -m | sed 's/^arm64$/aarch64/')}
[[ $arch == arm64 ]] && arch=aarch64
[[ $arch == x86_64 || $arch == aarch64 ]] || die "unsupported architecture $arch"
docker=$(tool DOCKER)
wolfi_base=$(tool WOLFI_BASE_IMAGE)
work=$repo/build/tmp/linux-verify
# melange writes files as root
remove_work() { $docker run --rm -v "$repo/build/tmp:/b" --entrypoint rm "$wolfi_base" -rf /b/linux-verify; }
cleanup() { [[ ${LINUX_VERIFY_KEEP:-0} == 1 ]] && echo "kept: $work" || remove_work; }

[[ -d $work ]] && remove_work
trap cleanup EXIT
first=$work/a
second=$work/second-copy-with-a-longer-path
for dir in "$first" "$second"; do
    mkdir -p "$dir"
    (cd "$repo" && git ls-files -z --cached --others --exclude-standard | tar --null -T - -cf -) | tar -xf - -C "$dir"
done

# one throwaway key for both copies: the signature is part of every package
read -r -a melange <<< "$(make -C "$first" --no-print-directory -s print-tool-MELANGE CONTAINER_TOOLS=1)"
keys=$(make -C "$first" --no-print-directory -s print-tool-KEYS_DIR)
mkdir -p "$first/$keys"
(cd "$first" && "${melange[@]}" keygen "$keys/melange.rsa" > /dev/null 2>&1) || die "melange keygen failed"
make -C "$first" --no-print-directory fix-owner PACKAGES_DIR=. CONTAINER_TOOLS=1 > /dev/null
mkdir -p "$second/$keys"
cp "$first/$keys/melange.rsa" "$first/$keys/melange.rsa.pub" "$second/$keys/"

for dir in "$first" "$second"; do
    echo "=== packages for $arch in $dir"
    make -C "$dir" --no-print-directory packages CONTAINER_TOOLS=1 ARCH="$arch" > "$dir.log" 2>&1 \
        || { tail -n 30 "$dir.log"; die "the package build in $dir failed (log: $dir.log)"; }
done

differ=0
for apk in "$first/build/packages/$arch"/*.apk; do
    name=$(basename "$apk")
    [[ -f $second/build/packages/$arch/$name ]] || { echo "only in the first build: $name"; differ=1; continue; }
    a=$(shasum -a 256 < "$apk" | cut -d' ' -f1)
    b=$(shasum -a 256 < "$second/build/packages/$arch/$name" | cut -d' ' -f1)
    if [[ $a == "$b" ]]; then
        echo "same:   $name $a"
    else
        echo "DIFFER: $name $a $b"
        differ=1
    fi
done
[[ $differ == 0 ]] || die "the two builds differ (LINUX_VERIFY_KEEP=1 keeps them)"
echo "REPRODUCIBLE: the packages for $arch are identical"
