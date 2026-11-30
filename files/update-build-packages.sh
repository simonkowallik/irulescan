#!/bin/bash
# Pins every package of the melange build environments and of the container images to its exact
# version: resolves the packages chosen in each configuration (the names above the pinned block of
# environment.contents.packages for melange, contents.packages for apko) against the Wolfi index
# with apko show-packages, and writes the result, with all dependencies, into the pinned block of
# the same list. Packages of the local repository (name@local) are built here and are not pinned;
# their runtime dependencies (glibc, libgcc, ld-linux) are listed in the image configurations.
#
# usage: make update-build-packages      or: files/update-build-packages.sh
#
# Both architectures must resolve to the same versions, and the Rust of the build environment
# must be the version of rust-toolchain.toml. Review the diff, run the rehearsal, commit.
# The versions stay installable as long as Wolfi keeps them in its index; when a build cannot
# find a pinned version any more, update.
#
# apko lock files are not used: a lock file lists every package of the image, including
# irulescan@local, whose checksum changes with every build, and it is tied to the checksum of
# the configuration file.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
die() { echo "ERROR: $*" >&2; exit 1; }
tool() { make --no-print-directory -s print-tool-"$1"; }
docker=$(tool DOCKER)
apko_image=$(tool APKO_IMAGE)
[[ $apko_image == *@sha256:* ]] || die "APKO_IMAGE is not pinned by digest: $apko_image"
channel=$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)

MARK1='# pinned: every package with its version, written by'
MARK2='# files/update-build-packages.sh (make update-build-packages), do not edit by hand'
MARK_END='# end of pinned packages'

# the chosen packages: list items after "<list indent>packages:" and before the pinned block
inputs() { # config list-indent
    awk -v li="$2" '
        BEGIN { head = li "packages:"; item = li "  - "; pinned = li "  # pinned:" }
        $0 == head && !in_list { in_list = 1; next }
        in_list && index($0, pinned) == 1 { exit }
        in_list && index($0, item) == 1 { s = substr($0, length(item) + 1); gsub(/\x27/, "", s); print s; next }
        in_list && index($0, li "  ") != 1 { exit }
    ' "$1"
}

work=$repo/build/tmp/update-build-packages
rm -rf "$work"
mkdir -p "$work"
trap 'rm -rf "$work"' EXIT

# configuration and the indent of its package list: melange build environments, then the images
# (apko-latest, -apiserver and -mcpserver include apko-base.yaml and list no packages of their own)
CONFIGS=(
    "files/melange-libtcl-irulescan.yaml|    "
    "melange.yaml|    "
    "files/apko-base.yaml|  "
    "files/apko-dev.yaml|  "
)
n=0
for entry in "${CONFIGS[@]}"; do
    config=${entry%%|*}
    indent=${entry#*|}
    # a new file per configuration: the sshfs mount of Colima (docker on macOS) can hand a
    # container the old content of a file that was just rewritten
    n=$((n + 1))
    env_file=env-$n.yaml
    names=$(inputs "$config" "$indent" | grep -v '@' || true)
    [[ -n $names ]] || die "$config: no packages found under \"${indent}packages:\""
    {
        echo "contents:"
        echo "  keyring:"
        echo "    - https://packages.wolfi.dev/os/wolfi-signing.rsa.pub"
        echo "  repositories:"
        echo "    - https://packages.wolfi.dev/os"
        echo "  packages:"
        echo "$names" | sed 's/^/    - /'
    } > "$work/$env_file"
    for arch in x86_64 aarch64; do
        $docker run --rm -v "$work:/cfg:ro" "$apko_image" show-packages --arch "$arch" \
            --format packagelock "/cfg/$env_file" 2> "$work/error" | sort > "$work/$n.$arch" \
            || die "$config: apko show-packages failed for $arch: $(tail -n 3 "$work/error")"
        [[ -s $work/$n.$arch ]] || die "$config: nothing resolved for $arch"
    done
    cmp -s "$work/$n.x86_64" "$work/$n.aarch64" \
        || die "$config: x86_64 and aarch64 resolve to different versions: $(diff "$work/$n.x86_64" "$work/$n.aarch64" | head -n 6)"
    if rust=$(grep -E '^- rust-[0-9.]+=' "$work/$n.x86_64"); then
        [[ $rust == *"=$channel-r"* ]] || die "$config: the build environment has $rust, rust-toolchain.toml has $channel"
    fi
    # the pinned block replaces the old one, or follows the chosen packages
    awk -v li="$indent" -v m1="$MARK1" -v m2="$MARK2" -v me="$MARK_END" -v pins="$work/$n.x86_64" '
        BEGIN { head = li "packages:"; ind = li "  "; b1 = ind m1; e = ind me }
        function block() { print b1; print ind m2; while ((getline line < pins) > 0) print ind line; print e }
        $0 == head && !seen { seen = 1; in_list = 1; print; next }
        in_list && $0 == b1 { skipping = 1; next }
        skipping { if ($0 == e) { skipping = 0; block(); in_list = 0; written = 1 } ; next }
        in_list && index($0, ind) != 1 { block(); in_list = 0; written = 1 }
        { print }
        END { if (in_list && !written) block() }
    ' "$config" > "$work/config.new"
    cat "$work/config.new" > "$config"
    echo "* $config: $(wc -l < "$work/$n.x86_64" | tr -d ' ') packages pinned"
done
git diff --stat -- "${CONFIGS[@]%%|*}"
echo "next: review the diff, make release-rehearsal, commit"
