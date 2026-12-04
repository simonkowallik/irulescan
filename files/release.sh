#!/bin/bash
# Local release of irulescan: builds the packages and container images, publishes and signs them.
# Everything runs on the maintainer's machine, the signing keys never leave it.
#
# Run it through make, which supplies the settings:   make release   |   make release-<step>
#
# Steps, in the order "all" runs them:
#   check     versions agree, work tree is clean and pushed, keys and tools are there
#   packages  build and sign the apk packages for all architectures
#   test      build the images for this machine and test them
#   publish   push the images of all flavors to every registry and record their digests
#   sign      sign the published digests with the cosign key
#   verify    verify the signatures with the public key in signkeys/
#   assets    static binaries (and $MACOS_BINARY if there), package archives, checksums and their signature
#   github    create the GitHub release as a draft, with notes from CHANGELOG.md
#   summary   print what was published
#
# Settings (environment, defaults in the Makefile):
#   VERSION      version to release, must be the version in Cargo.toml
#   REGISTRIES   image repositories to publish to, separated by spaces
#   FLAVORS      image flavors; "latest" is tagged <version> and latest, every other flavor
#                <version>-<flavor> and <flavor>
#   ARCH         limit to one architecture (default: all of the configs: x86_64 and aarch64)
#   MOVING_TAGS  0: only push the <version> tags, leave latest, apiserver, ... where they are
#   PACKAGES_DIR, ARTIFACTS_DIR   where make puts the packages and the release files (under build/)
#   MACOS_BINARY the macOS binary built on a Mac (make macos-binary)
#   REHEARSAL    1: local test run, see files/release-rehearsal.sh. No transparency log entry,
#                no GitHub release, no git checks
set -euo pipefail

cd "$(dirname "$0")/.."

: "${VERSION:?run this through make}"
: "${REGISTRIES:?}" "${FLAVORS:?}" "${SIGNING_KEY:?}" "${COSIGN_KEY:?}" "${COSIGN_PUB:?}" "${LOCAL_IMAGE:?}"
: "${PACKAGES_DIR:?}" "${ARTIFACTS_DIR:?}" "${MACOS_BINARY:?}"
ARCH=${ARCH:-}
MOVING_TAGS=${MOVING_TAGS:-1}
REHEARSAL=${REHEARSAL:-0}
MAKE=${MAKE:-make}
read -r -a APKO_CMD <<< "${APKO:-apko}"
read -r -a COSIGN_CMD <<< "${COSIGN:-cosign}"
# an empty password is a valid choice for the key, cosign must not prompt for it
export COSIGN_PASSWORD=${COSIGN_PASSWORD-}

RELEASE_DIR=$ARTIFACTS_DIR/release/$VERSION
DIGESTS=$RELEASE_DIR/digests.txt
ARCHS=${ARCH:-x86_64 aarch64}

# ${arr[@]+"${arr[@]}"} below: an empty array is an unbound variable under set -u in the bash 3.2 of macOS
sign_flags=()
verify_flags=()
if [[ $REHEARSAL == 1 ]]; then
    # keep rehearsals out of the public transparency log
    sign_flags=(--use-signing-config=false --tlog-upload=false)
    verify_flags=(--insecure-ignore-tlog=true)
fi

step() { printf '\n=== %s ===\n' "$*"; }
die() { echo "ERROR: $*" >&2; exit 1; }

# tag of a flavor: <version> for latest, <version>-<flavor> for the others
version_tag() { if [[ $1 == latest ]]; then echo "$VERSION"; else echo "$VERSION-$1"; fi; }

do_check() {
    step "check"
    local file version
    for file in Cargo.toml melange.yaml files/melange-libtcl-irulescan.yaml; do
        if [[ $file == Cargo.toml ]]; then
            version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$file" | head -n 1)
        else
            version=$(sed -n 's/^  version: \([0-9].*\)/\1/p' "$file" | head -n 1)
        fi
        [[ $version == "$VERSION" ]] || die "$file has version '$version', expected $VERSION (make set-version NEW_VERSION=$VERSION)"
    done
    grep -q "^## $VERSION\b" CHANGELOG.md || die "CHANGELOG.md has no section '## $VERSION'"

    [[ -f $SIGNING_KEY ]] || die "package signing key $SIGNING_KEY not found"
    [[ -f $COSIGN_KEY ]] || die "image signing key $COSIGN_KEY not found"
    [[ -f $COSIGN_PUB ]] || die "public key $COSIGN_PUB not found"
    # what users verify with must belong to the key that signs
    diff -q <("${COSIGN_CMD[@]}" public-key --key "$COSIGN_KEY" 2> /dev/null) "$COSIGN_PUB" > /dev/null \
        || die "$COSIGN_PUB is not the public key of $COSIGN_KEY"
    diff -q "$SIGNING_KEY.pub" signkeys/melange.rsa.pub > /dev/null \
        || die "signkeys/melange.rsa.pub is not $SIGNING_KEY.pub"

    "${APKO_CMD[@]}" version > /dev/null 2>&1 || die "apko does not run (APKO='${APKO:-apko}')"
    if [[ " $ARCHS " == *" aarch64 "* && $(uname -m) == x86_64 && ! -e /proc/sys/fs/binfmt_misc/qemu-aarch64 ]]; then
        die "building aarch64 needs emulation: install qemu-user-static / binfmt handlers, or set ARCH=x86_64"
    fi

    if [[ $REHEARSAL != 1 ]]; then
        [[ -z $(git status --porcelain) ]] || die "the work tree has uncommitted changes"
        git fetch --quiet origin
        [[ -n $(git branch -r --contains HEAD) ]] || die "HEAD is not pushed to origin"
        if git rev-parse -q --verify "refs/tags/$VERSION" > /dev/null \
            && [[ $(git rev-parse "$VERSION^{commit}") != $(git rev-parse HEAD) ]]; then
            die "tag $VERSION exists and is not HEAD: check the tag out to rebuild it, or bump the version"
        fi
        gh auth status > /dev/null 2>&1 || die "gh is not logged in (gh auth login)"
    fi
    echo "ok: version $VERSION, architectures: $ARCHS"
}

do_packages() {
    step "packages"
    $MAKE packages
}

do_test() {
    step "test"
    # images of one architecture, loaded into the local docker as $LOCAL_IMAGE:<flavor>-<arch>:
    # this machine's, unless ARCH names the only one that was built (ARCH=aarch64 on x86_64,
    # whose images then run under emulation)
    # melange and apko call it aarch64, macOS says arm64
    local arch=${ARCH:-$(uname -m | sed 's/^arm64$/aarch64/')}
    $MAKE irulescan ARCH="$arch"
    IMAGE_ARCH=$arch tests/run-image-tests.sh "$LOCAL_IMAGE"
}

do_publish() {
    step "publish"
    mkdir -p "$RELEASE_DIR"
    : > "$DIGESTS"
    local flavor registry reference digest arch_opt=()
    [[ -n $ARCH ]] && arch_opt=(--arch "$ARCH")
    for flavor in $FLAVORS; do
        local tags=()
        for registry in $REGISTRIES; do
            tags+=("$registry:$(version_tag "$flavor")")
            [[ $MOVING_TAGS == 1 ]] && tags+=("$registry:$flavor")
        done
        mkdir -p "$RELEASE_DIR/sbom/$flavor"
        echo "publishing $flavor: ${tags[*]}"
        reference=$("${APKO_CMD[@]}" publish ${arch_opt[@]+"${arch_opt[@]}"} --sbom-path "$RELEASE_DIR/sbom/$flavor" \
            "files/apko-$flavor.yaml" "${tags[@]}" | tail -n 1)
        digest=${reference##*@}
        [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || die "apko publish did not report a digest for $flavor: '$reference'"
        echo "$flavor $digest" >> "$DIGESTS"
    done
    cat "$DIGESTS"
}

# calls "$@" <registry>@<digest> <flavor> for every published image
for_each_image() {
    [[ -s $DIGESTS ]] || die "$DIGESTS is missing, run the publish step first"
    local flavor digest registry
    while read -r flavor digest; do
        for registry in $REGISTRIES; do
            "$@" "$registry@$digest" "$flavor"
        done
    done < "$DIGESTS"
}

sign_image() {
    echo "signing $1 ($2)"
    # --recursive: the image index and the image of every architecture
    "${COSIGN_CMD[@]}" sign --yes --key "$COSIGN_KEY" --recursive ${sign_flags[@]+"${sign_flags[@]}"} "$1"
}

verify_image() {
    local output
    output=$("${COSIGN_CMD[@]}" verify --key "$COSIGN_PUB" ${verify_flags[@]+"${verify_flags[@]}"} "$1" 2>&1) \
        || die "signature verification failed for $1: $output"
    echo "verified $1 ($2)"
}

do_sign() {
    step "sign"
    for_each_image sign_image
}

do_verify() {
    step "verify"
    for_each_image verify_image
}

do_assets() {
    step "assets"
    rm -rf "$RELEASE_DIR/assets"
    mkdir -p "$RELEASE_DIR/assets"
    local arch apk binary
    for arch in $ARCHS; do
        apk=$(ls -t "$PACKAGES_DIR/$arch/irulescan-static-$VERSION-r"*.apk 2> /dev/null | head -n 1)
        [[ -n $apk ]] || die "no irulescan-static package for $arch in $PACKAGES_DIR/$arch"
        binary=$RELEASE_DIR/assets/irulescan-$VERSION-linux-$arch
        tar -xzOf "$apk" usr/bin/irulescan-static 2> /dev/null > "$binary"
        chmod 755 "$binary"
        [[ -s $binary ]] || die "could not extract the binary from $apk"
        # the signed apk repository of this architecture, as attached to earlier releases
        # (COPYFILE_DISABLE: the tar of macOS would add the extended attributes as ._ files)
        COPYFILE_DISABLE=1 tar -czf "$RELEASE_DIR/assets/$arch.tgz" -C "$PACKAGES_DIR" "$arch"
    done
    # the macOS binary is built on a Mac (make macos-binary) and copied to this machine
    local macos=$MACOS_BINARY
    if [[ -f $macos ]]; then
        install -m 755 "$macos" "$RELEASE_DIR/assets/"
    else
        echo "note: $macos not found, the release has no macOS binary"
    fi
    (cd "$RELEASE_DIR/assets" && sha256sum -- * > sha256sums.txt)
    # one signature over the checksums covers every asset
    "${COSIGN_CMD[@]}" sign-blob --yes --key "$COSIGN_KEY" ${sign_flags[@]+"${sign_flags[@]}"} \
        --bundle "$RELEASE_DIR/assets/sha256sums.txt.cosign.bundle" "$RELEASE_DIR/assets/sha256sums.txt" > /dev/null
    "${COSIGN_CMD[@]}" verify-blob --key "$COSIGN_PUB" ${verify_flags[@]+"${verify_flags[@]}"} \
        --bundle "$RELEASE_DIR/assets/sha256sums.txt.cosign.bundle" "$RELEASE_DIR/assets/sha256sums.txt" > /dev/null 2>&1 \
        || die "signature verification failed for sha256sums.txt"
    cat "$RELEASE_DIR/assets/sha256sums.txt"
}

# release notes: the section of this version in CHANGELOG.md plus the image digests
write_notes() {
    local notes=$RELEASE_DIR/notes.md flavor digest registry
    awk -v version="$VERSION" '
        /^## / { printing = ($2 == version); next }
        printing { print }' CHANGELOG.md > "$notes"
    {
        echo
        echo "## Container images"
        echo
        echo "| Image | Tags | Digest |"
        echo "|---|---|---|"
        while read -r flavor digest; do
            printf '| %s | `%s`, `%s` | `%s` |\n' "$flavor" "$(version_tag "$flavor")" "$flavor" "$digest"
        done < "$DIGESTS"
        echo
        printf 'Published to:'
        for registry in $REGISTRIES; do printf ' `%s`' "$registry"; done
        echo
        echo
        echo 'The images and `sha256sums.txt` are signed, see [signkeys/README.md](https://github.com/simonkowallik/irulescan/blob/main/signkeys/README.md).'
    } >> "$notes"
    echo "$notes"
}

do_github() {
    step "github"
    local notes
    notes=$(write_notes)
    if [[ $REHEARSAL == 1 ]]; then
        echo "rehearsal: no GitHub release. Notes are in $notes"
        return
    fi
    if gh release view "$VERSION" > /dev/null 2>&1; then
        # a rebuild of an existing release: replace the assets, keep the release as it is
        gh release upload "$VERSION" --clobber "$RELEASE_DIR"/assets/*
    else
        gh release create "$VERSION" --draft --title "irulescan $VERSION" --notes-file "$notes" \
            --target "$(git rev-parse HEAD)" "$RELEASE_DIR"/assets/*
        echo "The release is a draft: review and publish it on GitHub. Publishing creates the tag $VERSION."
    fi
}

do_summary() {
    step "summary"
    local flavor digest registry
    echo "irulescan $VERSION"
    while read -r flavor digest; do
        for registry in $REGISTRIES; do
            echo "  $registry:$(version_tag "$flavor")$([[ $MOVING_TAGS == 1 ]] && echo " and :$flavor")  $digest"
        done
    done < "$DIGESTS"
    echo "assets: $RELEASE_DIR/assets"
    echo "tools: apko $("${APKO_CMD[@]}" version 2>&1 | sed -n 's/^GitVersion: *//p'), cosign $("${COSIGN_CMD[@]}" version 2>&1 | sed -n 's/^GitVersion: *//p')"
}

[[ $# -gt 0 ]] || die "usage: $0 all | check | packages | test | publish | sign | verify | assets | github | summary"
for requested in "$@"; do
    case $requested in
        all) do_check; do_packages; do_test; do_publish; do_sign; do_verify; do_assets; do_github; do_summary ;;
        check | packages | test | publish | sign | verify | assets | github | summary) "do_$requested" ;;
        *) die "unknown step '$requested'" ;;
    esac
done
