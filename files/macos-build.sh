#!/bin/bash
# Builds the macOS release binary (Apple Silicon) in a contained environment:
#   environment  the script runs with an empty environment (env -i, HOME kept for rustup): PATH is
#                the system tools and the toolchain below, nothing the calling shell sets (CFLAGS,
#                RUSTFLAGS, CC, ...) reaches the build
#   Rust         rustup-init (pinned sha256) installs into build/toolchain/ the toolchain of
#                rust-toolchain.toml; nothing from ~/.cargo, ~/.rustup or Homebrew is used
#   C, linker    the Xcode Command Line Tools: the only input taken from the machine. Their
#                versions must match files/macos-toolchain.txt (pin-xcode writes it)
#   paths        the binary contains no path of the build machine (--remap-path-prefix for Rust,
#                -ffile-prefix-map for Tcl, no debug map), so it is the same in any directory;
#                a binary with a path under /Users/ is refused
#
# usage: files/macos-build.sh              build/artifacts/macos/irulescan-<version>-macos-arm64
#        files/macos-build.sh verify       build a second time in another directory and compare
#        files/macos-build.sh pin-xcode    write the versions of the installed tools to
#                                          files/macos-toolchain.txt (then build, verify, commit)
#   MACOS_TOOLCHAIN_DIR   where the toolchain goes, default build/toolchain of the repository
set -euo pipefail

RUSTUP_VERSION=1.29.3
# https://static.rust-lang.org/rustup/archive/1.29.3/aarch64-apple-darwin/rustup-init.sha256
# (rustup-init has no signature beyond Apple's ad-hoc one)
RUSTUP_INIT_SHA256=63752a1919a3a4793173ec70f8f212621a7ce38ba6a246095984482f4de20f9f
TARGET=aarch64-apple-darwin

die() { echo "ERROR: $*" >&2; exit 1; }

# physical paths (/tmp is a symlink to /private/tmp): the compiler sees those, the prefix maps must too
here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$here/.." && pwd -P)

# an empty environment, once
if [[ -z ${IRULESCAN_MACOS_CONTAINED:-} ]]; then
    exec env -i IRULESCAN_MACOS_CONTAINED=1 PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME="$HOME" \
        ${MACOS_TOOLCHAIN_DIR:+MACOS_TOOLCHAIN_DIR="$MACOS_TOOLCHAIN_DIR"} \
        /bin/bash "$0" "$@"
fi

[[ $(uname -s) == Darwin ]] || die "builds on macOS"
[[ $(uname -m) == arm64 ]] || die "this shell runs as $(uname -m) (Rosetta?): open a native Terminal on the Apple Silicon Mac"

cd "$repo"
toolchain=${MACOS_TOOLCHAIN_DIR:-$repo/build/toolchain}
mkdir -p "$toolchain"
toolchain=$(cd "$toolchain" && pwd -P)
export RUSTUP_HOME=$toolchain/rustup
export CARGO_HOME=$toolchain/cargo
export PATH=$CARGO_HOME/bin:/usr/bin:/bin:/usr/sbin:/sbin
export LC_ALL=C
# same object format as the Rust target (its minimum is 11.0); ar without timestamps
export MACOSX_DEPLOYMENT_TARGET=11.0
export ZERO_AR_DATE=1

pin_file=$repo/files/macos-toolchain.txt
xcode_versions() {
    echo "clt=$(pkgutil --pkg-info=com.apple.pkg.CLTools_Executables 2> /dev/null | sed -n 's/^version: //p')"
    echo "developer_dir=$(xcode-select -p)"
    echo "sdk=$(xcrun --sdk macosx --show-sdk-version) ($(xcrun --sdk macosx --show-sdk-build-version))"
    echo "clang=$(clang --version | head -n 1)"
    echo "ld=$(ld -v 2>&1 | head -n 1)"
}

check_xcode() {
    [[ -f $pin_file ]] || die "no $pin_file: run files/macos-build.sh pin-xcode"
    local want got
    want=$(grep -v '^#' "$pin_file")
    got=$(xcode_versions)
    if [[ $want != "$got" ]]; then
        echo "pinned ($pin_file):" >&2; echo "$want" >&2
        echo "installed:" >&2; echo "$got" >&2
        die "the Xcode Command Line Tools differ from the pin: install the pinned version, or pin the installed one (pin-xcode), build, verify and commit the new pin (it changes the binary)"
    fi
}

# cargo reads .cargo/config.toml of every directory above the repository
check_cargo_config() {
    local dir
    dir=$(dirname "$repo")
    while :; do
        for f in "$dir/.cargo/config" "$dir/.cargo/config.toml"; do
            [[ -e $f ]] && die "$f would be read by cargo: move it away for the release build"
        done
        [[ $dir == / ]] && break
        dir=$(dirname "$dir")
    done
    return 0
}

install_rust() {
    local channel
    channel=$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)
    [[ -n $channel ]] || die "no channel in rust-toolchain.toml"
    mkdir -p "$toolchain/download"
    if [[ ! -x $CARGO_HOME/bin/rustup ]]; then
        local init=$toolchain/download/rustup-init
        curl -fsSL --proto '=https' --tlsv1.2 -o "$init" \
            "https://static.rust-lang.org/rustup/archive/$RUSTUP_VERSION/$TARGET/rustup-init"
        echo "$RUSTUP_INIT_SHA256  $init" | shasum -a 256 -c - > /dev/null || die "rustup-init does not match its sha256"
        chmod 755 "$init"
        "$init" -y --quiet --no-modify-path --profile minimal --default-toolchain none
        rustup set auto-self-update disable > /dev/null
    fi
    rustup toolchain install "$channel" --profile minimal --no-self-update > /dev/null
    # the toolchain file also asks for clippy and rustfmt, the build needs neither
    export RUSTUP_TOOLCHAIN=$channel
    echo "* rust: $(rustc --version), cargo $(cargo --version | cut -d' ' -f2), rustup $RUSTUP_VERSION in $toolchain"
}

build() {
    check_xcode
    check_cargo_config
    install_rust
    local version binary
    version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
    binary=$repo/build/artifacts/macos/irulescan-$version-macos-arm64

    CFLAGS="-O2 -ffile-prefix-map=$repo/=" files/build-libtcl.sh

    # The more specific prefix last: the last matching mapping wins. ld -S: no debug map (N_OSO
    # entries with the paths of the objects, among them the toolchain's); the release build strips
    # debug information anyway, but ld computes LC_UUID before that, with those paths in it.
    export RUSTFLAGS="--remap-path-prefix=$repo=/irulescan --remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$RUSTUP_HOME=/rustup -C link-arg=-Wl,-S"
    cargo build --release --locked --target "$TARGET"

    mkdir -p "$(dirname "$binary")"
    cp "target/$TARGET/release/irulescan" "$binary"
    chmod 755 "$binary"
    if strings -a "$binary" | grep -q '/Users/'; then
        strings -a "$binary" | grep '/Users/' | head -n 5 >&2
        die "$binary contains paths of this machine"
    fi
    "$binary" --version > /dev/null || die "$binary does not run"
    echo "built $binary"
    shasum -a 256 "$binary"
}

verify() {
    build
    local version first copy second
    version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
    first=$repo/build/artifacts/macos/irulescan-$version-macos-arm64
    # another directory, outside the repository (cargo would read its .cargo/config.toml) and with
    # a path of another length; the toolchain is shared
    local scratch
    scratch=$(mktemp -d /tmp/irulescan-macos-verify.XXXXXX)
    copy=$scratch/second-build-in-another-directory/irulescan
    mkdir -p "$copy/build/tcl/src"
    git ls-files -z --cached --others --exclude-standard | tar --null -T - -cf - | tar -xf - -C "$copy"
    cp build/tcl/src/tcl8.4.6-src.tar.gz "$copy/build/tcl/src/"
    echo "=== second build in $copy"
    MACOS_TOOLCHAIN_DIR=$toolchain "$copy/files/macos-build.sh"
    second=$copy/build/artifacts/macos/irulescan-$version-macos-arm64
    local a b
    a=$(shasum -a 256 < "$first" | cut -d' ' -f1)
    b=$(shasum -a 256 < "$second" | cut -d' ' -f1)
    [[ $a == "$b" ]] || die "the builds differ: $a and $b (cmp -l $first $second)"
    rm -rf "$scratch"
    echo "REPRODUCIBLE: both builds are $a"
}

case ${1:-build} in
    build) build ;;
    verify) verify ;;
    pin-xcode)
        { echo "# Xcode Command Line Tools of the macOS release build, written by files/macos-build.sh pin-xcode"
          xcode_versions; } > "$pin_file"
        cat "$pin_file" ;;
    *) die "usage: $0 [build | verify | pin-xcode]" ;;
esac
