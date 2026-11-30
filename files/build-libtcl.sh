#!/bin/sh
# Builds the patched Tcl 8.4.6 library that irulescan links against, for building irulescan
# from source without melange (development, CI). The package build does the same steps in
# files/melange-libtcl-irulescan.yaml: keep the source location and checksum in both in sync.
#
# Runs on Linux and on macOS (Apple Silicon) with the system tools: sh, curl, tar, patch, make and
# a C compiler (clang from the Xcode command line tools).
#
# usage: files/build-libtcl.sh [output directory]      default: build/tcl/dist
# result: <output directory>/lib/libtcl-irulescan.a
set -eu

TCL_VERSION=8.4.6
TCL_SHA256=b34feacc62442512b8893de06f3fa05e8686a054fe684fb0b848bbdfad782f78
# Hosts of the same file, tried in order; whatever is downloaded must match TCL_SHA256, so the host
# does not matter. Tcl 8.4.6 has no signature (no .asc or .sig). Checked on 2026-11-30: all three
# serve identical bytes, and every file under generic/ and unix/ equals the tag core-8-4-6 of
# github.com/tcltk/tcl (the tarball differs only in packaging: CRLF and a trailing blank line in
# Windows build files, an expanded $Id$, copies of license.terms).
TCL_URLS="https://downloads.sourceforge.net/project/tcl/Tcl/${TCL_VERSION}/tcl${TCL_VERSION}-src.tar.gz
https://www.mirrorservice.org/sites/ftp.tcl.tk/pub/tcl/tcl8_4/tcl${TCL_VERSION}-src.tar.gz
https://ftp.funet.fi/pub/languages/tcl/tcl/tcl8_4/tcl${TCL_VERSION}-src.tar.gz"
PATCH=irulescan_tcl${TCL_VERSION}.patch

os=$(uname -s)

die() { echo "ERROR: $*" >&2; exit 1; }

# macOS has no sha256sum, shasum -a 256 prints and checks the same format
sha256_check() {
    if command -v sha256sum > /dev/null 2>&1; then
        echo "$1  $2" | sha256sum -c -
    else
        echo "$1  $2" | shasum -a 256 -c -
    fi
}

# edit_file <file> <sed argument>...: sed -i differs between GNU and BSD sed
edit_file() {
    file=$1
    shift
    sed "$@" "$file" > "$file.new" || die "sed failed on $file"
    cat "$file.new" > "$file" # keeps the permissions of the file
    rm -f "$file.new"
}

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
out=${1:-"$repo/build/tcl/dist"}
work="$repo/build/tcl/src"
tarball="$work/tcl${TCL_VERSION}-src.tar.gz"

mkdir -p "$work" "$out/lib"
if [ -f "$tarball" ] && ! sha256_check "$TCL_SHA256" "$tarball" > /dev/null 2>&1; then
    echo "* $tarball does not match the checksum, downloading it again"
    rm -f "$tarball"
fi
if [ ! -f "$tarball" ]; then
    for url in $TCL_URLS; do
        echo "* downloading $url"
        if curl -fsSL --connect-timeout 20 --max-time 300 --retry 2 -o "$tarball.part" "$url" \
            && sha256_check "$TCL_SHA256" "$tarball.part"; then
            mv "$tarball.part" "$tarball"
            break
        fi
        echo "* $url failed or does not match the checksum"
        rm -f "$tarball.part"
    done
    [ -f "$tarball" ] || die "no host served tcl${TCL_VERSION}-src.tar.gz with sha256 $TCL_SHA256"
fi
sha256_check "$TCL_SHA256" "$tarball"

rm -rf "$work/tcl${TCL_VERSION}"
tar -xzf "$tarball" -C "$work"
cd "$work/tcl${TCL_VERSION}"
patch -p1 -s < "$here/$PATCH"

cd unix

case $os in
Darwin)
    # Tcl 8.4.6 (2004) knows Mac OS X 10.x. What the "Darwin-*" case of its configure sets that a
    # current macOS cannot use is removed here, in the unpacked copy only. The result is the plain
    # POSIX build of the scanner's Tcl, as on Linux, and nothing but libSystem is needed:
    #   -DHAVE_CFBUNDLE, -DMAC_OSX_TCL, tclMacOSXBundle.o, -framework CoreFoundation
    #       CoreFoundation is only used to find the Tcl library in a framework bundle, and its
    #       headers are not meant for -std=gnu89
    #   -prebind, -seg1addr
    #       obsolete linker options (prebinding is gone); LDFLAGS=-prebind would also be used for
    #       the link tests of configure
    #   tclLoadDyld.o
    #       NSModule API (removed from macOS); tclLoadDl.o loads with dlopen like on Linux
    edit_file configure \
        -e 's/-DMA${HACK}C_OSX_TCL //' \
        -e 's/-DHAVE_CFBUNDLE //' \
        -e 's/PLAT_OBJS="tclMacOSXBundle.o"/PLAT_OBJS=""/' \
        -e 's/ -framework CoreFoundation//' \
        -e 's/ -prebind -seg1addr 0x[0-9a-f]*//' \
        -e 's/LDFLAGS="-prebind"/LDFLAGS=""/' \
        -e 's/DL_OBJS="tclLoadDyld.o"/DL_OBJS="tclLoadDl.o"/'
    if grep -q 'CFBUNDLE\|MA${HACK}C_OSX_TCL\|tclMacOSXBundle\|CoreFoundation\|prebind\|tclLoadDyld' configure; then
        die "the Darwin case of the configure script of Tcl is different from what this script patches"
    fi
    # environ is not a symbol a library may refer to on macOS (tclUnixPort.h maps it to _environ,
    # which does not resolve); crt_externs.h has the documented way
    awk '{ print } /^extern char \*\*environ;/ { print "#ifdef __APPLE__"; print "#   include <crt_externs.h>"; print "#   undef environ"; print "#   define environ (*_NSGetEnviron())"; print "#endif" }' tclUnixPort.h > tclUnixPort.h.new
    cat tclUnixPort.h.new > tclUnixPort.h
    rm -f tclUnixPort.h.new
    grep -q _NSGetEnviron tclUnixPort.h || die "tclUnixPort.h of Tcl is different from what this script patches"
    # tclEnv.c defines its own environ for Mac OS X (and copies _NSGetEnviron() into it at setup):
    # with the macro above that definition is an illegal initializer, and it is not needed
    grep -q '^char \*\*environ = NULL;$' ../generic/tclEnv.c || die "tclEnv.c of Tcl is different from what this script patches"
    edit_file ../generic/tclEnv.c -e '/^char \*\*environ = NULL;$/d'

    # Same object format as the Rust target aarch64-apple-darwin (its default minimum is 11.0),
    # otherwise the linker warns that the objects are newer than the executable
    MACOSX_DEPLOYMENT_TARGET=${MACOSX_DEPLOYMENT_TARGET:-11.0}
    export MACOSX_DEPLOYMENT_TARGET
    CC=${CC:-clang}
    export CC
    # gnu89 as on Linux. Current clang makes some errors of what 2004 C code does: implicit
    # declarations (only in C99 and later, the flag is for the configure tests), int and pointer
    # conversions. They are warnings again, -w keeps the log short enough to show the real error.
    # No --enable-64bit: the configure script has no case for it on Darwin (warns and ignores it),
    # arm64 is 64 bit anyway.
    CFLAGS="${CFLAGS:--O2} -std=gnu89 -fPIC -w -Wno-error=implicit-function-declaration -Wno-error=implicit-int -Wno-error=int-conversion -Wno-error=incompatible-pointer-types -Wno-error=incompatible-function-pointer-types -Wno-unknown-warning-option" \
        ./configure --disable-shared --prefix=/usr > configure.log \
        || { tail -30 configure.log; tail -40 config.log; die "configure failed, see $PWD/config.log"; }
    ;;
*)
    # Tcl 8.4.6 is pre-C99 code: current compilers only accept it as gnu89.
    # Position independent objects, so the archive links into a PIE executable.
    CFLAGS="${CFLAGS:--O2} -std=gnu89 -fPIC" ./configure --enable-64bit --disable-shared --prefix=/usr > configure.log
    ;;
esac
make libtcl8.4.a > make.log 2>&1 || { tail -30 make.log; die "make failed, see $PWD/make.log"; }

cp libtcl8.4.a "$out/lib/libtcl-irulescan.a"
echo "* built $out/lib/libtcl-irulescan.a"
