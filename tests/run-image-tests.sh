#!/bin/bash
# Tests the container images of all flavors as built by "make irulescan" (or loaded from a
# registry under the same names).
#
# usage: tests/run-image-tests.sh [image name]       default: irulescan
# The images <image name>:<flavor>-<amd64|arm64> must exist in the local docker,
# flavors: latest, apiserver, mcpserver, dev.
#   IMAGE_ARCH   x86_64 or aarch64: test the images of that architecture, default: this machine's
#                (another one runs under emulation, which docker uses when binfmt handlers exist)
set -u

IMAGE=${1:-irulescan}
TESTS_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_DIR=$(cd "$TESTS_DIR/.." && pwd)
case ${IMAGE_ARCH:-$(uname -m)} in
    x86_64) SUFFIX=amd64 ;;
    aarch64 | arm64) SUFFIX=arm64 ;;
    *) echo "unsupported architecture ${IMAGE_ARCH:-$(uname -m)}"; exit 1 ;;
esac
image() { echo "$IMAGE:$1-$SUFFIX"; }
# images of another architecture than this machine's run under emulation
# (not a case inside $(...): the bash 3.2 of macOS cannot parse the ")" of a pattern there)
case $(uname -m) in x86_64) HOST_SUFFIX=amd64 ;; *) HOST_SUFFIX=arm64 ;; esac
EMULATED=0
[[ $SUFFIX == "$HOST_SUFFIX" ]] || EMULATED=1
# docker run without the warning that docker prints on stderr for every container of another
# platform: the tests compare stderr. $(...) waits for grep as well.
PLATFORM_WARNING="^WARNING: The requested image's platform"
docker_run() {
    if [[ $EMULATED == 1 ]]; then
        docker run "$@" 2> >(grep -v --line-buffered "$PLATFORM_WARNING" >&2)
    else
        docker run "$@"
    fi
}

WORKDIR=$(mktemp -d)
# Temporary files of the test suite that the containers read and write. They live in the tree
# under test, at the same path for the containers: the virtual machine of docker on macOS
# (Docker Desktop, Colima) shares the home directory with the Mac, but not /tmp or $TMPDIR.
mkdir -p "$REPO_DIR/build/tmp"
SHARED_TMP=$(mktemp -d "$REPO_DIR/build/tmp/image-tests.XXXXXX")
# On macOS docker runs in a virtual machine (Docker Desktop, Colima): the host network of a container
# is the machine's network, its ports are forwarded to the Mac, but a container cannot reach a
# server on the loopback of the Mac
SKIP_HOST_LOOPBACK_TESTS=0
[[ $(uname -s) == Darwin ]] && SKIP_HOST_LOOPBACK_TESTS=1
CONTAINERS=()
cleanup() {
    [[ ${#CONTAINERS[@]} -gt 0 ]] && docker rm -f "${CONTAINERS[@]}" > /dev/null 2>&1
    rm -rf "$WORKDIR" "$SHARED_TMP"
}
trap cleanup EXIT

fail() {
    echo "FAIL: $1"
    # the end of the output says what failed
    [[ $# -gt 1 ]] && echo "$2" | tail -c 3000
    exit 1
}
ok() { echo "OK: $1"; }

for flavor in latest apiserver mcpserver dev; do
    docker image inspect "$(image $flavor)" > /dev/null 2>&1 || fail "image $(image $flavor) not found in the local docker"
done

# --- every flavor: not root by default, same version ---
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$REPO_DIR/Cargo.toml" | head -n 1)
for flavor in latest apiserver mcpserver dev; do
    user=$(docker image inspect -f '{{.Config.User}}' "$(image $flavor)")
    [[ -n $user && $user != 0 && $user != root && $user != 0:* ]] || fail "$flavor image runs as a non-root user by default" "User: '$user'"
    version=$(docker run --rm --entrypoint /usr/bin/irulescan "$(image $flavor)" --version)
    [[ $version == "irulescan $VERSION" ]] || fail "$flavor image has irulescan $VERSION" "$version"
done
ok "all flavors run as a non-root user and contain irulescan $VERSION"

# --- latest: the complete test suite, with the image in place of a local binary ---
# The wrapper runs the container as the calling user, so that files of the test run stay readable.
mkdir -p "$WORKDIR/bin"
cat > "$WORKDIR/bin/irulescan" << EOF
#!/bin/bash
args=(--rm -i --network host --user "\$(id -u):\$(id -g)" -v "$REPO_DIR:$REPO_DIR:ro" -v "$SHARED_TMP:$SHARED_TMP" -w "\$PWD")
# every IRULESCAN_ variable of the test reaches the container
for name in \$(compgen -e IRULESCAN_); do
    args+=(-e "\$name")
done
EOF
if [[ $EMULATED == 1 ]]; then
    # as docker_run; exec keeps the docker client the process that the tests stop
    cat >> "$WORKDIR/bin/irulescan" << EOF
exec docker run "\${args[@]}" "$(image latest)" "\$@" 2> >(grep -v --line-buffered "$PLATFORM_WARNING" >&2)
EOF
else
    cat >> "$WORKDIR/bin/irulescan" << EOF
exec docker run "\${args[@]}" "$(image latest)" "\$@"
EOF
fi
chmod +x "$WORKDIR/bin/irulescan"
if ! (cd "$TESTS_DIR" && SKIP_PRIVATE_TESTS=1 SKIP_HOST_LOOPBACK_TESTS=$SKIP_HOST_LOOPBACK_TESTS TMPDIR="$SHARED_TMP" PATH="$WORKDIR/bin:$PATH" ./run-tests.sh > "$WORKDIR/run-tests.log" 2>&1); then
    fail "test suite against $(image latest)" "$(tail -n 40 "$WORKDIR/run-tests.log")"
fi
ok "test suite against $(image latest): $(grep -c ': OK$\|^OK' "$WORKDIR/run-tests.log") checks"

# --- latest: default command scans /scandir, as the default user ---
docker run --rm -v "$TESTS_DIR/basic:/scandir:ro" "$(image latest)" | jq 'del(.[] | select(.filepath == "all.tcl"))' > "$WORKDIR/output.json"
"$TESTS_DIR/json-equal.sh" "$WORKDIR/output.json" "$TESTS_DIR/basic/irulescan.json" || fail "latest: default command scans /scandir"
ok "latest: default command scans /scandir"

# start_server <flavor>: starts the image detached with its default command, sets URL and CONTAINER
start_server() {
    CONTAINER=$(docker run -d -p 127.0.0.1::8000 "$(image "$1")") || fail "$1 image starts"
    CONTAINERS+=("$CONTAINER")
    URL="http://$(docker port "$CONTAINER" 8000/tcp | head -n 1)"
    for _ in $(seq 1 50); do
        curl -s -o /dev/null "$URL/" && return 0
        sleep 0.1
    done
    fail "$1 image answers on $URL" "$(docker logs "$CONTAINER" 2>&1 | tail -n 20)"
}

# a container must stop on SIGTERM, without docker having to kill it after its timeout
expect_quick_stop() {
    local start=$SECONDS
    docker stop "$CONTAINER" > /dev/null
    [[ $((SECONDS - start)) -lt 5 ]] || fail "$1 image stops on SIGTERM" "took $((SECONDS - start)) s"
    ok "$1 image stops on SIGTERM"
}

# --- apiserver ---
start_server apiserver
curl -s "$URL/scan/" --data-binary "@$TESTS_DIR/basic/dangerous.tcl" > "$WORKDIR/output.json"
"$TESTS_DIR/json-equal.sh" "$WORKDIR/output.json" "$TESTS_DIR/basic/dangerous.tcl.stdin.json" || fail "apiserver image: /scan"
ok "apiserver image: /scan"
expect_quick_stop apiserver

# --- mcpserver ---
start_server mcpserver
response=$(curl -s "$URL/mcp" -H 'Accept: application/json, text/event-stream' -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"run-image-tests","version":"1"}}}' \
    | sed -n 's/^data: //p')
jq -e --arg v "$VERSION" '.result.serverInfo | .name == "irulescan" and .version == $v' <<< "$response" > /dev/null \
    || fail "mcpserver image: initialize" "$response"
ok "mcpserver image: initialize"
expect_quick_stop mcpserver

# --- dev: a shell, the patched tclsh and irulescan ---
dev() { docker_run --rm -v "$TESTS_DIR/basic:/scandir:ro" "$@"; }
out=$(dev "$(image dev)" bash -c 'id -u; command -v irulescan tclsh bash apk > /dev/null && echo tools-present')
[[ $out == *tools-present* && $(head -n 1 <<< "$out") != 0 ]] || fail "dev image: bash, tclsh, irulescan and apk for a non-root user" "$out"
ok "dev image: bash, tclsh, irulescan and apk are present, default user is not root"

out=$(dev -i "$(image dev)" tclsh 2>&1 << 'EOF'
puts [info patchlevel]
puts [expr {"abc" contains "b" and not ("abc" ends_with "x")}]
puts [catch {expr {sqrt(4)}} message]
puts $message
array set a {x 1}
parray a
EOF
)
expected=$'8.4.6\n1\n1\nunknown math function "sqrt"\na(x) = 1'
[[ $out == "$expected" ]] || fail "dev image: tclsh is Tcl 8.4.6 with the iRule expression operators" "$out"
ok "dev image: tclsh is Tcl 8.4.6 with the iRule expression operators"

dev "$(image dev)" irulescan check dangerous.tcl ok.tcl warning.tcl > "$WORKDIR/output.json"
"$TESTS_DIR/json-equal.sh" "$WORKDIR/output.json" "$TESTS_DIR/basic/irulescan.json" || fail "dev image: irulescan check"
ok "dev image: irulescan check"

echo "all image tests passed"
