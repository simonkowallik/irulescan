#!/bin/bash

# Compares two JSON documents; the order of array elements and of object keys does not matter.
function json_equal {
    "$TESTS_DIR/json-equal.sh" "$1" "$2"
}
TESTS_DIR=$(cd "$(dirname "$0")" && pwd)

# macOS has no timeout: use GNU coreutils' (brew install coreutils) or a small stand-in
if ! command -v timeout > /dev/null 2>&1; then
    if command -v gtimeout > /dev/null 2>&1; then
        function timeout { gtimeout "$@"; }
    else
        function timeout {
            local seconds=$1 pid watchdog status
            shift
            "$@" &
            pid=$!
            ( sleep "$seconds"; kill "$pid" 2> /dev/null ) &
            watchdog=$!
            wait "$pid"
            status=$?
            kill "$watchdog" 2> /dev/null
            return $status
        }
    fi
fi

function run-cmd-in-path {
    path=$1
    shift
    cmd=$@
    start_dir=$(pwd)
    if [[ ! -d "$path" ]]; then
        echo "Path $path does not exist."
        exit 1
    fi
    echo -n "running $cmd in $path:"
    cd "$path"
    eval "$cmd"
    if [[ $? -ne 0 ]]; then
        echo "FAIL"
        exit 1
    fi
    cd "$start_dir"
}

# $1: directory to search for iRules that have a reference (<file>.json)
# $2: "strict" makes a failed reference check fatal
function run-all-cli-checkref-tests {
    search_dir=$1
    strict=$2
    start_dir=$(pwd)
    failures=0
    IFS=$'\n'
    for file in $(find "$search_dir" |grep -e '\.tcl$' -e '\.irule$'); do
        echo "cd "$(dirname "$file")" for $file"
        cd "$(dirname "$file")"
        tcl_file="$(basename "$file")"
        json_file="$(basename "$file").json"
        if [[ -f "$json_file" ]]; then
            # to update the json file, uncomment the next lines
            #echo irulescan check "$tcl_file" | jq . > "$json_file"
            #irulescan check "$tcl_file" | jq . > "$json_file"

            echo -n "running test: ($(pwd)/ $tcl_file/$json_file): "
            irulescan checkref "$json_file"
            if [[ $? -ne 0 ]]; then
                echo "fail"
                failures=$((failures + 1))
            fi
            irulescan check -r "$json_file" "$tcl_file"
            if [[ $? -ne 0 ]]; then
                echo "fail"
                failures=$((failures + 1))
            fi
        #else
        #    echo "skipping test: $file: no json file found"
        fi
        cd "$start_dir"
    done
    echo "* total failures in $search_dir: $failures"
    if [[ $failures -ne 0 ]]; then
        echo "FAIL"
        if [[ "$strict" == "strict" ]]; then
            exit 1
        fi
    fi
}

# $1: directory with iRules; $2: "strict" makes a wrong line fatal
# The line of every finding must contain the start of its issue_location.
function check_finding_lines {
    local search_dir=$1 strict=$2 wrong=0 file count
    while IFS= read -r -d '' file; do
        count=$(irulescan check "$file" 2> /dev/null | jq --rawfile src "$file" '
            ($src | split("\n")) as $lines
            | [.[] | (.warning + .dangerous)[] | . as $f
               | select(($lines[$f.line - 1] // "") | contains($f.issue_location | split("\n")[0]) | not)]
            | length')
        if [[ "${count:-0}" -ne 0 ]]; then
            echo "wrong line in $file: $count finding(s)"
            wrong=$((wrong + count))
        fi
    done < <(find "$search_dir" -type f \( -name '*.tcl' -o -name '*.irule' -o -name '*.irul' -o -name '*.f5irule' \) -print0)
    echo "check_finding_lines $search_dir: $wrong finding(s) on a wrong line"
    if [[ $wrong -ne 0 && "$strict" == "strict" ]]; then
        echo "FAIL"
        exit 1
    fi
}

function run-cli-checkref-test {
    if [[ $# -ne 2 ]]; then
        echo "Usage: $0 <path_to_test> <file_name.json>"
        exit 1
    fi

    path_to_test=$1
    file_name=$2

    if [[ ! -f "$path_to_test/$file_name" ]]; then
        echo "File $path_to_test/$file_name does not exist."
        exit 1
    fi

    start_dir=$(pwd)
    cd "$path_to_test"
    json_file="$file_name"

    echo -n "running test: $json_file: "
    irulescan checkref $CHECKREF_OPTIONS "$json_file"

    if [[ $? -ne 0 ]]; then
        echo "FAIL"
        exit 1
    fi
    cd "$start_dir"
    return 0
}


function test_container_stdin {
    echo -n "test_container_stdin: "
    cat tests/basic/dangerous.tcl | docker run --rm -i -v "${PWD}/tests:/scandir/tests" \
        irulescan:latest check -r 'tests/basic/dangerous.tcl.stdin.json' - > output.json
    [[ "$(<output.json)" == "OK" ]] || ( echo "fail" && exit 1 )
    echo "OK"
}

function test_scandir_multi_file {
    echo -n "test_scandir_multi_file: "
    docker run --rm -v ${PWD}/tests/basic:/scandir \
    irulescan:latest > output.json
    json_equal output.json tests/basic/irulescan.json || exit 1
    echo "OK"
}

# start_apiserver [NAME=value]... [-- argument...]: starts the API server on a free port, sets
# API_URL. It listens on $API_HOST (default 127.0.0.1); API_URL always names 127.0.0.1.
# @PORT@ in a value or an argument is replaced with the port (for --public-url).
function start_apiserver {
    local port attempt env_args=() args=()
    while [[ $# -gt 0 && "$1" != "--" ]]; do
        env_args+=("$1")
        shift
    done
    shift
    args=("$@")
    # a port can be taken by the time the server binds it, so a failed start is tried again on
    # another port. 20000-31999 stays below the ephemeral range of Linux (32768 and up), which
    # the client side of every connection takes its port from.
    for attempt in 1 2 3 4 5; do
        for _ in $(seq 1 100); do
            port=$((20000 + RANDOM % 12000))
            (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null || break
        done
        env "${env_args[@]//@PORT@/$port}" irulescan apiserver --listen "${API_HOST:-127.0.0.1}:$port" "${args[@]//@PORT@/$port}" > apiserver.log 2>&1 &
        API_PID=$!
        API_URL="http://127.0.0.1:$port"
        for _ in $(seq 1 100); do
            (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && return 0
            kill -0 "$API_PID" 2> /dev/null || break
            sleep 0.1
        done
        wait "$API_PID" 2> /dev/null
        grep -q 'Address already in use' apiserver.log || break
    done
    echo "FAIL: API server did not start"
    cat apiserver.log
    exit 1
}

function stop_apiserver {
    kill "$API_PID" 2> /dev/null
    wait "$API_PID" 2> /dev/null
    rm -f apiserver.log output.json
}

# api_check <name> <expected http status> <curl arguments>...: body goes to output.json
function api_check {
    local name=$1 expected=$2 status
    shift 2
    status=$(curl -s -o output.json -w '%{http_code}' "$@")
    if [[ "$status" != "$expected" ]]; then
        echo "FAIL: $name (HTTP $status, expected $expected)"
        head -c 500 output.json
        stop_apiserver
        exit 1
    fi
}

function test_apiserver {
    start_apiserver

    echo -n "test_apiserver_plain_code: "
    api_check "scan" 200 "$API_URL/scan/" --data-binary '@basic/dangerous.tcl'
    json_equal output.json basic/dangerous.tcl.stdin.json || { stop_apiserver; exit 1; }
    echo "OK"

    echo -n "test_apiserver_multi_file: "
    api_check "scanfiles" 200 "$API_URL/scanfiles/" -F 'file=@basic/ok.tcl' -F 'file=@basic/warning.tcl' -F 'file=@basic/dangerous.tcl'
    json_equal output.json basic/irulescan.json || { stop_apiserver; exit 1; }
    echo "OK"

    echo -n "test_apiserver_suppressions: "
    api_check "scan show_suppressed" 200 "$API_URL/scan?show_suppressed=true" --data-binary '@bigip/suppress.irule'
    jq '[. + {filepath: "suppress.irule"}]' output.json > output-list.json
    json_equal output-list.json bigip/suppress.irule.show-suppressed.json || { rm -f output-list.json; stop_apiserver; exit 1; }
    api_check "scan no_suppressions" 200 "$API_URL/scan?no_suppressions=true" --data-binary '@bigip/suppress.irule'
    jq '[. + {filepath: "suppress.irule"}]' output.json > output-list.json
    json_equal output-list.json bigip/suppress.irule.no-suppressions.json || { rm -f output-list.json; stop_apiserver; exit 1; }
    rm -f output-list.json
    api_check "scanfiles default" 200 "$API_URL/scanfiles" -F 'file=@bigip/suppress.irule'
    json_equal output.json bigip/suppress.irule.json || { stop_apiserver; exit 1; }
    api_check "scanfiles show_suppressed" 200 "$API_URL/scanfiles?show_suppressed=true" -F 'file=@bigip/suppress.irule'
    json_equal output.json bigip/suppress.irule.show-suppressed.json || { stop_apiserver; exit 1; }
    api_check "both suppression options" 400 "$API_URL/scan?show_suppressed=true&no_suppressions=true" --data-binary '@bigip/suppress.irule'
    jq -e '.components.schemas.ScanFilesResponseEntry.properties | has("suppressed")' <(curl -s "$API_URL/openapi.json") > /dev/null \
        || { echo "FAIL: openapi.json has no suppressed list"; stop_apiserver; exit 1; }
    echo "OK"

    echo -n "test_apiserver_tmconf: "
    api_check "scanfiles" 200 "$API_URL/scanfiles" -F 'file=@bigip/tmconf/bigip.conf'
    json_equal output.json bigip/tmconf/bigip.conf.json || { stop_apiserver; exit 1; }
    echo "OK"

    echo -n "test_apiserver_options: "
    api_check "scan with options" 200 "$API_URL/scan?exclude_advisories=true" --data-binary '@bigip/commands.irule'
    jq '[. + {filepath: "commands.irule"}]' output.json > output-list.json
    json_equal output-list.json bigip/commands.irule.exclude-advisories.json || { rm -f output-list.json; stop_apiserver; exit 1; }
    api_check "scan with options" 200 "$API_URL/scan?exclude_unknown_commands=true" --data-binary '@bigip/commands.irule'
    jq '[. + {filepath: "commands.irule"}]' output.json > output-list.json
    json_equal output-list.json bigip/commands.irule.exclude-unknown-commands.json || { rm -f output-list.json; stop_apiserver; exit 1; }
    rm -f output-list.json
    echo "OK"

    echo -n "test_apiserver_docs: "
    api_check "documentation page" 200 "$API_URL/"
    # the page must work without internet access: no script from another host
    if grep -qE 'src="https?://' output.json; then
        echo "FAIL: the documentation page loads a script from another host"
        stop_apiserver
        exit 1
    fi
    api_check "rapidoc.js" 200 "$API_URL/rapidoc.js"
    api_check "openapi.json" 200 "$API_URL/openapi.json"
    jq -e --arg v "$(irulescan --version | cut -d' ' -f2)" '.info.version == $v and (.paths | has("/scan") and has("/scanfiles"))' output.json > /dev/null \
        || { echo "FAIL: openapi.json version or paths"; stop_apiserver; exit 1; }
    api_check "malformed multipart request" 400 "$API_URL/scanfiles" -H 'Content-Type: multipart/form-data; boundary=x' --data-binary 'not multipart'
    echo "OK"
    stop_apiserver

    echo -n "test_apiserver_auth: "
    local token=0123456789abcdef0123456789abcdef
    start_apiserver "IRULESCAN_AUTH_TOKEN=$token"
    api_check "scan without token" 401 "$API_URL/scan" --data-binary '@basic/dangerous.tcl'
    api_check "scan with wrong token" 401 "$API_URL/scan" -H "Authorization: Bearer wrong$token" --data-binary '@basic/dangerous.tcl'
    api_check "scanfiles without token" 401 "$API_URL/scanfiles" -F 'file=@basic/ok.tcl'
    api_check "scan with token" 200 "$API_URL/scan" -H "Authorization: Bearer $token" --data-binary '@basic/dangerous.tcl'
    json_equal output.json basic/dangerous.tcl.stdin.json || { stop_apiserver; exit 1; }
    api_check "documentation page stays open" 200 "$API_URL/"
    api_check "openapi.json stays open" 200 "$API_URL/openapi.json"
    if grep -q "$token" apiserver.log; then
        echo "FAIL: the token appears in the server log"
        stop_apiserver
        exit 1
    fi
    echo "OK"
    stop_apiserver
}

# expect_body <description> <text>: output.json of the last api_check holds the text
function expect_body {
    if ! grep -q "$2" output.json; then
        echo "FAIL: $1 (body: $(head -c 200 output.json))"
        stop_apiserver
        exit 1
    fi
}

# Host and Origin checks of the API server
function test_apiserver_hostcheck {
    local scan=(--data-binary '@basic/dangerous.tcl')

    echo -n "test_apiserver_hostcheck_loopback: "
    start_apiserver
    api_check "host localhost" 200 "$API_URL/scan" -H "Host: localhost:${API_URL##*:}" "${scan[@]}"
    api_check "foreign Host" 403 "$API_URL/scan" -H "Host: attacker.example" "${scan[@]}"
    expect_body "foreign Host" "Forbidden: Host header is not allowed"
    api_check "foreign Host with the port of the server" 403 "$API_URL/scan" -H "Host: attacker.example:${API_URL##*:}" "${scan[@]}"
    api_check "foreign Host on the documentation page" 403 "$API_URL/" -H "Host: attacker.example"
    api_check "foreign Host on the openapi document" 403 "$API_URL/openapi.json" -H "Host: attacker.example"
    api_check "foreign Host on an unknown path" 403 "$API_URL/nope" -H "Host: attacker.example"
    api_check "foreign Origin" 403 "$API_URL/scan" -H "Origin: https://attacker.example" "${scan[@]}"
    expect_body "foreign Origin" "Forbidden: Origin header is not allowed"
    api_check "malformed Origin" 403 "$API_URL/scan" -H "Origin: garbage" "${scan[@]}"
    api_check "Origin null" 403 "$API_URL/scan" -H "Origin: null" "${scan[@]}"
    # a request of the documentation page of the server itself
    api_check "same origin" 200 "$API_URL/scan" -H "Origin: $API_URL" "${scan[@]}"
    json_equal output.json basic/dangerous.tcl.stdin.json || { stop_apiserver; exit 1; }
    api_check "same origin by name" 200 "$API_URL/scan" -H "Host: localhost:${API_URL##*:}" -H "Origin: http://localhost:${API_URL##*:}" "${scan[@]}"
    api_check "origin on another port" 403 "$API_URL/scan" -H "Origin: http://127.0.0.1:1" "${scan[@]}"
    stop_apiserver
    echo "OK"

    echo -n "test_apiserver_hostcheck_allowed: "
    start_apiserver -- --allowed-origins https://app.example.com --allowed-hosts api.example.com
    api_check "listed origin" 200 "$API_URL/scan" -H "Origin: https://app.example.com" "${scan[@]}"
    api_check "origin that is not listed" 403 "$API_URL/scan" -H "Origin: https://attacker.example" "${scan[@]}"
    api_check "same origin next to a listed one" 200 "$API_URL/scan" -H "Origin: $API_URL" "${scan[@]}"
    api_check "listed host" 200 "$API_URL/scan" -H "Host: api.example.com" "${scan[@]}"
    api_check "loopback host next to a listed one" 200 "$API_URL/scan" "${scan[@]}"
    api_check "host that is not listed" 403 "$API_URL/scan" -H "Host: attacker.example" "${scan[@]}"
    stop_apiserver
    start_apiserver IRULESCAN_ALLOWED_HOSTS=a.example,b.example:8443 IRULESCAN_ALLOWED_ORIGINS=https://x.example
    api_check "host from the environment" 200 "$API_URL/scan" -H "Host: a.example:1234" "${scan[@]}"
    api_check "host with port from the environment" 200 "$API_URL/scan" -H "Host: b.example:8443" "${scan[@]}"
    api_check "host with another port" 403 "$API_URL/scan" -H "Host: b.example:1" "${scan[@]}"
    api_check "origin from the environment" 200 "$API_URL/scan" -H "Origin: https://x.example" "${scan[@]}"
    stop_apiserver
    start_apiserver -- --allowed-hosts '*' --allowed-origins '*'
    api_check "any host" 200 "$API_URL/scan" -H "Host: attacker.example" -H "Origin: https://attacker.example" "${scan[@]}"
    stop_apiserver
    echo "OK"

    echo -n "test_apiserver_hostcheck_public_url: "
    start_apiserver -- --public-url https://api.example.com
    api_check "public host" 200 "$API_URL/scan" -H "Host: api.example.com" "${scan[@]}"
    api_check "public host in capitals with its port" 200 "$API_URL/scan" -H "Host: API.example.com:443" "${scan[@]}"
    api_check "loopback host next to the public host" 200 "$API_URL/scan" "${scan[@]}"
    api_check "host that is not the public host" 403 "$API_URL/scan" -H "Host: attacker.example" "${scan[@]}"
    stop_apiserver
    start_apiserver IRULESCAN_PUBLIC_URL=https://api.example.com:8443
    api_check "public host with its port" 200 "$API_URL/scan" -H "Host: api.example.com:8443" "${scan[@]}"
    api_check "public host with another port" 403 "$API_URL/scan" -H "Host: api.example.com:1" "${scan[@]}"
    stop_apiserver
    echo "OK"

    echo -n "test_apiserver_hostcheck_other_address: "
    API_HOST=0.0.0.0 start_apiserver
    api_check "foreign Host and Origin without options" 200 "$API_URL/scan" -H "Host: attacker.example" -H "Origin: https://attacker.example" "${scan[@]}"
    stop_apiserver
    API_HOST=0.0.0.0 start_apiserver -- --public-url https://api.example.com
    api_check "the public URL alone does not restrict" 200 "$API_URL/scan" -H "Host: attacker.example" "${scan[@]}"
    stop_apiserver
    API_HOST=0.0.0.0 start_apiserver -- --allowed-hosts api.example.com
    api_check "listed host" 200 "$API_URL/scan" -H "Host: api.example.com" "${scan[@]}"
    api_check "foreign Host with a list" 403 "$API_URL/scan" -H "Host: attacker.example" "${scan[@]}"
    api_check "foreign Origin stays open" 200 "$API_URL/scan" -H "Origin: https://attacker.example" "${scan[@]}"
    stop_apiserver
    API_HOST=0.0.0.0 start_apiserver -- --allowed-origins https://app.example.com
    api_check "listed origin" 200 "$API_URL/scan" -H "Origin: https://app.example.com" "${scan[@]}"
    api_check "foreign Origin with a list" 403 "$API_URL/scan" -H "Origin: https://attacker.example" "${scan[@]}"
    api_check "foreign Host stays open" 200 "$API_URL/scan" -H "Host: attacker.example" "${scan[@]}"
    stop_apiserver
    echo "OK"

    echo -n "test_apiserver_hostcheck_with_auth: "
    local token=0123456789abcdef0123456789abcdef
    start_apiserver "IRULESCAN_AUTH_TOKEN=$token"
    api_check "foreign Host without token" 403 "$API_URL/scan" -H "Host: attacker.example" "${scan[@]}"
    api_check "foreign Host with token" 403 "$API_URL/scan" -H "Host: attacker.example" -H "Authorization: Bearer $token" "${scan[@]}"
    api_check "right Host without token" 401 "$API_URL/scan" "${scan[@]}"
    stop_apiserver
    echo "OK"
}

# OAuth access tokens, with the fixture keys and tokens in oauth/ (see oauth/README.md)
function jwt {
    tr -d '\n' < "oauth/$1.jwt"
}

# api_header <name>: value of a header of the last api_check that wrote api-headers.txt
function api_header {
    # awk rather than sed's I flag and \r, which the BSD sed of macOS does not have
    awk -v name="$1" 'BEGIN { n = tolower(name) ":" } tolower(substr($0, 1, length(n))) == n { v = substr($0, length(n) + 1); sub(/^ */, "", v); sub(/\r$/, "", v); print v }' api-headers.txt
}

# expect_api_header <description> <name> <expected value>
function expect_api_header {
    local value
    value=$(api_header "$2")
    if [[ "$value" != "$3" ]]; then
        echo "FAIL: $1"
        echo "$2: $value"
        echo "expected: $3"
        stop_apiserver
        exit 1
    fi
}

function test_apiserver_oauth {
    local scan=(--data-binary '@basic/dangerous.tcl') name token payload
    local oauth=(--oauth-issuer https://issuer.test --oauth-jwks-file oauth/jwks.json --public-url 'http://127.0.0.1:@PORT@'
        --oauth-audience irulescan-test --oauth-scopes irulescan:scan)

    echo -n "test_apiserver_oauth: "
    start_apiserver -- "${oauth[@]}"
    local metadata="$API_URL/.well-known/oauth-protected-resource"
    api_check "scan without token" 401 "$API_URL/scan" -D api-headers.txt "${scan[@]}"
    expect_api_header "challenge without token" www-authenticate "Bearer realm=\"irulescan\", resource_metadata=\"$metadata\", scope=\"irulescan:scan\""
    api_check "scan with access token" 200 "$API_URL/scan" -H "Authorization: Bearer $(jwt valid)" "${scan[@]}"
    json_equal output.json basic/dangerous.tcl.stdin.json || { stop_apiserver; exit 1; }
    api_check "scanfiles with ES256 access token" 200 "$API_URL/scanfiles" -H "Authorization: Bearer $(jwt valid-es256)" -F 'file=@basic/ok.tcl'
    for name in expired wrong-aud wrong-iss alg-none tampered unknown-kid; do
        api_check "scan with $name.jwt" 401 "$API_URL/scan" -D api-headers.txt -H "Authorization: Bearer $(jwt $name)" "${scan[@]}"
        [[ $(api_header www-authenticate) == 'Bearer realm="irulescan", error="invalid_token", error_description="'*"\", resource_metadata=\"$metadata\", scope=\"irulescan:scan\"" ]] \
            || { echo "FAIL: challenge for $name.jwt: $(api_header www-authenticate)"; stop_apiserver; exit 1; }
    done
    api_check "scan with wrong-aud.jwt" 401 "$API_URL/scan" -H "Authorization: Bearer $(jwt wrong-aud)" "${scan[@]}"
    expect_body "body names the reason" "unauthorized: the access token was not issued for this resource"
    api_check "scan with no-scope.jwt" 403 "$API_URL/scan" -D api-headers.txt -H "Authorization: Bearer $(jwt no-scope)" "${scan[@]}"
    expect_api_header "insufficient_scope challenge" www-authenticate "Bearer realm=\"irulescan\", error=\"insufficient_scope\", error_description=\"the access token lacks a required scope\", scope=\"irulescan:scan\", resource_metadata=\"$metadata\""
    expect_body "403 body names the scope" "forbidden: the access token lacks a required scope (irulescan:scan)"
    api_check "documentation page stays open" 200 "$API_URL/"
    api_check "openapi.json stays open" 200 "$API_URL/openapi.json"
    jq -e '.components.securitySchemes.bearer_token.description | contains("https://issuer.test") and contains("http://127.0.0.1:")' output.json > /dev/null \
        || { echo "FAIL: openapi.json describes the access token"; stop_apiserver; exit 1; }
    jq -e '.paths["/scan"].post.responses | has("403")' output.json > /dev/null || { echo "FAIL: openapi.json documents 403"; stop_apiserver; exit 1; }
    api_check "metadata" 200 "$metadata" -D api-headers.txt
    jq -e --arg base "$API_URL" '. == {resource: $base, authorization_servers: ["https://issuer.test"], scopes_supported: ["irulescan:scan"], bearer_methods_supported: ["header"], resource_name: "irulescan"}' output.json > /dev/null \
        || { echo "FAIL: metadata document: $(cat output.json)"; stop_apiserver; exit 1; }
    expect_api_header "metadata allows any origin" access-control-allow-origin '*'
    api_check "metadata with a foreign Host and Origin" 200 "$metadata" -H "Host: attacker.example" -H "Origin: https://attacker.example"
    api_check "metadata preflight" 204 "$metadata" -X OPTIONS -H "Origin: https://app.example"
    api_check "no metadata of /mcp on the API server" 404 "$metadata/mcp"
    api_check "unknown path without token" 404 "$API_URL/nope"
    api_check "unknown path with a foreign Host" 403 "$API_URL/nope" -H "Host: attacker.example"
    api_check "foreign Host with access token" 403 "$API_URL/scan" -H "Host: attacker.example" -H "Authorization: Bearer $(jwt valid)" "${scan[@]}"
    for name in valid valid-es256 expired wrong-aud wrong-iss alg-none tampered unknown-kid no-scope; do
        token=$(jwt $name)
        payload=${token#*.}
        payload=${payload%%.*}
        if grep -qF "$payload" apiserver.log; then
            echo "FAIL: $name.jwt appears in the server log"
            stop_apiserver
            exit 1
        fi
    done
    stop_apiserver

    local static=0123456789abcdef0123456789abcdef
    start_apiserver "IRULESCAN_AUTH_TOKEN=$static" -- "${oauth[@]}"
    api_check "static token next to OAuth" 200 "$API_URL/scan" -H "Authorization: Bearer $static" "${scan[@]}"
    api_check "access token next to a static token" 200 "$API_URL/scan" -H "Authorization: Bearer $(jwt valid)" "${scan[@]}"
    api_check "wrong static token next to OAuth" 401 "$API_URL/scan" -H "Authorization: Bearer wrong$static" "${scan[@]}"
    stop_apiserver

    # the default audience is the public URL: the fixture tokens are for another one
    start_apiserver IRULESCAN_OAUTH_ISSUER=https://issuer.test IRULESCAN_OAUTH_JWKS_FILE=oauth/jwks.json 'IRULESCAN_PUBLIC_URL=http://127.0.0.1:@PORT@'
    api_check "access token for another audience" 401 "$API_URL/scan" -H "Authorization: Bearer $(jwt valid)" "${scan[@]}"
    api_check "metadata from the environment" 200 "$API_URL/.well-known/oauth-protected-resource"
    jq -e 'has("scopes_supported") | not' output.json > /dev/null || { echo "FAIL: metadata without scopes"; stop_apiserver; exit 1; }
    stop_apiserver
    rm -f api-headers.txt
    echo "OK"
}

# The findings of the JSON result $1 that no result of the SARIF log $2 names, one per line.
# $3 is reported or suppressed: which findings and which results (with "suppressions") to compare.
# A finding is named when a result of its file and line has its issue_location and ends with its
# command (not checked for multi-line or long text, which the message cuts), and has the level
# error for a dangerous finding. A warning finding in a result of level error is named by the
# result: the message lists only the dangerous locations.
function sarif_uncovered {
    jq -r --slurpfile s "$2" --arg list "$3" '
        def simple: length <= 150 and (contains("\n") | not);
        ($s[0].runs[0].results
            | map(select(has("suppressions") == ($list == "suppressed")))
            | map({uri: .locations[0].physicalLocation.artifactLocation.uri,
                   line: .locations[0].physicalLocation.region.startLine, level, text: .message.text})) as $r
        | .[] | .filepath as $f
        | (if $list == "suppressed" then ((.suppressed // []) | map(. + {d: (.type == "dangerous")}))
           else ((.dangerous | map(. + {d: true})) + (.warning | map(. + {d: false}))) end)[]
        | . as $x
        | select([$r[] | select(.uri == $f and .line == ([$x.line, 1] | max)
              and (if ($x.issue_location | simple) and ($x.context | simple) and $x.issue_location != "" then
                     (.text | endswith(" in `" + $x.context + "`"))
                     and (if $x.d then .level == "error" and (.text | contains("`" + $x.issue_location + "`"))
                          else .level == "error" or (.text | contains("`" + $x.issue_location + "`")) end)
                   else true end))] | length == 0)
        | "\($f):\($x.line): \($x.message) at \($x.issue_location)"' "$1"
}

# SARIF output of "check --format sarif"
function test_sarif {
    local out=sarif-test-out
    rm -rf "$out"; mkdir -p "$out"
    local strip='del(.runs[0].tool.driver.version)'
    local fixtures=(./basic ./bigip ./issues)

    echo -n "running SARIF tests: "
    irulescan check --format sarif "${fixtures[@]}" > "$out/all.sarif" || { echo "FAIL: sarif scan"; exit 1; }
    irulescan check "${fixtures[@]}" > "$out/all.json" || { echo "FAIL: json scan"; exit 1; }

    # structure: every rule once, every result points at its rule and at one line of a file
    jq -e '
        .version == "2.1.0" and (."$schema" | type == "string")
        and (.runs | length == 1)
        and (.runs[0].tool.driver | .name == "irulescan" and (.version | length > 0) and (.informationUri | startswith("https://")))
        and ([.runs[0].tool.driver.rules[].id] as $ids | ($ids | length) == ($ids | unique | length) and ($ids | length) > 0)
        and (.runs[0].tool.driver.rules | all(
            (.shortDescription.text | length > 0) and (.fullDescription.text | length > 0) and (.help.text | length > 0)
            and (.defaultConfiguration.level | IN("error", "warning"))
            and (.properties.tags | length > 0) and (.properties.precision | IN("very-high", "high", "medium", "low"))
            and ((.properties["security-severity"] // "5.0") | test("^([1-9]|10)\\.[0-9]$"))))
        and (.runs[0] as $run | $run.results | all(
            . as $r | ($run.tool.driver.rules[$r.ruleIndex].id == $r.ruleId)
            and (.level | IN("error", "warning")) and (.message.text | length > 0)
            and (.locations | length == 1)
            and (.locations[0].physicalLocation.region.startLine | type == "number" and . >= 1 and floor == .)
            and (.locations[0].physicalLocation.artifactLocation | . as $a | .uriBaseId == "%SRCROOT%" and (.uri | length > 0 and (startswith("/") | not))
                 and ($run.artifacts[$a.index].location.uri == .uri))))
    ' "$out/all.sarif" > /dev/null || { echo "FAIL: SARIF structure"; exit 1; }

    # the same findings as the JSON result of the same files. SARIF has one result per file, rule,
    # line and command: the findings of "expr 1 + 1" are one result. A dropped finding is one that
    # no result of its file and line names (issue_location, command, level).
    # suppressed findings are left out of SARIF unless --show-suppressed is given
    if [[ $(jq '[.runs[0].results[] | select(has("suppressions"))] | length' "$out/all.sarif") != 0 ]]; then
        echo "FAIL: default SARIF has results marked as suppressed"
        exit 1
    fi
    local json_findings json_keys json_dangerous sarif_results sarif_errors uncovered
    json_findings=$(jq '[.[] | (.warning + .dangerous)[]] | length' "$out/all.json")
    json_keys=$(jq '[.[] | .filepath as $f | (.warning + .dangerous)[] | [$f, .line, .context]] | unique | length' "$out/all.json")
    json_dangerous=$(jq '[.[].dangerous[]] | length' "$out/all.json")
    sarif_results=$(jq '.runs[0].results | length' "$out/all.sarif")
    sarif_errors=$(jq '[.runs[0].results[] | select(.level == "error")] | length' "$out/all.sarif")
    if (( sarif_results >= json_findings || sarif_results < json_keys || sarif_errors > json_dangerous || sarif_errors == 0 )); then
        echo "FAIL: SARIF has $sarif_results results ($sarif_errors errors) for $json_findings findings ($json_dangerous dangerous) in $json_keys commands"
        exit 1
    fi
    uncovered=$(sarif_uncovered "$out/all.json" "$out/all.sarif" reported) || { echo "FAIL: comparing findings"; exit 1; }
    if [[ -n "$uncovered" ]]; then
        echo "FAIL: findings that no SARIF result names:"; echo "$uncovered" | head -20
        exit 1
    fi
    if [[ $(jq '[.[] | select((.warning + .dangerous) | length > 0)] | length' "$out/all.json") != $(jq '[.runs[0].results[] | .locations[0].physicalLocation.artifactLocation.uri] | unique | length' "$out/all.sarif") ]]; then
        echo "FAIL: SARIF reports another number of files than JSON"
        exit 1
    fi
    irulescan check --show-suppressed "${fixtures[@]}" > "$out/all-suppressed.json" || { echo "FAIL: json scan with --show-suppressed"; exit 1; }
    local json_suppressed sarif_suppressed
    json_suppressed=$(jq '[.[].suppressed // [] | length] | add // 0' "$out/all-suppressed.json")
    irulescan check --format sarif --show-suppressed "${fixtures[@]}" > "$out/all-suppressed.sarif" || { echo "FAIL: sarif scan with --show-suppressed"; exit 1; }
    uncovered=$(sarif_uncovered "$out/all-suppressed.json" "$out/all-suppressed.sarif" suppressed) || { echo "FAIL: comparing suppressed findings"; exit 1; }
    sarif_suppressed=$(jq '[.runs[0].results[] | select(.suppressions == [{"kind": "inSource"}] or (.suppressions[0] | .kind == "inSource" and (.justification | length > 0)))] | length' "$out/all-suppressed.sarif")
    if [[ "$json_suppressed" -eq 0 || "$sarif_suppressed" -eq 0 || "$sarif_suppressed" -gt "$json_suppressed" || -n "$uncovered" ]]; then
        echo "FAIL: SARIF lists $sarif_suppressed results for $json_suppressed suppressed findings, not named:"; echo "$uncovered" | head -20
        exit 1
    fi
    # a finding in a configuration file names its rule object
    irulescan check --format sarif bigip/tmconf/bigip.conf \
        | jq -e '[.runs[0].results[] | select(.locations[0].logicalLocations[0].name == "/Common/f1/f2/a" and (.message.text | startswith("[iRule /Common/f1/f2/a] ")))] | length == 1' > /dev/null \
        || { echo "FAIL: logical location of a configuration file finding"; exit 1; }
    # --show-suppressed adds the suppressed findings to the other results, and only those carry the marker
    if [[ $(jq '[.runs[0].results[] | select(has("suppressions") | not)] | length' "$out/all-suppressed.sarif") != "$sarif_results" ]] \
        || [[ $(jq '[.runs[0].results[] | select(has("suppressions"))] | length' "$out/all-suppressed.sarif") != "$sarif_suppressed" ]]; then
        echo "FAIL: --show-suppressed adds results other than the suppressed findings"; exit 1
    fi
    # a file whose findings are all suppressed is dropped by --exclude-empty-findings, unless they are shown
    printf 'when HTTP_REQUEST {\n    # irulescan: ignore unsafe-expression -- checked\n    expr $count + 1\n}\n' > "$out/only-suppressed.irule"
    irulescan check --format sarif --exclude-empty-findings "$out/only-suppressed.irule" \
        | jq -e '(.runs[0].results | length) == 0 and (.runs[0].artifacts | length) == 0' > /dev/null \
        || { echo "FAIL: --exclude-empty-findings keeps a file with only suppressed findings"; exit 1; }
    irulescan check --format sarif --exclude-empty-findings --show-suppressed "$out/only-suppressed.irule" \
        | jq -e '(.runs[0].results | length > 0) and all(.runs[0].results[]; has("suppressions")) and (.runs[0].artifacts | length) == 1' > /dev/null \
        || { echo "FAIL: --exclude-empty-findings with --show-suppressed"; exit 1; }
    # with --no-suppressions nothing is marked as suppressed
    irulescan check --format sarif --no-suppressions bigip/suppress.irule \
        | jq -e '[.runs[0].results[] | select(has("suppressions"))] | length == 0' > /dev/null \
        || { echo "FAIL: --no-suppressions in SARIF"; exit 1; }
    if [[ "$(jq -r '.runs[0].tool.driver.version' "$out/all.sarif")" != "$(irulescan --version | awk '{print $NF}')" ]]; then
        echo "FAIL: SARIF tool version differs from irulescan --version"
        exit 1
    fi

    # golden files: paths relative to this directory, version removed
    local golden name file
    for golden in sarif/*.sarif; do
        name=$(basename "$golden" .sarif)
        file=$(jq -r '.runs[0].artifacts[0].location.uri' "$golden")
        # name.show-suppressed.sarif is the golden file for --show-suppressed
        irulescan check --format sarif $([[ "$name" == *.show-suppressed ]] && echo --show-suppressed) "$file" | jq "$strip" > "$out/$name.sarif"
        jq "$strip" "$golden" > "$out/$name.golden"
        json_equal "$out/$name.golden" "$out/$name.sarif" || { echo "FAIL: golden file $golden"; exit 1; }
    done

    # --output writes the file and prints nothing, for both formats. The files go to a temporary
    # directory: the image tests mount this directory read-only.
    local written
    written=$(mktemp -d "${TMPDIR:-/tmp}/irulescan-test.XXXXXX")
    if [[ -n "$(irulescan check --format sarif -o "$written/o.sarif" basic/dangerous.tcl)" ]]; then
        echo "FAIL: --output printed to stdout"; exit 1
    fi
    jq -e '.version == "2.1.0" and (.runs[0].results | length > 0)' "$written/o.sarif" > /dev/null || { echo "FAIL: --output file"; exit 1; }
    if [[ -n "$(irulescan check --output "$written/o.json" basic/dangerous.tcl)" ]]; then
        echo "FAIL: --output printed to stdout (json)"; exit 1
    fi
    irulescan check basic/dangerous.tcl > "$out/stdout.json"
    json_equal "$written/o.json" "$out/stdout.json" || { echo "FAIL: --output json file"; exit 1; }
    if irulescan check --format sarif -o "$written/nonexistent/x.sarif" basic/ok.tcl 2> /dev/null || [[ -e "$written/nonexistent" ]]; then
        echo "FAIL: --output to a missing directory"; exit 1
    fi

    # options: prefix, stdin, exclusions, odd file names
    irulescan check --format sarif --sarif-path-prefix ./irules/sub/ basic/dangerous.tcl \
        | jq -e '.runs[0].results | length > 0 and all(.locations[0].physicalLocation.artifactLocation.uri == "irules/sub/basic/dangerous.tcl")' > /dev/null \
        || { echo "FAIL: --sarif-path-prefix"; exit 1; }
    IRULESCAN_SARIF_PATH_PREFIX=irules irulescan check --format sarif basic/dangerous.tcl \
        | jq -e '.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri == "irules/basic/dangerous.tcl"' > /dev/null \
        || { echo "FAIL: IRULESCAN_SARIF_PATH_PREFIX"; exit 1; }
    irulescan check --format sarif --sarif-path-prefix irules - < basic/dangerous.tcl \
        | jq -e '.runs[0].results | length > 0 and all(.locations[0].physicalLocation.artifactLocation.uri == "STDIN")' > /dev/null \
        || { echo "FAIL: stdin"; exit 1; }
    # --stdin-filename names the artifact, the prefix applies to it; the JSON result does not change
    irulescan check --format sarif --stdin-filename ./sub/a.irule - < basic/dangerous.tcl \
        | jq -e '.runs[0].artifacts[0].location.uri == "sub/a.irule" and (.runs[0].results | length > 0 and all(.locations[0].physicalLocation.artifactLocation.uri == "sub/a.irule"))' > /dev/null \
        || { echo "FAIL: --stdin-filename"; exit 1; }
    irulescan check --format sarif --sarif-path-prefix irules --stdin-filename 'a b.irule' - < basic/dangerous.tcl \
        | jq -e '.runs[0].results | length > 0 and all(.locations[0].physicalLocation.artifactLocation.uri == "irules/a%20b.irule")' > /dev/null \
        || { echo "FAIL: --stdin-filename with --sarif-path-prefix"; exit 1; }
    irulescan check --stdin-filename a.irule - < basic/dangerous.tcl > "$out/stdin-named.json"
    json_equal "$out/stdin-named.json" basic/dangerous.tcl.stdin.json || { echo "FAIL: --stdin-filename changes the JSON result"; exit 1; }
    if [[ "$(irulescan check --stdin-filename a.irule basic/ok.tcl 2>&1)" != *'--stdin-filename names the iRule read from stdin, give "-" as the path'* ]]; then
        echo "FAIL: --stdin-filename without - (message)"; exit 1
    fi
    expect_exit 2 irulescan check --stdin-filename a.irule basic/ok.tcl
    expect_exit 2 irulescan check --format sarif --stdin-filename a.irule basic/ok.tcl
    expect_exit 2 irulescan check --stdin-filename '' -
    irulescan check --format sarif --no-warn "${fixtures[@]}" \
        | jq -e '(.runs[0].results | length > 0) and ([.runs[0].results[].level] | all(. == "error"))' > /dev/null \
        || { echo "FAIL: --no-warn"; exit 1; }
    irulescan check --format sarif --exclude-empty-findings basic \
        | jq -e '[.runs[0].artifacts[].location.uri] | (index("basic/ok.tcl") == null) and (index("basic/dangerous.tcl") != null)' > /dev/null \
        || { echo "FAIL: --exclude-empty-findings"; exit 1; }
    irulescan check --format sarif basic \
        | jq -e '[.runs[0].artifacts[].location.uri] | index("basic/ok.tcl") != null' > /dev/null \
        || { echo "FAIL: files without findings are artifacts"; exit 1; }
    local odd="$out/with space/ä#%.irule"
    mkdir -p "$(dirname "$odd")"
    cp basic/dangerous.tcl "$odd"
    irulescan check --format sarif "$odd" \
        | jq -e '.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri == "sarif-test-out/with%20space/%C3%A4%23%25.irule"' > /dev/null \
        || { echo "FAIL: percent-encoded path"; exit 1; }

    # exit codes
    expect_exit 0 irulescan check --format sarif basic/dangerous.tcl
    expect_exit 1 irulescan check --format sarif --fail-on dangerous basic/dangerous.tcl
    expect_exit 1 irulescan check --format sarif --fail-on warning basic/warning.tcl
    expect_exit 0 irulescan check --format sarif --fail-on dangerous basic/warning.tcl
    expect_exit 0 irulescan check --format sarif --fail-on warning basic/ok.tcl
    expect_exit 2 irulescan check --format sarif -r basic/ok.tcl.json basic/ok.tcl
    expect_exit 2 irulescan check --output "$written/x.json" -r basic/ok.tcl.json basic/ok.tcl
    expect_exit 2 irulescan check --format sarif --sarif-path-prefix /abs basic/ok.tcl
    expect_exit 2 irulescan check --format sarif --sarif-path-prefix a/../b basic/ok.tcl
    expect_exit 2 irulescan check --sarif-path-prefix irules basic/ok.tcl
    # the environment variable is ignored for JSON output, without error or warning
    expect_exit 0 env IRULESCAN_SARIF_PATH_PREFIX=irules irulescan check --format json basic/ok.tcl
    expect_exit 0 env IRULESCAN_SARIF_PATH_PREFIX=irules irulescan check basic/ok.tcl
    if [[ "$(IRULESCAN_SARIF_PATH_PREFIX=irules irulescan check --format json basic/ok.tcl 2>&1)" != "$(irulescan check --format json basic/ok.tcl 2>&1)" ]]; then
        echo "FAIL: IRULESCAN_SARIF_PATH_PREFIX changes JSON output"; exit 1
    fi
    # the option with JSON output stays an error, also when the variable is set too
    expect_exit 2 env IRULESCAN_SARIF_PATH_PREFIX=irules irulescan check --format json --sarif-path-prefix irules basic/ok.tcl
    # the variable is not ignored for SARIF output; the option wins over it
    IRULESCAN_SARIF_PATH_PREFIX=irules irulescan check --format sarif --sarif-path-prefix other basic/dangerous.tcl \
        | jq -e '.runs[0].results | length > 0 and all(.locations[0].physicalLocation.artifactLocation.uri == "other/basic/dangerous.tcl")' > /dev/null \
        || { echo "FAIL: --sarif-path-prefix does not win over IRULESCAN_SARIF_PATH_PREFIX"; exit 1; }
    if [[ "$(irulescan check --format json --sarif-path-prefix irules basic/ok.tcl 2>&1)" != 'ERROR: --sarif-path-prefix only changes the file paths of SARIF output, add --format sarif' ]]; then
        echo "FAIL: --sarif-path-prefix without --format sarif (message)"; exit 1
    fi
    expect_exit 2 irulescan check --format sarif basic/does-not-exist.tcl
    expect_exit 2 irulescan check --format sarif --output "$written/nonexistent/x" basic/ok.tcl
    expect_exit 2 irulescan check --format xml basic/ok.tcl
    expect_exit 2 irulescan checkref --format sarif basic/ok.tcl.json
    # the SARIF file is written before --fail-on decides
    irulescan check --format sarif --fail-on dangerous -o "$written/failed.sarif" basic/dangerous.tcl
    jq -e '.runs[0].results | length > 0' "$written/failed.sarif" > /dev/null || { echo "FAIL: SARIF file of a failed check"; exit 1; }

    rm -rf "$out" "$written"
    echo "OK"
}

# check pwd is "tests"
if [[ $(basename "$PWD") != "tests" ]]; then
    echo "Please run this script from the 'tests' directory."
    exit 1
fi

if ! command -v irulescan &> /dev/null; then
    echo "irulescan command not found. Please install irulescan first."
    exit 1
fi
if ! command -v jq &> /dev/null; then
    echo "jq command not found. Please install jq first."
    exit 1
fi

# tests

# apiserver tests
test_apiserver
test_apiserver_hostcheck
test_apiserver_oauth

# run specific checkref tests
CHECKREF_OPTIONS="" run-cli-checkref-test ./basic irulescan.json
CHECKREF_OPTIONS="--no-warn" run-cli-checkref-test ./basic irulescan_nowarn.json

# run all checkref tests: the tracked ones must pass
for dir in ./basic ./bigip ./issues; do
    run-all-cli-checkref-tests "$dir" strict
done
# The maintainer's larger corpus is not part of the repository (local/ is git-ignored), so it is
# skipped when absent, and its failures are reported only. PRIVATE_TESTS_DIR is relative to tests/.
PRIVATE_TESTS_DIR=${PRIVATE_TESTS_DIR:-../local/tests}
if [[ -d $PRIVATE_TESTS_DIR && -z "${SKIP_PRIVATE_TESTS:-}" ]]; then
    run-all-cli-checkref-tests "$PRIVATE_TESTS_DIR"
fi

# the line of a finding is where its issue_location starts
for dir in ./basic ./bigip ./issues; do
    check_finding_lines "$dir" strict
done
if [[ -d $PRIVATE_TESTS_DIR && -z "${SKIP_PRIVATE_TESTS:-}" ]]; then
    check_finding_lines "$PRIVATE_TESTS_DIR"
fi

# run specific cli tests
run-cmd-in-path ./basic irulescan check --exclude-empty-findings -r irulescan_exclude_empty.json .
run-cmd-in-path ./bigip irulescan check --exclude-unknown-commands -r commands.irule.exclude-unknown-commands.json commands.irule
run-cmd-in-path ./bigip irulescan check --exclude-advisories -r commands.irule.exclude-advisories.json commands.irule
run-cmd-in-path ./bigip irulescan checkref --exclude-advisories commands.irule.exclude-advisories.json
# suppression comments, shown and ignored
run-cmd-in-path ./bigip irulescan check --show-suppressed -r suppress.irule.show-suppressed.json suppress.irule
run-cmd-in-path ./bigip irulescan checkref --show-suppressed suppress.irule.show-suppressed.json
run-cmd-in-path ./bigip irulescan check --no-suppressions -r suppress.irule.no-suppressions.json suppress.irule
run-cmd-in-path ./bigip irulescan checkref --no-suppressions suppress.irule.no-suppressions.json
# a BIG-IP configuration file: only its rule objects are scanned
run-cmd-in-path ./bigip/tmconf irulescan check -r bigip.conf.json bigip.conf
run-cmd-in-path ./bigip/tmconf irulescan checkref bigip.conf.json
# several paths in one call give the same entries as one call per path
echo -n "test_multiple_paths: "
irulescan check basic/ok.tcl basic/warning.tcl basic/dangerous.tcl | jq 'map(.filepath |= sub("^basic/"; ""))' > output.json
json_equal output.json basic/irulescan.json || { rm -f output.json; exit 1; }
rm -f output.json
echo "OK"

# exit codes of check
function expect_exit {
    local expected=$1
    shift
    "$@" > /dev/null 2>&1
    local status=$?
    if [[ $status -ne $expected ]]; then
        echo "FAIL: exit code $status, expected $expected: $*"
        exit 1
    fi
}
echo -n "test_exit_codes: "
expect_exit 0 irulescan check basic/dangerous.tcl
expect_exit 0 irulescan check --fail-on dangerous basic/warning.tcl
expect_exit 1 irulescan check --fail-on warning basic/warning.tcl
expect_exit 1 irulescan check --fail-on dangerous basic/dangerous.tcl
expect_exit 0 irulescan check --fail-on warning basic/ok.tcl
expect_exit 1 irulescan check --fail-on dangerous basic
expect_exit 0 irulescan check basic/ok.tcl basic/warning.tcl bigip
expect_exit 2 irulescan check - basic/ok.tcl
expect_exit 1 irulescan check -r basic/ok.tcl.json basic/dangerous.tcl
expect_exit 2 irulescan check basic/does-not-exist.tcl
expect_exit 2 irulescan check -r basic/does-not-exist.json basic/ok.tcl
expect_exit 2 irulescan checkref basic/ok.tcl
# --fail-on counts reported findings: a suppressed dangerous finding passes
# a template under TMPDIR: macOS mktemp ignores TMPDIR without one, and the image tests set it
SUPPRESSED_ONLY=$(mktemp "${TMPDIR:-/tmp}/irulescan-test.XXXXXX")
printf 'when HTTP_REQUEST {\n    # irulescan: ignore unsafe-code-block -- test\n    eval $x\n}\n' > "$SUPPRESSED_ONLY"
expect_exit 0 irulescan check --fail-on dangerous "$SUPPRESSED_ONLY"
expect_exit 0 irulescan check --fail-on dangerous --show-suppressed "$SUPPRESSED_ONLY"
expect_exit 1 irulescan check --fail-on dangerous --no-suppressions "$SUPPRESSED_ONLY"
expect_exit 2 irulescan check --no-suppressions --show-suppressed "$SUPPRESSED_ONLY"
expect_exit 2 irulescan checkref --no-suppressions --show-suppressed bigip/suppress.irule.json
rm -f "$SUPPRESSED_ONLY"
echo "OK"

# an iRule larger than BIG-IP stores (65,519 characters), generated: 20 + 1 + N + 2 characters
echo -n "test_irule_too_large: "
LARGE_IRULE=$(mktemp "${TMPDIR:-/tmp}/irulescan-test.XXXXXX")
TOO_LARGE='[.[0].warning[] | select(.message == "iRule is larger than 65519 characters, BIG-IP cannot store it")]'
{ printf 'when HTTP_REQUEST {\n#'; head -c 65496 /dev/zero | tr '\0' 'a'; printf '\n}\n\n'; } > "$LARGE_IRULE"
irulescan check "$LARGE_IRULE" | jq -e "$TOO_LARGE == []" > /dev/null || { echo "FAIL: an iRule of 65,519 characters"; rm -f "$LARGE_IRULE"; exit 1; }
# a new file, not the same one rewritten: the sshfs mount of Colima (image tests on macOS) can
# still hand the container the content it read a moment ago
rm -f "$LARGE_IRULE"
LARGE_IRULE=$(mktemp "${TMPDIR:-/tmp}/irulescan-test.XXXXXX")
{ printf '\n  when HTTP_REQUEST {\n#'; head -c 65497 /dev/zero | tr '\0' 'a'; printf '\n}\n'; } > "$LARGE_IRULE"
irulescan check "$LARGE_IRULE" | jq -e "$TOO_LARGE == [{\"message\": \"iRule is larger than 65519 characters, BIG-IP cannot store it\", \"issue_location\": \"when HTTP_REQUEST {\", \"context\": \"when HTTP_REQUEST {\", \"line\": 2}]" > /dev/null \
    || { echo "FAIL: an iRule of 65,520 characters"; rm -f "$LARGE_IRULE"; exit 1; }
rm -f "$LARGE_IRULE"
# input the scanner once panicked on
expect_exit 0 bash -c "printf 'eval \$x\\0' | irulescan check -"
expect_exit 0 bash -c "printf 'expr %0194d\\xc3\\x9f \$x' 0 | irulescan check -"
echo "OK"

# invalid Host/Origin entries and public URLs are refused at start, by both servers
echo -n "test_server_option_errors: "
for server in apiserver mcpserver; do
    expect_exit 2 irulescan $server --allowed-hosts 'bad host'
    expect_exit 2 irulescan $server --allowed-hosts 'ok.example,host:port'
    expect_exit 2 irulescan $server --allowed-origins app.example.com
    expect_exit 2 irulescan $server --allowed-origins 'https://ok.example,bad origin'
    expect_exit 2 env 'IRULESCAN_ALLOWED_HOSTS=ok.example,bad host' irulescan $server
    expect_exit 2 env 'IRULESCAN_ALLOWED_ORIGINS=nonsense' irulescan $server
    expect_exit 2 irulescan $server --public-url irulescan.example.com
    expect_exit 2 irulescan $server --public-url https://x.example/prefix
    expect_exit 2 irulescan $server --public-url http://x.example
    expect_exit 2 irulescan $server --public-url 'https://user@x.example'
    expect_exit 2 irulescan $server --public-url 'https://x.example?a=b'
    expect_exit 2 env IRULESCAN_PUBLIC_URL=ftp://x.example irulescan $server
done
echo "OK"

# invalid OAuth configurations are refused at start, also when given in the environment
# (timeout: a server that starts by mistake must not stop the tests)
echo -n "test_oauth_option_errors: "
: > oauth-empty-jwks.json
echo '{"keys": [{"kty": "RSA", "use": "enc", "n": "AQAB", "e": "AQAB"}]}' > oauth-enc-jwks.json
OAUTH_OK=(--oauth-issuer https://issuer.test --oauth-jwks-file oauth/jwks.json --public-url https://irulescan.example.com)
for server in apiserver mcpserver; do
    expect_exit 2 timeout 10 irulescan $server --oauth-issuer https://issuer.test --oauth-jwks-file oauth/jwks.json
    expect_exit 2 timeout 10 env IRULESCAN_OAUTH_ISSUER=https://issuer.test IRULESCAN_OAUTH_JWKS_FILE=oauth/jwks.json irulescan $server
    expect_exit 2 timeout 10 irulescan $server --oauth-jwks-file oauth/jwks.json
    expect_exit 2 timeout 10 env IRULESCAN_OAUTH_JWKS_FILE=oauth/jwks.json irulescan $server
    expect_exit 2 timeout 10 irulescan $server --oauth-scopes irulescan:scan
    expect_exit 2 timeout 10 env IRULESCAN_OAUTH_AUDIENCE=x irulescan $server
    expect_exit 2 timeout 10 irulescan $server "${OAUTH_OK[@]}" --public-url https://irulescan.example.com/prefix
    expect_exit 2 timeout 10 irulescan $server "${OAUTH_OK[@]}" --public-url http://irulescan.example.com
    expect_exit 2 timeout 10 irulescan $server --oauth-issuer http://issuer.test --oauth-jwks-file oauth/jwks.json --public-url https://irulescan.example.com
    expect_exit 2 timeout 10 irulescan $server --oauth-issuer 'https://issuer.test/?x' --oauth-jwks-file oauth/jwks.json --public-url https://irulescan.example.com
    expect_exit 2 timeout 10 irulescan $server "${OAUTH_OK[@]}" --oauth-scopes offline_access
    expect_exit 2 timeout 10 irulescan $server "${OAUTH_OK[@]}" --oauth-scopes 'a"b'
    expect_exit 2 timeout 10 env 'IRULESCAN_OAUTH_SCOPES=a b' irulescan $server "${OAUTH_OK[@]}"
    expect_exit 2 timeout 10 irulescan $server "${OAUTH_OK[@]}" --oauth-audience 'a\b'
    expect_exit 2 timeout 10 irulescan $server --oauth-issuer https://issuer.test --oauth-jwks-file oauth-empty-jwks.json --public-url https://irulescan.example.com
    expect_exit 2 timeout 10 irulescan $server --oauth-issuer https://issuer.test --oauth-jwks-file oauth-enc-jwks.json --public-url https://irulescan.example.com
    expect_exit 2 timeout 10 irulescan $server --oauth-issuer https://issuer.test --oauth-jwks-file oauth/does-not-exist.json --public-url https://irulescan.example.com
    expect_exit 2 timeout 10 irulescan $server "${OAUTH_OK[@]}" --oauth-jwks-uri https://issuer.test/keys
    expect_exit 2 timeout 10 env IRULESCAN_OAUTH_JWKS_URI=https://issuer.test/keys irulescan $server "${OAUTH_OK[@]}"
    expect_exit 2 timeout 10 irulescan $server "${OAUTH_OK[@]}" --oauth-ca-file oauth/tls-ca.crt
    expect_exit 2 timeout 10 irulescan $server --oauth-ca-file oauth/tls-ca.crt
    expect_exit 2 timeout 10 irulescan $server --oauth-jwks-uri https://issuer.test/keys
    expect_exit 2 timeout 10 irulescan $server --oauth-issuer http://127.0.0.1:1 --public-url https://irulescan.example.com
    expect_exit 2 timeout 10 env IRULESCAN_OAUTH_ISSUER=http://127.0.0.1:1 IRULESCAN_PUBLIC_URL=https://irulescan.example.com irulescan $server
    expect_exit 2 timeout 10 irulescan $server --oauth-issuer https://issuer.test --oauth-jwks-uri http://127.0.0.1:1/keys --public-url https://irulescan.example.com
    expect_exit 2 timeout 10 irulescan $server --oauth-issuer https://issuer.test --oauth-jwks-uri http://issuer.test/keys --public-url https://irulescan.example.com
    expect_exit 2 timeout 10 irulescan $server --oauth-issuer https://issuer.test --oauth-ca-file oauth/jwks.json --public-url https://irulescan.example.com
done
if ! irulescan mcpserver --oauth-issuer http://127.0.0.1:1/realms/r --public-url https://irulescan.example.com 2>&1 \
        | grep -q 'cannot find the keys of http://127.0.0.1:1/realms/r: discovery failed: http://127.0.0.1:1/.well-known/oauth-authorization-server/realms/r: cannot connect'; then
    echo "FAIL: an unreachable issuer is reported with the URLs tried"
    exit 1
fi
if ! irulescan apiserver --oauth-issuer https://issuer.test --oauth-jwks-file oauth-enc-jwks.json --public-url https://irulescan.example.com 2>&1 | grep -q 'no usable signature key'; then
    echo "FAIL: a key set without a usable key is reported"
    exit 1
fi
rm -f oauth-empty-jwks.json oauth-enc-jwks.json
echo "OK"

# SARIF output
test_sarif

# MCP server tests
./run-mcp-tests.sh > mcp-tests.log 2>&1
if [[ $? -ne 0 ]]; then
    cat mcp-tests.log
    rm -f mcp-tests.log
    echo "FAIL"
    exit 1
fi
echo "MCP server tests: $(grep -c '^OK' mcp-tests.log) checks OK"
rm -f mcp-tests.log

echo "ALL TESTS PASSED"