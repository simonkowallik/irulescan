#!/bin/bash
# Tests for the MCP server (irulescan mcpserver), using curl and jq.
# Run from the tests directory with irulescan in PATH: ./run-mcp-tests.sh
# Stops at the first failed check and exits non-zero.

set -u

if [[ $(basename "$PWD") != "tests" ]]; then
    echo "Please run this script from the 'tests' directory."
    exit 1
fi
for cmd in irulescan curl jq; do
    if ! command -v "$cmd" &>/dev/null; then
        echo "$cmd command not found. Please install $cmd first."
        exit 1
    fi
done

SKILL_URI="skill://irulescan/SKILL.md"
LEGACY_URI="irulescan://good-practices"
SKILL_FILE="../skills/irulescan/SKILL.md"
NEW_VERSION="2026-07-28"
META='{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"run-mcp-tests","version":"1"}}'

# a template under TMPDIR: macOS mktemp ignores TMPDIR without one, and the image tests set it to a
# directory that the containers see
WORKDIR=$(mktemp -d "${TMPDIR:-/tmp}/irulescan-mcp-test.XXXXXX")
SERVER_PIDS=()
cleanup() {
    # ${arr[@]+...}: an empty array is an unbound variable under set -u in the bash 3.2 of macOS
    for pid in ${SERVER_PIDS[@]+"${SERVER_PIDS[@]}"}; do
        kill "$pid" 2>/dev/null
        wait "$pid" 2>/dev/null
    done
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

fail() {
    echo "FAIL: $1"
    if [[ $# -gt 1 ]]; then
        echo "$2" | head -c 3000
        echo
    fi
    exit 1
}
ok() {
    echo "OK: $1"
}

port_in_use() {
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

# start_server <logfile> [extra args]: starts irulescan mcpserver on a free port, sets BASE_URL.
# @PORT@ in an argument is replaced with the port (for --public-url).
start_server() {
    local log=$1 port attempt
    shift
    # a port can be taken by the time the server binds it, so a failed start is tried again on
    # another port. 20000-31999 stays below the ephemeral range of Linux (32768 and up), which
    # the client side of every connection takes its port from.
    for attempt in 1 2 3 4 5; do
        for _ in $(seq 1 100); do
            port=$((20000 + RANDOM % 12000))
            port_in_use "$port" || break
        done
        irulescan mcpserver --listen "127.0.0.1:$port" "${@//@PORT@/$port}" >"$log" 2>&1 &
        local pid=$!
        SERVER_PIDS+=($pid)
        for _ in $(seq 1 100); do
            if port_in_use "$port"; then
                BASE_URL="http://127.0.0.1:$port"
                return 0
            fi
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        grep -q 'Address already in use' "$log" || break
    done
    fail "server starts on port $port" "$(cat "$log")"
}

# headers every post sends in addition, eg. an Authorization header
AUTH_HEADERS=()

# post <url> <json body> [header]...: sets STATUS, MSG (the JSON-RPC message, from a JSON or SSE response)
post() {
    local url=$1 body=$2 header
    shift 2
    local args=()
    for header in "$@" ${AUTH_HEADERS[@]+"${AUTH_HEADERS[@]}"}; do
        args+=(-H "$header")
    done
    printf '%s' "$body" >"$WORKDIR/request"
    STATUS=$(curl -s -o "$WORKDIR/body" -D "$WORKDIR/headers" -w '%{http_code}' \
        -H 'Accept: application/json, text/event-stream' -H 'Content-Type: application/json' \
        ${args[@]+"${args[@]}"} --data-binary "@$WORKDIR/request" "$url")
    if grep -qi '^content-type: text/event-stream' "$WORKDIR/headers"; then
        MSG=$(sed -n 's/^data: //p' "$WORKDIR/body" | jq -c 'select(type == "object" and (has("result") or has("error")))' 2>/dev/null | tail -n 1)
    else
        MSG=$(cat "$WORKDIR/body")
    fi
}

# response_header <name>: value of a header of the last response
response_header() {
    awk -v name="$1" 'BEGIN { n = tolower(name) ":" } tolower(substr($0, 1, length(n))) == n { v = substr($0, length(n) + 1); sub(/^ */, "", v); sub(/\r$/, "", v); print v }' "$WORKDIR/headers"
}

# expect <check name> <jq filter> [jq args]...: the filter must be true for MSG
expect() {
    local name=$1 filter=$2
    shift 2
    if ! jq -e "$@" "$filter" <<<"$MSG" >/dev/null 2>&1; then
        fail "$name" "HTTP $STATUS: $MSG"
    fi
    ok "$name"
}

expect_status() {
    [[ $STATUS == "$2" ]] || fail "$1 (HTTP $STATUS, expected $2)" "$MSG"
}

# scan_params <irule file> [arguments json]: params of a tools/call for scan
scan_params() {
    local extra=${2:-}
    [[ -n $extra ]] || extra='{}'
    jq -nc --rawfile irule "$1" --argjson extra "$extra" '{name: "scan", arguments: ({irule: $irule} + $extra)}'
}

DANGEROUS_TCL=basic/dangerous.tcl
DANGEROUS_JSON=basic/dangerous.tcl.stdin.json
OK_TCL=basic/ok.tcl
TMCONF=bigip/tmconf/bigip.conf
SUPPRESS=bigip/suppress.irule
REGEX=bigip/regex.irule
OPTIONS_TCL="$WORKDIR/options.tcl"
cat >"$OPTIONS_TCL" <<'EOF'
when HTTP_REQUEST {
    unknown_command_xyz
    PEM::subscriber info
    expr 1 + 1
}
EOF
UNKNOWN='.message == "command is unknown" and .issue_location == "unknown_command_xyz"'
ADVISORY='(.message | startswith("command is named in security advisory K000163946")) and .issue_location == "PEM::subscriber"'
UNSAFE_EXPR='(.message | startswith("unsafe expression, use braces")) and .context == "expr 1 + 1"'

# checks shared by both protocol generations; call <method> <params json> [Mcp-Name] sends one request
common_checks() {
    local label=$1

    call tools/list '{}'
    expect "$label tools/list: scan with inputSchema and outputSchema" \
        '.result.tools | map(select(.name == "scan")) | length == 1 and (.[0].inputSchema.properties | has("irule") and has("no_warn") and has("exclude_unknown_commands") and has("exclude_advisories")) and (.[0].inputSchema.required == ["irule"]) and (.[0].outputSchema.properties | has("warning") and has("dangerous"))'
    expect "$label tools/list: scan title and annotations" \
        '.result.tools[0] | (.title | length > 0) and (.annotations | .readOnlyHint == true and .idempotentHint == true and .openWorldHint == false and .destructiveHint == false)'

    call tools/call "$(scan_params "$DANGEROUS_TCL")" scan
    expect "$label scan dangerous.tcl: structuredContent equals $DANGEROUS_JSON" \
        '.result.isError == false and .result.structuredContent == $ref[0]' --slurpfile ref "$DANGEROUS_JSON"
    expect "$label scan dangerous.tcl: text content equals $DANGEROUS_JSON" \
        '.result.content[0].type == "text" and (.result.content[0].text | fromjson) == $ref[0]' --slurpfile ref "$DANGEROUS_JSON"

    call tools/call "$(scan_params "$OPTIONS_TCL")" scan
    expect "$label scan defaults: unknown command, advisory and unsafe expression warnings" \
        "(.result.structuredContent.warning | any($UNKNOWN) and any($ADVISORY) and any($UNSAFE_EXPR))"
    call tools/call "$(scan_params "$OPTIONS_TCL" '{"exclude_unknown_commands": true}')" scan
    expect "$label scan exclude_unknown_commands" \
        "(.result.structuredContent.warning | (any($UNKNOWN) | not) and any($ADVISORY) and any($UNSAFE_EXPR))"
    call tools/call "$(scan_params "$OPTIONS_TCL" '{"exclude_advisories": true}')" scan
    expect "$label scan exclude_advisories" \
        "(.result.structuredContent.warning | any($UNKNOWN) and (any($ADVISORY) | not) and any($UNSAFE_EXPR))"
    call tools/call "$(scan_params "$OPTIONS_TCL" '{"no_warn": true}')" scan
    expect "$label scan no_warn" '.result.structuredContent == {"warning": [], "dangerous": []}'

    call tools/list '{}'
    expect "$label tools/list: suppression options and the optional suppressed list" \
        '.result.tools[0] | (.inputSchema.properties | has("no_suppressions") and has("show_suppressed")) and (.outputSchema.properties | has("suppressed")) and ((.outputSchema.required // []) | index("suppressed") | not)'
    call tools/call "$(scan_params "$SUPPRESS")" scan
    expect "$label scan with suppression comments equals $SUPPRESS.json" \
        '.result.isError == false and .result.structuredContent == ($ref[0][0] | del(.filepath))' --slurpfile ref "$SUPPRESS.json"
    call tools/call "$(scan_params "$SUPPRESS" '{"show_suppressed": true}')" scan
    expect "$label scan show_suppressed equals $SUPPRESS.show-suppressed.json" \
        '.result.isError == false and .result.structuredContent == ($ref[0][0] | del(.filepath))' --slurpfile ref "$SUPPRESS.show-suppressed.json"
    call tools/call "$(scan_params "$SUPPRESS" '{"no_suppressions": true}')" scan
    expect "$label scan no_suppressions equals $SUPPRESS.no-suppressions.json" \
        '.result.isError == false and .result.structuredContent == ($ref[0][0] | del(.filepath))' --slurpfile ref "$SUPPRESS.no-suppressions.json"
    call tools/call "$(scan_params "$SUPPRESS" '{"no_suppressions": true, "show_suppressed": true}')" scan
    expect "$label scan with both suppression options is a tool error" \
        '.result.isError == true and (.result.content[0].text | contains("cannot be combined"))'

    call tools/call "$(scan_params "$TMCONF")" scan
    expect "$label scan of a BIG-IP configuration file equals $TMCONF.json" \
        '.result.isError == false and .result.structuredContent == ($ref[0][0] | del(.filepath))' --slurpfile ref "$TMCONF.json"

    call tools/call "$(scan_params "$REGEX")" scan
    expect "$label scan regex.irule: the regular expression findings equal $REGEX.json" \
        '.result.isError == false and .result.structuredContent == ($ref[0][0] | del(.filepath)) and (.result.structuredContent.warning | any(.message == "regular expression does not compile: invalid repetition count(s)" and .issue_location == "{^a{256}$}" and .line == 4))' --slurpfile ref "$REGEX.json"

    call tools/call "$(scan_params "$OK_TCL")" scan
    expect "$label scan ok.tcl: no findings" \
        '.result.isError == false and .result.structuredContent == {"warning": [], "dangerous": []} and (.result.content[0].text | fromjson) == {"warning": [], "dangerous": []}'

    # a NUL byte once made the scanner panic: now it is scanned like any other text
    call tools/call "$(jq -nc '{name: "scan", arguments: {irule: ("set a " + ([0] | implode) + "b")}}')" scan
    expect "$label scan with a NUL byte is a normal result" \
        '.result.isError == false and (.result.structuredContent | has("warning") and has("dangerous")) and (has("error") | not)'

    call resources/list '{}'
    expect "$label resources/list: skill listed as text/markdown, legacy URI not listed" \
        '.result.resources | length == 1 and .[0].uri == $uri and .[0].mimeType == "text/markdown"' --arg uri "$SKILL_URI"
    call resources/read "{\"uri\": \"$SKILL_URI\"}" "$SKILL_URI"
    expect "$label resources/read $SKILL_URI" \
        '.result.contents[0] | .uri == $uri and .mimeType == "text/markdown" and .text == $skill' --arg uri "$SKILL_URI" --rawfile skill "$SKILL_FILE"
    call resources/read "{\"uri\": \"$LEGACY_URI\"}" "$LEGACY_URI"
    expect "$label resources/read $LEGACY_URI" \
        '.result.contents[0] | .uri == $uri and .text == $skill' --arg uri "$LEGACY_URI" --rawfile skill "$SKILL_FILE"
    # rmcp answers -32002 (resource not found) before 2026-07-28 and -32602 (invalid params) from then on
    local not_found=-32002
    [[ $label == "$NEW_VERSION" ]] && not_found=-32602
    call resources/read '{"uri": "irulescan://nope"}' "irulescan://nope"
    expect "$label resources/read unknown URI: $not_found" '.error.code == $code' --argjson code "$not_found"
}

# --- 2025-06-18 and 2025-11-25: initialize handshake and sessions ---

legacy_call() {
    local method=$1 params=$2
    REQUEST_ID=$((REQUEST_ID + 1))
    post "$URL" "$(jq -nc --argjson id "$REQUEST_ID" --arg m "$method" --argjson p "$params" '{jsonrpc: "2.0", id: $id, method: $m, params: $p}')" \
        "Mcp-Session-Id: $SESSION_ID" "MCP-Protocol-Version: $VERSION"
    expect_status "$VERSION $method" 200
}

legacy_suite() {
    VERSION=$1
    URL=$2
    REQUEST_ID=1
    post "$URL" "$(jq -nc --arg v "$VERSION" '{jsonrpc: "2.0", id: 1, method: "initialize", params: {protocolVersion: $v, capabilities: {}, clientInfo: {name: "run-mcp-tests", version: "1"}}}')"
    expect_status "$VERSION initialize" 200
    expect "$VERSION initialize at $URL: protocol version, capabilities, instructions" \
        '.result.protocolVersion == $v and .result.serverInfo.name == "irulescan" and (.result.capabilities | has("tools") and has("resources")) and (.result.instructions | contains("scan") and contains($uri))' \
        --arg v "$VERSION" --arg uri "$SKILL_URI"
    SESSION_ID=$(response_header mcp-session-id)
    [[ -n $SESSION_ID ]] || fail "$VERSION initialize returns Mcp-Session-Id"
    ok "$VERSION initialize returns Mcp-Session-Id"

    post "$URL" '{"jsonrpc": "2.0", "method": "notifications/initialized"}' "Mcp-Session-Id: $SESSION_ID" "MCP-Protocol-Version: $VERSION"
    expect_status "$VERSION notifications/initialized" 202
    ok "$VERSION notifications/initialized"

    post "$URL" '{"jsonrpc": "2.0", "id": 99, "method": "tools/list", "params": {}}' "MCP-Protocol-Version: $VERSION"
    [[ $STATUS == 4* ]] || fail "$VERSION request without session is rejected (HTTP $STATUS)" "$MSG"
    ok "$VERSION request without session is rejected (HTTP $STATUS)"

    call() { legacy_call "$@"; }
    common_checks "$VERSION"

    STATUS=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -H "Mcp-Session-Id: $SESSION_ID" -H "MCP-Protocol-Version: $VERSION" ${AUTH_HEADERS[@]+"${AUTH_HEADERS[@]/#/-H}"} "$URL")
    expect_status "$VERSION DELETE session" 202
    post "$URL" '{"jsonrpc": "2.0", "id": 100, "method": "tools/list", "params": {}}' "Mcp-Session-Id: $SESSION_ID" "MCP-Protocol-Version: $VERSION"
    expect_status "$VERSION request on deleted session" 404
    ok "$VERSION session deleted"
}

# --- 2026-07-28: stateless, per-request metadata and headers ---

new_call() {
    local method=$1 params=$2 name=${3:-}
    local headers=("MCP-Protocol-Version: $NEW_VERSION" "Mcp-Method: $method")
    [[ -n $name ]] && headers+=("Mcp-Name: $name")
    post "$URL" "$(jq -nc --arg m "$method" --argjson p "$params" --argjson meta "$META" '{jsonrpc: "2.0", id: 1, method: $m, params: ($p + {_meta: $meta})}')" "${headers[@]}"
    expect_status "$NEW_VERSION $method" 200
    [[ -z $(response_header mcp-session-id) ]] || fail "$NEW_VERSION $method answers without a session"
}

new_suite() {
    URL=$1
    call() { new_call "$@"; }

    call server/discover '{}'
    expect "$NEW_VERSION server/discover at $URL: version, skills extension, instructions" \
        '.result | (.supportedVersions | index($v)) and (.capabilities.extensions | has("io.modelcontextprotocol/skills")) and (.instructions | contains($uri))' \
        --arg v "$NEW_VERSION" --arg uri "$SKILL_URI"

    call skills/list '{}'
    expect "$NEW_VERSION skills/list" \
        '.result | .cacheScope == "public" and .ttlMs > 0 and (.skills | length == 1) and .skills[0].uri == $uri and .skills[0].frontmatter.name == "irulescan" and (.skills[0].resources[0] | .uri == $uri and .size == ($skill | utf8bytelength) and (.digest | startswith("sha256:")))' \
        --arg uri "$SKILL_URI" --rawfile skill "$SKILL_FILE"
    call skills/get "{\"uri\": \"$SKILL_URI\"}"
    expect "$NEW_VERSION skills/get" \
        '.result | .cacheScope == "public" and .ttlMs > 0 and .skill.uri == $uri and .skill.frontmatter.name == "irulescan" and (.skill.frontmatter.description | length > 0)' \
        --arg uri "$SKILL_URI"
    call skills/get '{"uri": "skill://unknown/SKILL.md"}'
    expect "$NEW_VERSION skills/get unknown skill: -32602" '.error.code == -32602'

    common_checks "$NEW_VERSION"
}

# --- run ---

start_server "$WORKDIR/server.log"
legacy_suite 2025-06-18 "$BASE_URL/"
legacy_suite 2025-11-25 "$BASE_URL/mcp"
new_suite "$BASE_URL/mcp"
new_suite "$BASE_URL/"

DISCOVER=$(jq -nc --argjson meta "$META" '{jsonrpc: "2.0", id: 1, method: "server/discover", params: {_meta: $meta}}')
post "$BASE_URL/mcp" "$DISCOVER" "MCP-Protocol-Version: $NEW_VERSION" "Mcp-Method: server/discover" "Host: attacker.example"
expect_status "request with a foreign Host header is rejected" 403
ok "request with a foreign Host header is rejected (HTTP 403)"
post "$BASE_URL/mcp" "$DISCOVER" "MCP-Protocol-Version: $NEW_VERSION" "Mcp-Method: server/discover" "Origin: https://attacker.example"
expect_status "request with an Origin header is rejected by default" 403
ok "request with an Origin header is rejected by default (HTTP 403)"

# discover <check name> <expected status> [header]...: one stateless request against $BASE_URL/mcp
discover() {
    local name=$1 status=$2
    shift 2
    post "$BASE_URL/mcp" "$DISCOVER" "MCP-Protocol-Version: $NEW_VERSION" "Mcp-Method: server/discover" "$@"
    expect_status "$name" "$status"
    ok "$name (HTTP $status)"
}

# --allowed-hosts and --allowed-origins
start_server "$WORKDIR/server-allowed.log" --allowed-hosts mcp.example.com,other.example.com:8443 --allowed-origins https://app.example.com
discover "allowed host is accepted" 200 "Host: mcp.example.com"
discover "allowed host with port is accepted" 200 "Host: other.example.com:8443"
discover "allowed host on another port is rejected" 403 "Host: other.example.com:9999"
discover "loopback host stays accepted next to --allowed-hosts" 200
discover "host that is not allowed is rejected" 403 "Host: attacker.example"
discover "allowed origin is accepted" 200 "Origin: https://app.example.com"
discover "origin that is not allowed is rejected" 403 "Origin: https://attacker.example"
start_server "$WORKDIR/server-any.log" --allowed-hosts '*' --allowed-origins '*'
discover "--allowed-hosts * accepts any host" 200 "Host: anything.example"
discover "--allowed-origins * accepts any origin" 200 "Origin: https://anything.example"

# --public-url adds its host to the allowed hosts
start_server "$WORKDIR/server-public.log" --public-url https://mcp.example.com
discover "public host is accepted" 200 "Host: mcp.example.com"
discover "public host with the default port is accepted" 200 "Host: MCP.example.com:443"
discover "loopback host stays accepted next to --public-url" 200
discover "host that is not the public host is rejected" 403 "Host: attacker.example"
IRULESCAN_PUBLIC_URL=https://mcp.example.com:8443 start_server "$WORKDIR/server-public-env.log"
discover "public host with its port from the environment" 200 "Host: mcp.example.com:8443"
discover "public host with another port is rejected" 403 "Host: mcp.example.com:1"

# bearer token authentication
TOKEN_A=0123456789abcdef0123456789abcdef
TOKEN_B=fedcba9876543210fedcba9876543210
IRULESCAN_AUTH_TOKEN=$TOKEN_A start_server "$WORKDIR/server-auth-env.log"
discover "token required: request without a token is rejected" 401
grep -qi '^www-authenticate: Bearer' "$WORKDIR/headers" || fail "401 response carries WWW-Authenticate: Bearer" "$(cat "$WORKDIR/headers")"
ok "401 response carries WWW-Authenticate: Bearer"
discover "token required: wrong token is rejected" 401 "Authorization: Bearer $TOKEN_B"
discover "token required: token from IRULESCAN_AUTH_TOKEN is accepted" 200 "Authorization: Bearer $TOKEN_A"
URL="$BASE_URL/mcp"
post "$URL" "$(jq -nc '{jsonrpc: "2.0", id: 1, method: "initialize", params: {protocolVersion: "2025-11-25", capabilities: {}, clientInfo: {name: "run-mcp-tests", version: "1"}}}')"
expect_status "token required: initialize without a token is rejected" 401
ok "token required: initialize without a token is rejected (HTTP 401)"
if grep -q "$TOKEN_A" "$WORKDIR/server-auth-env.log"; then
    fail "the token does not appear in the server log" "$(cat "$WORKDIR/server-auth-env.log")"
fi
ok "the token does not appear in the server log"

printf '# rotation: old and new token\n%s\n\n%s\n' "$TOKEN_A" "$TOKEN_B" >"$WORKDIR/tokens"
start_server "$WORKDIR/server-auth-file.log" --auth-token-file "$WORKDIR/tokens"
discover "token file: first token is accepted" 200 "Authorization: Bearer $TOKEN_A"
discover "token file: second token is accepted" 200 "Authorization: Bearer $TOKEN_B"
discover "token file: request without a token is rejected" 401
: >"$WORKDIR/empty-tokens"
if irulescan mcpserver --listen 127.0.0.1:0 --auth-token-file "$WORKDIR/empty-tokens" >"$WORKDIR/server-empty.log" 2>&1; then
    fail "a token file without a token is an error at start"
fi
ok "a token file without a token is an error at start"

# OAuth access tokens: fixture keys and tokens in oauth/ (see oauth/README.md)
OAUTH_ARGS=(--oauth-issuer https://issuer.test --oauth-jwks-file oauth/jwks.json --public-url 'http://127.0.0.1:@PORT@'
    --oauth-audience irulescan-test --oauth-scopes irulescan:scan)
jwt() {
    tr -d '\n' <"oauth/$1.jwt"
}
# fetch <url> [curl argument]...: a GET (or what the arguments ask for); sets STATUS and MSG
fetch() {
    local url=$1
    shift
    STATUS=$(curl -s -o "$WORKDIR/body" -D "$WORKDIR/headers" -w '%{http_code}' "$@" "$url")
    MSG=$(cat "$WORKDIR/body")
}
# expect_header <check name> <header name> <expected value>: the header of the last response is exactly that
expect_header() {
    local value
    value=$(response_header "$2")
    [[ $value == "$3" ]] || fail "$1" "$2: $value
expected: $3"
    ok "$1"
}
# expect_header_contains <check name> <header name> <text>
expect_header_contains() {
    [[ $(response_header "$2") == *"$3"* ]] || fail "$1" "$(cat "$WORKDIR/headers")"
    ok "$1"
}

start_server "$WORKDIR/server-oauth.log" "${OAUTH_ARGS[@]}"
OAUTH_LOG="$WORKDIR/server-oauth.log"
MCP_METADATA="$BASE_URL/.well-known/oauth-protected-resource/mcp"
ROOT_METADATA="$BASE_URL/.well-known/oauth-protected-resource"
discover "oauth: request without a token is rejected" 401
expect_header "oauth: challenge at /mcp names the metadata of /mcp and the scope" www-authenticate \
    "Bearer realm=\"irulescan\", resource_metadata=\"$MCP_METADATA\", scope=\"irulescan:scan\""
post "$BASE_URL/" "$DISCOVER" "MCP-Protocol-Version: $NEW_VERSION" "Mcp-Method: server/discover"
expect_status "oauth: request to / without a token" 401
expect_header "oauth: challenge at / names the metadata of the root" www-authenticate \
    "Bearer realm=\"irulescan\", resource_metadata=\"$ROOT_METADATA\", scope=\"irulescan:scan\""

fetch "$MCP_METADATA"
expect_status "oauth: metadata of /mcp" 200
expect "oauth: metadata of /mcp" \
    '. == {resource: ($base + "/mcp"), authorization_servers: ["https://issuer.test"], scopes_supported: ["irulescan:scan"], bearer_methods_supported: ["header"], resource_name: "irulescan"}' \
    --arg base "$BASE_URL"
expect_header "oauth: metadata is JSON" content-type application/json
expect_header "oauth: metadata allows any origin" access-control-allow-origin '*'
expect_header "oauth: metadata may be cached" cache-control 'public, max-age=3600'
fetch "$ROOT_METADATA"
expect_status "oauth: metadata of the root" 200
expect "oauth: metadata of the root names the root" '.resource == $base and .authorization_servers == ["https://issuer.test"]' --arg base "$BASE_URL"
fetch "$MCP_METADATA" -H "Origin: https://anything.example" -H "Host: other.example"
expect_status "oauth: metadata with a foreign Origin and Host" 200
ok "oauth: metadata is exempt from the Host and Origin checks"
fetch "$MCP_METADATA" -X OPTIONS -H "Origin: https://anything.example" -H "Access-Control-Request-Method: GET"
expect_status "oauth: metadata preflight" 204
expect_header "oauth: preflight allows any origin" access-control-allow-origin '*'
expect_header "oauth: preflight methods" access-control-allow-methods 'GET, HEAD, OPTIONS'
fetch "$MCP_METADATA" -I
expect_status "oauth: HEAD of the metadata" 200
ok "oauth: HEAD of the metadata (HTTP 200)"
fetch "$MCP_METADATA" -X POST
expect_status "oauth: POST to the metadata" 405
ok "oauth: POST to the metadata (HTTP 405)"
fetch "$BASE_URL/nope"
expect_status "oauth: unknown path without a token" 404
ok "oauth: unknown path without a token (HTTP 404)"

discover "oauth: RS256 access token is accepted" 200 "Authorization: Bearer $(jwt valid)"
discover "oauth: ES256 access token is accepted" 200 "Authorization: Bearer $(jwt valid-es256)"
for name in expired wrong-aud wrong-iss alg-none tampered unknown-kid; do
    discover "oauth: $name.jwt is rejected" 401 "Authorization: Bearer $(jwt $name)"
    expect_header_contains "oauth: $name.jwt gets error=\"invalid_token\"" www-authenticate 'error="invalid_token"'
    expect_header_contains "oauth: $name.jwt challenge names the metadata" www-authenticate "resource_metadata=\"$MCP_METADATA\""
done
discover "oauth: expired token" 401 "Authorization: Bearer $(jwt expired)"
expect_header_contains "oauth: expired token is described as expired" www-authenticate 'error_description="the access token has expired"'
[[ $(cat "$WORKDIR/body") == "unauthorized: the access token has expired" ]] || fail "oauth: body of the expired token" "$(cat "$WORKDIR/body")"
ok "oauth: body of the expired token"
discover "oauth: token without the scope is forbidden" 403 "Authorization: Bearer $(jwt no-scope)"
expect_header "oauth: insufficient_scope challenge" www-authenticate \
    "Bearer realm=\"irulescan\", error=\"insufficient_scope\", error_description=\"the access token lacks a required scope\", scope=\"irulescan:scan\", resource_metadata=\"$MCP_METADATA\""
discover "oauth: two Authorization headers are rejected" 401 "Authorization: Bearer $(jwt valid)" "Authorization: Bearer $(jwt valid)"
discover "oauth: a static token is not an access token" 401 "Authorization: Bearer $TOKEN_A"

# the whole protocol with an access token
AUTH_HEADERS=("Authorization: Bearer $(jwt valid)")
legacy_suite 2025-11-25 "$BASE_URL/mcp"
new_suite "$BASE_URL/mcp"
AUTH_HEADERS=()

for name in valid valid-es256 expired wrong-aud wrong-iss alg-none tampered unknown-kid no-scope; do
    token=$(jwt $name)
    signature=${token##*.}
    payload=${token#*.}
    payload=${payload%%.*}
    grep -qF "$token" "$OAUTH_LOG" && fail "oauth: $name.jwt does not appear in the server log" "$(cat "$OAUTH_LOG")"
    grep -qF "$payload" "$OAUTH_LOG" && fail "oauth: the payload of $name.jwt does not appear in the server log"
    [[ -n $signature ]] && grep -qF "$signature" "$OAUTH_LOG" && fail "oauth: the signature of $name.jwt does not appear in the server log"
done
ok "oauth: no token appears in the server log"
grep -q 'rejected access token: the access token has expired' "$OAUTH_LOG" || fail "oauth: a rejected token is logged with its reason" "$(cat "$OAUTH_LOG")"
ok "oauth: a rejected token is logged with its reason"
grep -q 'authentication: OAuth access tokens from https://issuer.test for audience irulescan-test, scopes irulescan:scan, keys from oauth/jwks.json (4 keys)' "$OAUTH_LOG" \
    || fail "oauth: start-up line" "$(cat "$OAUTH_LOG")"
ok "oauth: start-up line"

# static tokens next to OAuth, and the default audience
IRULESCAN_AUTH_TOKEN=$TOKEN_A start_server "$WORKDIR/server-oauth-static.log" --oauth-issuer https://issuer.test \
    --oauth-jwks-file oauth/jwks.json --public-url 'http://127.0.0.1:@PORT@'
discover "oauth and static: the static token is accepted" 200 "Authorization: Bearer $TOKEN_A"
discover "oauth and static: a token for another audience is rejected" 401 "Authorization: Bearer $(jwt valid)"
discover "oauth and static: no token" 401
expect_header "oauth and static: challenge without scope" www-authenticate "Bearer realm=\"irulescan\", resource_metadata=\"$BASE_URL/.well-known/oauth-protected-resource/mcp\""
fetch "$BASE_URL/.well-known/oauth-protected-resource/mcp"
expect "oauth and static: metadata without scopes_supported" 'has("scopes_supported") | not'
IRULESCAN_AUTH_TOKEN=$TOKEN_A start_server "$WORKDIR/server-oauth-static2.log" "${OAUTH_ARGS[@]}"
discover "oauth and static: the static token is accepted" 200 "Authorization: Bearer $TOKEN_A"
discover "oauth and static: the access token is accepted" 200 "Authorization: Bearer $(jwt valid)"
IRULESCAN_OAUTH_ISSUER=https://issuer.test IRULESCAN_OAUTH_JWKS_FILE=oauth/jwks.json IRULESCAN_OAUTH_AUDIENCE=irulescan-test \
    IRULESCAN_OAUTH_SCOPES=irulescan:scan start_server "$WORKDIR/server-oauth-env.log" --public-url 'http://127.0.0.1:@PORT@'
discover "oauth from the environment: the access token is accepted" 200 "Authorization: Bearer $(jwt valid)"
discover "oauth from the environment: no token" 401
fetch "$BASE_URL/.well-known/oauth-protected-resource"
expect_status "oauth from the environment: metadata" 200
# keys fetched over the network (--oauth-jwks-uri): a static file server for oauth/ on loopback.
# SKIP_HOST_LOOPBACK_TESTS=1: the server under test cannot reach this machine's loopback (the image
# tests on macOS, where the host network of a container is that of docker's virtual machine)
if [[ ${SKIP_HOST_LOOPBACK_TESTS:-0} == 1 ]]; then
    echo "SKIP: the server under test cannot reach this machine's loopback, --oauth-jwks-uri is tested by cargo test only"
elif command -v python3 &>/dev/null; then
    for _ in $(seq 1 100); do
        # below the ephemeral range, see start_server
        KEYS_PORT=$((20000 + RANDOM % 12000))
        port_in_use "$KEYS_PORT" || break
    done
    python3 -I -m http.server "$KEYS_PORT" --bind 127.0.0.1 -d oauth >"$WORKDIR/keys-server.log" 2>&1 &
    SERVER_PIDS+=($!)
    for _ in $(seq 1 100); do
        port_in_use "$KEYS_PORT" && break
        sleep 0.1
    done
    start_server "$WORKDIR/server-oauth-uri.log" --oauth-issuer https://issuer.test --oauth-jwks-uri "http://127.0.0.1:$KEYS_PORT/jwks.json" \
        --public-url 'http://127.0.0.1:@PORT@' --oauth-audience irulescan-test --oauth-scopes irulescan:scan
    discover "oauth with --oauth-jwks-uri: the access token is accepted" 200 "Authorization: Bearer $(jwt valid)"
    discover "oauth with --oauth-jwks-uri: an unknown key is rejected" 401 "Authorization: Bearer $(jwt unknown-kid)"
    grep -q "keys from http://127.0.0.1:$KEYS_PORT/jwks.json (4 keys)" "$WORKDIR/server-oauth-uri.log" \
        || fail "oauth with --oauth-jwks-uri: start-up line" "$(cat "$WORKDIR/server-oauth-uri.log")"
    ok "oauth with --oauth-jwks-uri: start-up line"
    [[ $(grep -c 'GET /jwks.json' "$WORKDIR/keys-server.log") == 1 ]] \
        || fail "oauth with --oauth-jwks-uri: an unknown key right after start does not fetch again" "$(cat "$WORKDIR/keys-server.log")"
    ok "oauth with --oauth-jwks-uri: an unknown key right after start does not fetch again"
else
    echo "SKIP: python3 not found, --oauth-jwks-uri is tested by cargo test only"
fi

start_server "$WORKDIR/server-no-oauth.log"
fetch "$BASE_URL/.well-known/oauth-protected-resource"
expect_status "without OAuth there is no metadata" 404
ok "without OAuth there is no metadata (HTTP 404)"

# deprecated --include-additional-context
if irulescan mcpserver --help | grep -q include-additional-context; then
    fail "--include-additional-context is hidden from --help"
fi
ok "--include-additional-context is hidden from --help"
start_server "$WORKDIR/server-context.log" --include-additional-context
grep -qi deprecated "$WORKDIR/server-context.log" || fail "--include-additional-context logs a deprecation warning" "$(cat "$WORKDIR/server-context.log")"
ok "--include-additional-context logs a deprecation warning"
URL="$BASE_URL/mcp"
new_call tools/call "$(scan_params "$DANGEROUS_TCL")" scan
expect "--include-additional-context adds good_practices (skill body) to the result" \
    '.result.structuredContent | .good_practices as $gp | ($gp | startswith("# irulescan")) and ($skill | endswith($gp)) and (del(.good_practices) == $ref[0])' \
    --rawfile skill "$SKILL_FILE" --slurpfile ref "$DANGEROUS_JSON"

echo "all MCP server tests passed"
