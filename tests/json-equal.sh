#!/bin/bash
# Compares two JSON files; the order of array elements and of object keys does not matter.
# usage: json-equal.sh <file> <file>     exit code 0: equal, 1: different (the difference is printed)
if [[ $# -ne 2 ]]; then
    echo "usage: $0 <file> <file>"
    exit 2
fi
normalize='walk(if type == "array" then sort_by(tojson) else . end)'
if ! diff <(jq -S "$normalize" "$1") <(jq -S "$normalize" "$2") > /dev/null; then
    echo "FAIL: $1 differs from $2"
    diff <(jq -S "$normalize" "$1") <(jq -S "$normalize" "$2") | head -20
    exit 1
fi
