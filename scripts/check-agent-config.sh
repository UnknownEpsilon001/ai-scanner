#!/bin/sh

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
    printf '%s\n' 'Usage: sh scripts/check-agent-config.sh <base-ref>' >&2
    exit 2
fi

if ! command -v agent-config >/dev/null 2>&1; then
    printf '%s\n' '{"schema_version":1,"mode":"diff","status":"incomplete","findings":[],"diagnostics":[{"message":"agent-config was not found on PATH"}]}'
    exit 2
fi

exec agent-config diff --base "$1" --json
