#!/bin/sh

if [ "$#" -gt 2 ]; then
    printf '%s\n' 'Usage: sh scripts/ai-self-scan.sh [project-dir] [json|markdown|text]' >&2
    exit 2
fi

exec ai-scanner self --project "${1:-.}" --project-only --format "${2:-json}"
