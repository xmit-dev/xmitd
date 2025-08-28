#!/bin/bash
set -e
for i in {1..10}; do
    if curl -fs --max-time 5 --resolve xmit.dev:443:$(drill -Q $1) https://xmit.dev/ >/dev/null; then
        echo ✓ $1
        exit 0
    fi
    sleep 1
done
echo ✗ $1
exit 1
