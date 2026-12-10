#!/bin/bash

[ "$CLAUDE_CODE_REMOTE" = "true" ] || exit 0
pgrep dockerd >/dev/null || (dockerd >/var/log/dockerd.log 2>&1 &)
until docker info >/dev/null 2>&1; do sleep 1; done
cd "$CLAUDE_PROJECT_DIR"
docker compose up -d
sleep 30
make db || true