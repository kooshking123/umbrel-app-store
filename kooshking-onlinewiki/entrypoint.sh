#!/bin/sh
# OnlineWiki Umbrel entrypoint.
#
# Umbrel creates the app's bind-mounted data directories owned by root,
# but the app runs as the unprivileged node user. Fix ownership of the
# two persistent volumes, then drop privileges and run the app.
set -e

DATA_DIR="${DATA_DIR:-/data}"
LOG_DIR="${LOG_DIR:-/logs}"

mkdir -p "$DATA_DIR" "$LOG_DIR"
chown -R node:node "$DATA_DIR" "$LOG_DIR"

exec su-exec node "$@"
