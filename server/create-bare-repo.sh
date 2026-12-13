#!/bin/sh
# Create a bare Git repository in WSL mcpdock and install the server-side pre-receive hook.
# Usage (inside WSL mcpdock as user mcp):
#   ./server/create-bare-repo.sh <repo-name>

set -eu

if [ "$#" -ne 1 ]; then
    echo "Usage: $0 <repo-name>" >&2
    exit 2
fi

REPO_NAME="$1"

case "$REPO_NAME" in
    ""|*/*|*..*|*[!A-Za-z0-9._-]*)
        echo "ERROR: Invalid repo name '$REPO_NAME'. Use only letters, digits, '.', '_', '-'." >&2
        exit 2
        ;;
esac

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
HOOK_SRC="$SCRIPT_DIR/pre-receive"
BASE_DIR="/home/mcp/git"
BARE_REPO="${BASE_DIR}/${REPO_NAME}.git"

if [ ! -f "$HOOK_SRC" ]; then
    echo "ERROR: pre-receive hook template not found at $HOOK_SRC" >&2
    exit 2
fi

mkdir -p "$BASE_DIR"
git init --bare "$BARE_REPO"

cp "$HOOK_SRC" "$BARE_REPO/hooks/pre-receive"
chmod 755 "$BARE_REPO/hooks/pre-receive"

echo "Bare repository ready: $BARE_REPO"
echo "Server-side pre-receive hook installed at: $BARE_REPO/hooks/pre-receive"
