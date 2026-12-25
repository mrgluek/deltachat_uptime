#!/bin/bash
set -eE  # -E: the ERR trap below also fires inside main()
cd "$(dirname "$0")"

# Deploys the newest release: the highest vX.Y.Z tag, not the tip of main, so
# only what was explicitly released reaches the server. In .env.local:
#   UPDATE_REF=v2.24.0   stay on that release (roll back; empty = newest again)
#   UPDATE_REF=main      follow a branch instead, as before releases
# A tag that was moved on the remote makes the fetch fail ("would clobber
# existing tag"): released versions do not change, so check before deleting
# the local tag.

# The whole script is one function: bash reads a script while running it, and
# the git reset below rewrites this file.
main() {

# --- HEALTHCHECKS SUPPORT ---
# Create a .env.local file in this directory to enable monitoring:
#   echo 'MONITOR_URL=https://ping.gluek.info/ping/YOUR-UUID' > .env.local
# The file is read as data (KEY=value lines, optionally quoted), never run as shell.
local_setting() {
    local line value
    line=$(grep -E "^[[:space:]]*(export[[:space:]]+)?$1=" .env.local | tail -n 1 || true)
    [ -n "$line" ] || return 1
    value=${line#*=}
    value=${value%$'\r'}
    case "$value" in
        \"*) value=${value#\"}; value=${value%%\"*} ;;
        \'*) value=${value#\'}; value=${value%%\'*} ;;
        *) value=${value%%[[:space:]]*} ;;
    esac
    printf '%s' "$value"
}
if [ -f .env.local ]; then
    for key in MONITOR_URL UPDATE_REF UPDATE_ALLOWED_SIGNERS; do
        if value=$(local_setting "$key"); then
            printf -v "$key" '%s' "$value"
        fi
    done
fi

hc_ping() {
    [ -n "$MONITOR_URL" ] && curl -fsS -m 10 --retry 5 -o /dev/null "${MONITOR_URL}${1:-}" || true
}
fail() {
    echo "❌ ERROR: $*"
    hc_ping /fail
    exit 1
}
trap 'hc_ping /fail' ERR
hc_ping /start

# --- BACKUP REMOTE ---
BACKUP_REMOTE_URL="https://git.gluek.info/gluek/deltachat_uptime"

if ! git remote get-url backup &>/dev/null; then
    echo "➕ Adding Forgejo mirror as 'backup' remote..."
    git remote add backup "$BACKUP_REMOTE_URL"
fi

echo "Checking for updates..."

# --- FALLBACK LOGIC ---
ACTIVE_REMOTE=""

if git fetch --tags origin; then
    ACTIVE_REMOTE="origin"
    echo "✅ GitHub (origin) is reachable."
elif git fetch --tags backup; then
    ACTIVE_REMOTE="backup"
    echo "⚠️ GitHub unreachable. Using Forgejo (backup) instead."
else
    fail "Both GitHub and Forgejo are unreachable (or a release tag was moved, see above)!"
fi

# --- WHAT TO DEPLOY ---
if [ -z "$UPDATE_REF" ]; then
    TAG=$(git tag -l 'v*' --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -n 1 || true)
    if [ -z "$TAG" ]; then
        fail "No release tag (vX.Y.Z) found."
    fi
    TARGET="refs/tags/$TAG"
    WHAT="release $TAG"
elif git rev-parse --verify --quiet "refs/tags/$UPDATE_REF^{commit}" >/dev/null; then
    TARGET="refs/tags/$UPDATE_REF"
    WHAT="release $UPDATE_REF (pinned by UPDATE_REF)"
elif git rev-parse --verify --quiet "refs/remotes/$ACTIVE_REMOTE/$UPDATE_REF" >/dev/null; then
    TARGET="refs/remotes/$ACTIVE_REMOTE/$UPDATE_REF"
    WHAT="branch $UPDATE_REF on $ACTIVE_REMOTE (UPDATE_REF)"
else
    fail "UPDATE_REF=$UPDATE_REF is neither a tag nor a branch on $ACTIVE_REMOTE."
fi

REMOTE=$(git rev-parse "$TARGET^{commit}")
LOCAL=$(git rev-parse HEAD)
# The commit of the last build that came up. HEAD moves before the build, so after a failed one it is
# ahead of what runs: only this file says that a release is deployed.
DEPLOYED_FILE=.deployed_commit
DEPLOYED=$(cat "$DEPLOYED_FILE" 2>/dev/null || true)

FORCE=false
if [ "$1" = "-f" ] || [ "$1" = "--force" ]; then
    FORCE=true
fi

# Optional: with UPDATE_ALLOWED_SIGNERS (a git "allowed signers" file, kept outside the checkout) only a
# release tag (or branch commit) signed with one of those SSH keys is deployed.
verify_target() {
    local signers=$UPDATE_ALLOWED_SIGNERS kind=commit
    [ -f "$signers" ] || fail "UPDATE_ALLOWED_SIGNERS=$signers: no such file."
    case "$TARGET" in refs/tags/*) kind=tag ;; esac
    git cat-file "$kind" "$TARGET" | grep -q -e '-----BEGIN SSH SIGNATURE-----' \
        || fail "$WHAT is not signed with an SSH key, not deploying it."
    git -c gpg.ssh.allowedSignersFile="$signers" "verify-$kind" "$TARGET" \
        || fail "$WHAT has no signature from an allowed key, not deploying it."
    if [ "$kind" = tag ]; then
        # An old signed tag object under a new name would roll the node back
        [ "$(git cat-file tag "$TARGET" | sed -n '/^tag /{s/^tag //p;q;}')" = "${TARGET#refs/tags/}" ] \
            || fail "$WHAT points to a tag signed under another name, not deploying it."
    fi
}

if [ "$LOCAL" != "$REMOTE" ] || [ "$DEPLOYED" != "$REMOTE" ] || [ "$FORCE" = true ]; then
    if [ -n "$UPDATE_ALLOWED_SIGNERS" ] && [ "$FORCE" != true ]; then
        verify_target
    fi
    if [ "$FORCE" = true ]; then
        echo "🔄 Force update requested."
    else
        echo "🆕 Deploying $WHAT..."
        git reset --hard "$REMOTE"
    fi
    docker compose up -d --build
    git rev-parse HEAD > "$DEPLOYED_FILE"
    docker image prune -f
    echo "✅ Operation completed: $(git describe --tags --always)."
else
    echo "✅ Already on $WHAT (via $ACTIVE_REMOTE). Use -f to force rebuild."
fi

hc_ping
}

main "$@"
exit
