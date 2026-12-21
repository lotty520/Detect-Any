#!/usr/bin/env bash
# Sign and publish signature updates. Keep private keys outside the repository.
# Requires JDK 17 or newer. Publishing also requires gh and curl.
#
# scripts/sigdb.sh gen-key --out <pem>
# scripts/sigdb.sh pubkey --key <pem>
# scripts/sigdb.sh export [--out <json>]
# scripts/sigdb.sh sign --payload <json> --key <pem> [--full] [--db-dir db]
# scripts/sigdb.sh verify (--key <pem> | --pubkey <b64>) [--db-dir db]
# scripts/sigdb.sh index --tag <tag> [--repo owner/repo] [--out <json>]
# scripts/sigdb.sh publish [--tag <tag>] [--repo owner/repo] [--db-dir db]
#
# Use the printed public key for DA_SIGNATURE_PUBKEY_B64.
# Deltas extend the last signed version or the bundled baseline.
# Verify replays the chain through the same store as the application.
# Republish after each app release because clients use releases/latest/download/index.json.
# Only the index and matching envelopes are replaced. APK assets are unaffected.
set -u
cd "$(dirname "$0")/.."

DB_DIR=db
TAG=""
REPO=""
TMP_DIR=""

usage() { sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; }

# The exit trap runs after local variables go out of scope.
trap 'if [ -n "$TMP_DIR" ]; then rm -rf "$TMP_DIR"; fi' EXIT

# Avoid retaining a Gradle daemon for occasional release work.
tool() { ./gradlew -q --no-daemon -Pkotlin.compiler.execution.strategy=in-process :tools:sigdb:run --args="$*" || exit $?; }

publish() {
  [ -n "$TAG" ] || TAG=$(gh release list --exclude-pre-releases --exclude-drafts --limit 1 --json tagName -q '.[0].tagName' 2>/dev/null)
  [ -n "$TAG" ] || { echo "  !! Cannot identify the latest release. Check for a published release or pass --tag." >&2; exit 1; }
  [ -n "$REPO" ] || REPO=$(git remote get-url origin 2>/dev/null | sed -E 's#/+$##; s#\.git$##' | sed -nE 's#.*github\.com[:/]([^/]+)/([^/]+)$#\1/\2#p')
  [ -n "$REPO" ] || { echo "  !! Cannot infer repository from origin. Pass --repo owner/repo." >&2; exit 1; }
  local files=("$DB_DIR"/sigdb-v*.json)
  [ -e "${files[0]}" ] || { echo "  !! No envelopes in $DB_DIR" >&2; exit 1; }
  TMP_DIR=$(mktemp -d)
  tool index --tag "$TAG" --repo "$REPO" --db-dir "$DB_DIR" --out "$TMP_DIR/index.json" || exit 1
  echo "  → Uploading ${#files[@]} envelopes and index.json to $REPO@$TAG"
  gh release upload "$TAG" "${files[@]}" "$TMP_DIR/index.json" --clobber -R "$REPO" || { echo "  !! Upload failed" >&2; exit 1; }
  # Allow cached HTTP errors to expire before failing publication.
  local code=000 tries=0
  while [ "$tries" -lt 12 ]; do
    code=$(curl -sS -o /dev/null -w '%{http_code}' -L --max-time 30 "https://github.com/$REPO/releases/download/$TAG/index.json")
    [ "$code" = "200" ] && break
    tries=$((tries + 1))
    sleep 10
  done
  echo "  index.json: HTTP $code  https://github.com/$REPO/releases/download/$TAG/index.json"
  [ "$code" = "200" ] || { echo "  !! Index unavailable after $tries attempts. Device updates will fail." >&2; exit 1; }
}

case "${1:-}" in
  ""|-h|--help|help) usage ;;
  publish)
    shift
    while [ $# -gt 0 ]; do
      case "$1" in
        --tag) TAG="$2"; shift 2 ;;
        --repo) REPO="$2"; shift 2 ;;
        --db-dir) DB_DIR="$2"; shift 2 ;;
        *) echo "  !! Unknown publish argument: $1" >&2; exit 1 ;;
      esac
    done
    publish
    ;;
  *) tool "$@" ;;
esac
