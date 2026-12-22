#!/bin/bash
# Deploy the webmux hub to the NAS (Docker). Safe to run again to update it.
#
#   nas/deploy.sh                          # home network and VPN only
#   nas/deploy.sh hub.example.com \     # also reachable from the internet; needs a
#       fullchain.pem privkey.pem          # real certificate, and turns on 6-digit codes
#   nas/deploy.sh --update                 # new code only: login, address and certificate
#                                          # stay as they are. Needs only NAS_* below.
#
# NAS login, hub password and code secret live in ~/.secrets (NAS_*, WEBMUX_HUB_USER,
# WEBMUX_HUB_PASSWORD, WEBMUX_HUB_TOTP). Missing hub values are generated there on first run; never printed.
set -euo pipefail
cd "$(dirname "$0")/.."
DIR=/volume1/docker/webmux-hub
PORT=9487
UPDATE=
if [ "${1:-}" = --update ]; then UPDATE=1; shift; fi
PUBLIC=${1:-} CERT=${2:-} KEY=${3:-}
if [ -n "$PUBLIC" ] && { [ ! -r "$CERT" ] || [ ! -r "$KEY" ]; }; then
  echo "usage: nas/deploy.sh [host fullchain.pem privkey.pem]" >&2; exit 2
fi
S=$HOME/.secrets
set -a; . "$S"; set +a
add_secret() { printf '%s=%s\n' "$1" "$2" >> "$S"; chmod 600 "$S"; echo "added $1 to ~/.secrets"; }
export SSHPASS=$NAS_SSH_PASSWORD
SSH=(sshpass -e ssh -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR "$NAS_SSH_USER@$NAS_HOST")
nas_sudo() { printf '%s\n' "$NAS_SSH_PASSWORD" | "${SSH[@]}" "sudo -S -p '' $1"; }

if [ -n "$UPDATE" ]; then
  "${SSH[@]}" "test -s $DIR/.env" || { echo "no hub on $NAS_HOST yet: deploy without --update first" >&2; exit 1; }
else
if [ -z "${WEBMUX_HUB_PASSWORD:-}" ]; then
  WEBMUX_HUB_PASSWORD=$(python3 -c 'import secrets;print(secrets.token_urlsafe(18))')
  add_secret WEBMUX_HUB_PASSWORD "$WEBMUX_HUB_PASSWORD"
fi
if [ -n "$PUBLIC" ] && [ -z "${WEBMUX_HUB_TOTP:-}" ]; then
  WEBMUX_HUB_TOTP=$(python3 -c 'import base64,secrets;print(base64.b32encode(secrets.token_bytes(20)).decode())')
  add_secret WEBMUX_HUB_TOTP "$WEBMUX_HUB_TOTP"
fi
# Same format as webmux.hash_password().
HASH=$(PW=$WEBMUX_HUB_PASSWORD python3 -c '
import base64, hashlib, os, secrets
s = secrets.token_bytes(16); n = 310000
d = hashlib.pbkdf2_hmac("sha256", os.environ["PW"].encode(), s, n)
print("pbkdf2_sha256:%d:%s:%s" % (n, base64.b64encode(s).decode(), base64.b64encode(d).decode()))')
fi

echo "== copy to $NAS_HOST:$DIR"
nas_sudo "sh -c 'mkdir -p $DIR/data/cert && chown $NAS_SSH_USER $DIR && chown -R 1026:100 $DIR/data && chmod 700 $DIR/data'"
COPYFILE_DISABLE=1 tar --no-xattrs -cf - webmux.py webmux_hub.py -C nas Dockerfile compose.yaml \
  | "${SSH[@]}" "tar -C $DIR -xf -"
if [ -z "$UPDATE" ]; then
{
  echo "WEBMUX_HUB_ADDR=$NAS_HOST"
  echo "WEBMUX_REMOTE_PORT=$PORT"
  echo "WEBMUX_REMOTE_ALLOW=${NAS_HOST%.*}.0/24"
  echo "WEBMUX_REMOTE_VPN=${WEBMUX_HUB_VPN:-}"
  echo "WEBMUX_USER=${WEBMUX_HUB_USER:-leo}"
  echo "WEBMUX_PASS_HASH=$HASH"
  echo "WEBMUX_SESSION_DAYS=30"
  if [ -n "$PUBLIC" ]; then
    echo "WEBMUX_HUB_PUBLIC=$PUBLIC:$PORT"
    echo "WEBMUX_TOTP_SECRET=$WEBMUX_HUB_TOTP"
    echo "WEBMUX_CERT=/data/cert/fullchain.pem"
    echo "WEBMUX_KEY=/data/cert/privkey.pem"
  fi
} | "${SSH[@]}" "umask 077 && cat > $DIR/.env && chmod 600 $DIR/.env"   # the NAS's ACLs ignore umask
if [ -n "$PUBLIC" ]; then
  COPYFILE_DISABLE=1 cat "$CERT" | "${SSH[@]}" "umask 077 && cat > $DIR/fullchain.pem"
  cat "$KEY" | "${SSH[@]}" "umask 077 && cat > $DIR/privkey.pem"
  nas_sudo "sh -c 'cd $DIR && chown 1026:100 fullchain.pem privkey.pem && mv fullchain.pem privkey.pem data/cert/'"
fi
fi

echo "== build + start"
DC="/usr/local/bin/docker compose -f $DIR/compose.yaml"
# Deploy from one machine at a time: two at once conflict and can leave no container, which
# is what the version check below catches.
nas_sudo "sh -c '$DC build -q && $DC down && $DC up -d' 2>&1"
sleep 5
nas_sudo "/usr/local/bin/docker logs --tail 5 webmux-hub 2>&1"
want=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' webmux.py)
nas_sudo "/usr/local/bin/docker exec webmux-hub grep -q '\"$want\"' webmux.py" \
  || { echo "FAILED: the hub is not running $want" >&2; exit 1; }
curl -skf -m 5 -o /dev/null -w "hub $want: https://$NAS_HOST:$PORT/login -> %{http_code}\n" "https://$NAS_HOST:$PORT/login"
