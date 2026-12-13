#!/usr/bin/env bash
# Origin guard for the tunnel host: only requests carrying X-Edge-Shield reach
# the app. Runs on the machine hosting the tunnel; nginx holds :8080, the app
# moves to 127.0.0.1:8082. WebSocket-capable. Idempotent.
#
#   sudo bash origin-gate.sh "<shield-key>"
set -euo pipefail
KEY="${1:?usage: origin-gate.sh <shield-key>}"
[ "$(id -u)" = 0 ] || exec sudo -E bash "$0" "$@"
command -v nginx >/dev/null || { apt-get update -qq && apt-get install -y -qq nginx-light; }

# 1. Move whatever publishes :8080 to 127.0.0.1:8082 (compose project, if any).
CID=$(docker ps --filter publish=8080 -q | head -1)
if [ -n "$CID" ]; then
  DIR=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$CID")
  SVC=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$CID")
  CFG=$(ls "$DIR"/compose.y*ml 2>/dev/null | head -1)
  if [ -z "$CFG" ]; then
    echo "!! :8080 is published by $CID but no compose file under '$DIR'" >&2
    echo "   move that container to 127.0.0.1:8082 by hand, then re-run." >&2
    exit 1
  fi
  grep -q '8082:8080' "$CFG" || {
    sed -i 's/0\.0\.0\.0:8080:8080/127.0.0.1:8082:8080/; s/8080:8080/127.0.0.1:8082:8080/' "$CFG"
    sed -i 's/0\.0\.0\.0:127\.0\.0\.1:8082/127.0.0.1:8082/' "$CFG"
    (cd "$DIR" && docker compose up -d --no-deps "$SVC")
  }
fi

# 2. nginx front door.
cat >/etc/nginx/conf.d/edge-gate.conf <<EOF
map \$http_upgrade \$connection_upgrade { default upgrade; '' close; }
server {
    listen 127.0.0.1:8080;
    server_name _;
    if (\$http_x_edge_shield != "$KEY") { return 403; }
    location / {
        proxy_pass http://127.0.0.1:8082;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$connection_upgrade;
        proxy_set_header Host \$host;
        proxy_buffering off;
        proxy_read_timeout 3600s;
    }
}
EOF
chmod 600 /etc/nginx/conf.d/edge-gate.conf
nginx -t && systemctl enable --now nginx && systemctl reload nginx

# 3. Prove it.
sleep 1
a=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/guacamole/)
b=$(curl -s -o /dev/null -w '%{http_code}' -H "X-Edge-Shield: $KEY" http://127.0.0.1:8080/guacamole/)
echo "no header: $a (want 403)   with header: $b (want 200/302)"
[ "$a" = 403 ] && [ "$b" != 403 ]
