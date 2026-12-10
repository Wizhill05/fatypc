#!/usr/bin/env bash
# Set up fatypc as systemd user services.
#
#   ./install.sh <public-url> [full|<folder>] [--tunnel <cloudflared-config.yml>]
#
#   <public-url>  the https URL your tunnel serves, e.g. https://mcp.example.com (no trailing path)
#   full          whole-machine access (default). A folder path gives sandboxed access to that folder.
#   --tunnel      also run `cloudflared tunnel --config <file> run` as a service
#
# Re-running it updates the config and restarts the service.
set -euo pipefail
cd "$(dirname "$0")"
DIR="$PWD"

URL="${1:-}"; MODE="${2:-full}"; TUNNEL=""
[ -n "$URL" ] && [[ "$URL" == https://* ]] || { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }
URL="${URL%/}"; URL="${URL%/mcp}"
if [ "${3:-}" = "--tunnel" ]; then TUNNEL="${4:?--tunnel needs a cloudflared config file}"; fi

command -v uv >/dev/null || { echo "uv is required: https://docs.astral.sh/uv/getting-started/installation/"; exit 1; }
command -v bwrap >/dev/null || { echo "bubblewrap is required: sudo apt install bubblewrap (or your distro's package)"; exit 1; }
command -v systemctl >/dev/null || { echo "systemd is required for this installer; see README.md for running server.py by hand"; exit 1; }

uv sync

CONF="${XDG_CONFIG_HOME:-$HOME/.config}/fatypc"
UNITS="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
mkdir -p "$CONF" "$UNITS"
{
  echo "PUBLIC_URL=$URL"
  echo "PORT=${PORT:-8791}"
  if [ "$MODE" = full ]; then echo "ACCESS=full"; else echo "WORKSPACE=$(realpath "$MODE")"; echo "#ALLOW_NETWORK=1"; fi
  echo "#FATYPC_HIDDEN=~/.config/some-secret:~/.password-store"
  echo "#FATYPC_READONLY=~/.npmrc"
  echo "#FATYPC_WRITABLE=~/.cargo/bin"
  # Commands run by the model use this PATH (systemd's default one is minimal).
  echo "PATH=$PATH"
} > "$CONF/env"
chmod 600 "$CONF/env"

cat > "$UNITS/fatypc.service" <<UNIT
[Unit]
Description=fatypc: your PC over MCP
After=network-online.target

[Service]
WorkingDirectory=$DIR
EnvironmentFile=$CONF/env
ExecStart=$DIR/serve.sh
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
UNIT

ENABLE=(fatypc.service)
if [ -n "$TUNNEL" ]; then
  cat > "$UNITS/fatypc-tunnel.service" <<UNIT
[Unit]
Description=cloudflared tunnel for fatypc

[Service]
ExecStart=$(command -v cloudflared) --no-autoupdate tunnel --config $(realpath "$TUNNEL") run
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
UNIT
  ENABLE+=(fatypc-tunnel.service)
fi

systemctl --user daemon-reload
systemctl --user enable --now "${ENABLE[@]}"
systemctl --user restart fatypc.service
sleep 2
echo
echo "service: $(systemctl --user is-active fatypc.service)"
echo "MCP URL: $URL/mcp"
echo "Passphrase (asked once when you connect the app): $(cat "$DIR/state/passphrase")"
echo "Config:  $CONF/env   (edit, then ./run.sh restart)"
loginctl show-user "$USER" -p Linger 2>/dev/null | grep -q yes || \
  echo "Tip: run 'sudo loginctl enable-linger $USER' so the services start at boot without a login."
