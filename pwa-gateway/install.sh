#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
brand=$(python3 "$here/../scripts/runtime_brand.py" --brand "${BRAND:-}")
if [[ $# != 2 || $1 != --pi-web-mode || ( $2 != cloudflare && $2 != vpn ) ]]; then
  echo 'Usage: pwa-gateway/install.sh --pi-web-mode {cloudflare|vpn}; choose exactly one, no default.' >&2
  exit 2
fi
pi_web_mode=$2
python3 "$here/../scripts/pi_web_mode.py" --mode "$pi_web_mode"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
python3 "$here/render.py" --brand "$brand" --pi-web-mode "$pi_web_mode" --output "$stage"
install_dir="$HOME/.local/share/woowtech-cockpit-pwa"
unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/containers/systemd"
install -d -m 755 "$install_dir/assets" "$unit_dir"
install -m 644 "$stage/nginx.conf" "$install_dir/nginx.conf"
install -m 644 "$stage"/assets/* "$install_dir/assets/"
install -m 644 "$here/woow-cockpit-pwa.container" "$unit_dir/woow-cockpit-pwa.container"
systemctl --user daemon-reload
systemctl --user restart woow-cockpit-pwa.service
systemctl --user is-active woow-cockpit-pwa.service
# Only a successfully restarted deployment receives an installed receipt. A
# failed restart leaves a missing/mismatched receipt, so Pi install cannot pass.
python3 "$here/../scripts/pi_web_mode.py" --mode "$pi_web_mode" --record-pwa "$install_dir/nginx.conf"
