#!/usr/bin/env bash
# Pi deployment always requires --mode cloudflare OR --mode vpn. No default.
set -euo pipefail
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
python3 "$here/../scripts/runtime_brand.py" --brand "${BRAND:-}" >/dev/null
exec python3 "$here/deploy.py" "$@"
