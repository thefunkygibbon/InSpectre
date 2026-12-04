#!/bin/sh
set -eu

DEFAULT_SKIN="${DEFAULT_SKIN:-phantom}"
DEFAULT_THEME="${DEFAULT_THEME:-dark}"

case "$DEFAULT_SKIN" in
  spectre|phantom) ;;
  *)
    echo "Invalid DEFAULT_SKIN '$DEFAULT_SKIN'; expected spectre or phantom." >&2
    exit 1
    ;;
esac

case "$DEFAULT_THEME" in
  auto|dark|light) ;;
  *)
    echo "Invalid DEFAULT_THEME '$DEFAULT_THEME'; expected auto, dark, or light." >&2
    exit 1
    ;;
esac

cat > /usr/share/nginx/html/runtime-config.js <<EOF
window.__INSPECTRE_CONFIG__ = Object.freeze({
  DEFAULT_SKIN: '${DEFAULT_SKIN}',
  DEFAULT_THEME: '${DEFAULT_THEME}',
})
EOF
