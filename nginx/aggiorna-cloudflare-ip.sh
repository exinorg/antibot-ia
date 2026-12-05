#!/usr/bin/env bash
# Scrive /etc/nginx/conf.d/00-cloudflare-realip.conf con gli IP ufficiali di Cloudflare,
# così $remote_addr diventa l'IP vero del visitatore (serve a ban, limiti e fail2ban).
# Uso: sudo ./aggiorna-cloudflare-ip.sh   (anche da cron una volta al mese)
set -euo pipefail
OUT=${1:-/etc/nginx/conf.d/00-cloudflare-realip.conf}
TMP=$(mktemp)
{
  echo "# Cloudflare real IP — generato da aggiorna-cloudflare-ip.sh il $(date -u +%F)"
  echo "# Fonte: https://www.cloudflare.com/ips/"
  echo "real_ip_header CF-Connecting-IP;"
  echo "real_ip_recursive on;"
  for v in v4 v6; do
    curl -fsS "https://www.cloudflare.com/ips-$v" | while read -r net; do
      [ -n "$net" ] && echo "set_real_ip_from $net;"
    done
  done
  echo "set_real_ip_from 127.0.0.1;"
  echo "set_real_ip_from ::1;"
} > "$TMP"
grep -q "set_real_ip_from" "$TMP" || { echo "download fallito, file non toccato" >&2; exit 1; }
[ -f "$OUT" ] && cp "$OUT" "$OUT.bak-$(date +%Y%m%d)"
mv "$TMP" "$OUT"
chmod 644 "$OUT"
nginx -t && systemctl reload nginx
echo "fatto: $OUT"
