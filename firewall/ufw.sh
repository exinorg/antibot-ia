#!/usr/bin/env bash
# Firewall di base con ufw. Uso:  sudo ./ufw.sh  [IP-o-rete-da-ammettere-su-ssh ...]
# Esempio: sudo ./ufw.sh 203.0.113.7 198.51.100.0/24
#
# PRIMA di lanciarlo: tieni aperta una seconda sessione ssh, così se qualcosa va storto non resti fuori.
set -euo pipefail
command -v ufw >/dev/null || { echo "installa ufw: apt install ufw" >&2; exit 1; }

ufw default deny incoming
ufw default allow outgoing
ufw default deny routed

# Lista bianca ssh: i tuoi indirizzi passano sempre, in cima alle regole
for ip in "$@"; do
  ufw insert 1 allow from "$ip" to any port 22 proto tcp comment "lista bianca ssh"
done

# Tutti gli altri: ssh con LIMIT (più di 6 connessioni in 30 secondi dallo stesso IP = rifiutate)
ufw limit 22/tcp

# Web
ufw allow 80/tcp  comment "HTTP"
ufw allow 443/tcp comment "HTTPS"

# Se il sito sta SOLO dietro Cloudflare, al posto delle due righe sopra puoi ammettere 80/443
# solo dagli IP di Cloudflare (così nessuno arriva al server saltando il proxy):
#   for n in $(curl -fsS https://www.cloudflare.com/ips-v4) $(curl -fsS https://www.cloudflare.com/ips-v6); do
#     ufw allow from "$n" to any port 80,443 proto tcp comment "cloudflare"
#   done

ufw logging low
ufw --force enable
ufw status verbose
