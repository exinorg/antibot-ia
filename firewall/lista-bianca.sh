#!/usr/bin/env bash
# Mette un IP (o una rete) nella lista bianca di ufw (ssh) e di fail2ban, con backup.
# Uso: sudo ./lista-bianca.sh 203.0.113.7 ["nota"]
# Utile quando lavori sul server con un agente IA che apre molte connessioni ssh ravvicinate:
# senza lista bianca, LIMIT di ufw e fail2ban lo (e ti) chiudono fuori.
set -euo pipefail
IP=${1:?indica un IP o una rete}
NOTA=${2:-"lista bianca $(date +%F)"}
J=/etc/fail2ban/jail.local
cp "$J" "$J.bak-$(date +%Y%m%d-%H%M%S)"
ufw insert 1 allow from "$IP" to any port 22 proto tcp comment "$NOTA"
grep -q "^ignoreip.*[[:space:]]$IP\([[:space:]]\|$\)" "$J" || sed -i "s|^ignoreip = \(.*\)$|ignoreip = \1 $IP|" "$J"
for jail in $(fail2ban-client status | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' '); do
  fail2ban-client set "$jail" addignoreip "$IP" >/dev/null
  fail2ban-client set "$jail" unbanip "$IP" >/dev/null 2>&1 || true
done
echo "fatto: $IP ammesso su ssh e ignorato da fail2ban"
