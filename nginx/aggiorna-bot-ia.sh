#!/usr/bin/env bash
# Aggiorna la lista pubblica dei bot delle IA (ai.robots.txt) per nginx: riscrive
# conf.d/02-antibot-ia-extra.conf con i nomi di user-agent da bloccare, in aggiunta a 01.
# Può scrivere anche un elenco semplice (un nome per riga) riusabile dal middleware Python
# con ANTIBOT_AI_BOTS_FILE, così tutti e tre gli strati (nginx, Node, Python) restano allineati.
# Dalla mappa e dall'elenco toglie anteprime e motori ammessi (facebookexternalhit, Applebot,
# Bravebot…): la lista pubblica li contiene, ma devono leggere le pagine. I nomi restanti
# valgono come parola intera, non come pezzo di parola (niente "nbot" dentro LinkedInBot).
#
# Uso: sudo ./aggiorna-bot-ia.sh [FILE_CONF] [FILE_LISTA]
#   sudo ./aggiorna-bot-ia.sh                                   # /etc/nginx/conf.d/02-antibot-ia-extra.conf
#   sudo ./aggiorna-bot-ia.sh /etc/nginx/conf.d/02-antibot-ia-extra.conf /var/lib/antibot-ia/ai-bots.txt
# Da cron (ogni 6 ore):  17 */6 * * * /percorso/aggiorna-bot-ia.sh >/dev/null 2>&1
set -euo pipefail
OUT=${1:-/etc/nginx/conf.d/02-antibot-ia-extra.conf}
LIST=${2:-}                       # facoltativo: elenco "un nome per riga" per il middleware Python
URL=${ANTIBOT_AI_LIST_URL:-https://raw.githubusercontent.com/ai-robots-txt/ai.robots.txt/main/robots.json}
TMP=$(mktemp); NAMES=$(mktemp); FILTERED=$(mktemp)
trap 'rm -f "$TMP" "$NAMES" "$FILTERED"' EXIT

# estrae le chiavi del JSON (i nomi dei bot) senza dipendere da jq: robots.json è piatto
# (nome-bot -> { metadati con valori stringa }), quindi solo i nomi sono seguiti da "{"
curl -fsS "$URL" | grep -oE '"[^"]+"[[:space:]]*:[[:space:]]*\{' | sed -E 's/^"([^"]+)".*/\1/' | sort -u > "$NAMES"
n=$(grep -c . "$NAMES" || true)
[ "$n" -ge 5 ] || { echo "download fallito o lista troppo corta ($n): file non toccato" >&2; exit 1; }

# via le chiavi interne "__..." e gli ammessi (stesso elenco di Node, Python e 01-antibot-mappe.conf);
# Applebot-Extended e FacebookBot non sono ammessi e restano nella mappa
grep -v '^__' "$NAMES" | grep -viE '^(facebookexternalhit|facebookcatalog|whatsapp|telegrambot|twitterbot|linkedinbot|pinterest|slackbot|discordbot|skypeuripreview|applebot|bravebot|duckduckbot|yandexbot)$' > "$FILTERED" || true
m=$(grep -c . "$FILTERED" || true)

{
  echo "# antibot-ia — lista pubblica dei bot IA (ai.robots.txt) — generato il $(date -u +%F) — $m nomi (ammessi esclusi, parola intera)"
  echo "# Fonte: $URL · NON modificare a mano: viene rigenerato."
  echo "map \$http_user_agent \$antibot_ai_extra {"
  echo "    default 0;"
  while IFS= read -r name; do
    [ -n "$name" ] || continue
    # protegge i caratteri speciali della regex PCRE; le virgolette gestiscono eventuali spazi nel nome
    esc=$(printf '%s' "$name" | sed -E 's/[][\\.^$*+?(){}|]/\\&/g')
    # parola intera: confine solo dal lato in cui il nome comincia/finisce con lettera, cifra o _
    before=''; after=''
    case "$name" in [A-Za-z0-9_]*) before='(?<![A-Za-z0-9_])' ;; esac
    case "$name" in *[A-Za-z0-9_]) after='(?![A-Za-z0-9_])' ;; esac
    printf '    "~*%s%s%s" 1;\n' "$before" "$esc" "$after"
  done < "$FILTERED"
  echo "}"
} > "$TMP"

[ -f "$OUT" ] && cp "$OUT" "$OUT.bak-$(date +%Y%m%d)"
mv "$TMP" "$OUT"; chmod 644 "$OUT"
if [ -n "$LIST" ]; then install -m 644 "$FILTERED" "$LIST"; fi
if [ "${ANTIBOT_NGINX_RELOAD:-1}" != "0" ] && command -v nginx >/dev/null 2>&1; then nginx -t && systemctl reload nginx; fi
echo "fatto: $OUT ($m bot IA, ammessi esclusi)${LIST:+, elenco in $LIST}"
