#!/usr/bin/env bash
# Prova antibot-ia SUL SERVER (o in locale), contro l'app in ascolto su 127.0.0.1.
# Ogni prova finge un IP diverso preso dalle reti di documentazione (198.51.100.0/24):
# così i blocchi colpiscono indirizzi finti e mai il tuo.
#
# NON provare il sito pubblico dal tuo PC o telefono con user-agent finti o curl:
# la protezione blocca il TUO indirizzo per 30-60 minuti (e con lui il resto della tua rete).
#
# Uso: ./prova.sh [http://127.0.0.1:3000]
set -u
URL=${1:-http://127.0.0.1:3000}
B='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
n=10; ok=0; ko=0
prova() { # attesa  descrizione  [opzioni curl...]
  local want=$1 desc=$2; shift 2; n=$((n+1))
  local got; got=$(curl -s -o /dev/null -w '%{http_code}' -H "x-forwarded-for: 198.51.100.$n" "$@" "$URL${P:-/}")
  if [ "$got" = "$want" ]; then ok=$((ok+1)); echo "ok   $got  $desc"; else ko=$((ko+1)); echo "NO   $got (atteso $want)  $desc"; fi
}
BROWSER=(-A "$B" -H 'accept: text/html,application/xhtml+xml' -H 'accept-language: it-IT,it;q=0.9'
         -H 'accept-encoding: gzip, br' -H 'sec-fetch-mode: navigate' -H 'sec-fetch-site: none' -H 'sec-fetch-dest: document'
         -H 'sec-ch-ua: "Chromium";v="131"')
prova 200 "browser vero"                 "${BROWSER[@]}"
prova 403 "GPTBot"                       -A 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)'
prova 403 "ClaudeBot"                    -A 'Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)'
prova 403 "curl"                         -A 'curl/8.5.0'
prova 403 "python-requests"              -A 'python-requests/2.32'
prova 403 "finto Googlebot (IP non di Google)" -A 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'
prova 403 "Chrome senza intestazioni"    -A "$B"
P=/.env prova 403 "trappola /.env"     -A "$B" -H 'accept-language: it-IT' 
P=/robots.txt prova 200 "robots.txt leggibile anche dai bot" -A 'GPTBot/1.2'
# anti reverse engineering: source map e file di sviluppo non escono mai (anche a un browser vero)
P=/app.js.map prova 404 "source map nascosta"        "${BROWSER[@]}"
P=/package.json prova 404 "package.json nascosto"    "${BROWSER[@]}"
echo "---- $ok riuscite, $ko no"
[ "$ko" = 0 ]
