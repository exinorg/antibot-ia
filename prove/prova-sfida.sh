#!/usr/bin/env bash
# Prova end-to-end della SFIDA INVISIBILE e dei BLOCCHI PERSISTENTI, contro un server già avviato
# con ANTIBOT_CHALLENGE=1 e una difficoltà bassa (ANTIBOT_CHALLENGE_POW=1) per poterla risolvere qui.
#
#   ANTIBOT_CHALLENGE=1 ANTIBOT_CHALLENGE_POW=1 ANTIBOT_SECRET=... node esempio.js &
#   ./prove/prova-sfida.sh http://127.0.0.1:3000 node/data/guard/bans.json
#
# NON provare il sito pubblico dal tuo PC/telefono: usa indirizzi di documentazione (198.51.100.x).
set -u
URL=${1:-http://127.0.0.1:3000}
BANS=${2:-}
XFF='198.51.100.77'
B='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
BR=(-H "x-forwarded-for: $XFF" -A "$B" -H 'accept: text/html,application/xhtml+xml' -H 'accept-language: it-IT,it;q=0.9'
    -H 'accept-encoding: gzip, br' -H 'sec-fetch-mode: navigate' -H 'sec-fetch-site: none' -H 'sec-fetch-dest: document'
    -H 'sec-ch-ua: "Chromium";v="131"')
T=$(mktemp -d) || exit 1          # file temporanei in una cartella propria, tolta alla fine
trap 'rm -f "$T/h1" "$T/h2"; rmdir "$T" 2>/dev/null' EXIT
ok=0; ko=0
esito() { if [ "$1" = "$2" ]; then ok=$((ok+1)); echo "ok   $3"; else ko=$((ko+1)); echo "NO   $3 (atteso [$2], visto [$1])"; fi; }

# 1) pagina senza lasciapassare -> arriva la sfida (header x-antibot-challenge e corpo "verifica")
page=$(curl -s -D "$T/h1" "${BR[@]}" "$URL/")
hdr=$(tr -d '\r' < "$T/h1")
esito "$(grep -ciE '^x-antibot-challenge: 1' <<<"$hdr")" "1" "la pagina senza lasciapassare riceve la sfida"
esito "$(grep -ci 'verifica di sicurezza' <<<"$page")" "1" "la sfida contiene il testo di attesa"

# 2) risolvo la prova di lavoro come farebbe il browser
c=$(grep -oE 'var C="[^"]*"' <<<"$page" | sed -E 's/.*C="([^"]*)".*/\1/')
s=$(grep -oE ',S="[^"]*"' <<<"$page" | sed -E 's/.*S="([^"]*)".*/\1/')
pow=$(grep -oE ',POW=[0-9]+' <<<"$page" | grep -oE '[0-9]+')
pow=${pow:-1}
zeros=""; i=0; while [ "$i" -lt "$pow" ]; do zeros="${zeros}0"; i=$((i+1)); done
n=0
while :; do
  d=$(printf '%s.%s' "$c" "$n" | sha256sum | cut -d' ' -f1)
  [ "${d:0:$pow}" = "$zeros" ] && break
  n=$((n+1)); [ "$n" -gt 3000000 ] && break
done
esito "$([ -n "$c" ] && [ -n "$s" ] && echo si)" "si" "sfida estratta (c,s) e nonce calcolato (n=$n, pow=$pow)"

# 3) consegno la prova -> ricevo il lasciapassare (Set-Cookie) con un 302
vh=$(curl -s -D - -o /dev/null -H "x-forwarded-for: $XFF" -A "$B" "$URL/.well-known/antibot/verify?c=$c&s=$s&n=$n&to=%2F")
code=$(grep -oiE 'HTTP/[0-9.]+ [0-9]+' <<<"$vh" | tail -1 | grep -oE '[0-9]+$')
cookie=$(tr -d '\r' <<<"$vh" | grep -i '^set-cookie:' | grep -oE 'antibot_ok=[^;]+' | head -1)
esito "$code" "302" "la verifica risponde con un redirect"
esito "$([ -n "$cookie" ] && echo si)" "si" "la verifica consegna il lasciapassare (cookie)"

# 4) con il lasciapassare la pagina si apre davvero (200, contenuto vero, niente sfida)
body=$(curl -s -D "$T/h2" "${BR[@]}" -H "cookie: $cookie" "$URL/")
hdr2=$(tr -d '\r' < "$T/h2")
esito "$(grep -ciE '^x-antibot-challenge' <<<"$hdr2")" "0" "con il lasciapassare non arriva più la sfida"
esito "$(grep -ci 'persona' <<<"$body")" "1" "con il lasciapassare si vede la pagina vera"

# 5) un programma che NON risolve la sfida (niente cookie) non vede mai il contenuto
nojs=$(curl -s "${BR[@]}" "$URL/")
esito "$(grep -ci 'persona' <<<"$nojs")" "0" "senza risolvere la sfida il contenuto resta nascosto"

# 6) un bot IA viene bloccato e lo stesso IP resta bloccato alla richiesta dopo
c1=$(curl -s -o /dev/null -w '%{http_code}' -H 'x-forwarded-for: 198.51.100.88' -A 'GPTBot/1.2' "$URL/")
c2=$(curl -s -o /dev/null -w '%{http_code}' -H 'x-forwarded-for: 198.51.100.88' -A "$B" -H 'accept: text/html' "$URL/unaltra-pagina")
esito "$c1" "403" "il bot IA viene bloccato"
esito "$c2" "403" "lo stesso IP resta bloccato subito dopo"
# (il salvataggio dei blocchi su file è verificato dalle prove di unità)

echo "---- $ok riuscite, $ko no"
[ "$ko" = 0 ]
