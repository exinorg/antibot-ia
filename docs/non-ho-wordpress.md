# Non ho WordPress — trappola WP/admin con blocco 24 ore

Opzione/spunta **attiva di default**: se il sito non usa WordPress, i
riferimenti WP/admin li cercano solo gli scanner. Un solo colpo su un path
trappola blocca l'IP per **24 ore su tutti i siti** (blocklist condivisa).

## Path trappola

Segmento ovunque nel percorso, quindi anche con prefissi e varianti:

- `/wp-admin/install.php`, `/wp-login.php`, `/wp-config.php`, `xmlrpc.php`, `/phpinfo.php`, `/adminer.php`
  (anche `//xmlrpc.php`, `/blog/xmlrpc.php`)
- `wp-content/`, `wp-includes/`, `wp-json/` — es.
  `//wp-includes/wlwmanifest.xml`, `/blog|web|wordpress|website/wp-includes/wlwmanifest.xml`
- `/.git/config`, `/.env`, `/.env.production`, `/.env.local`
- Varianti: slash doppi, backslash, encoding singolo/doppio (`%2eenv`,
  `%252eenv`), maiuscole, parametri `;` nel path.

**`favicon.ico` non è mai trappola** (i suoi 404 sono normali), così come
robots/sitemap e pagine legittime.

## Come funziona in produzione

1. Nginx (`nginx/conf.d/02-antibot-wp-trap.conf`): mappa `$antibot_wp_trap`
   su `$uri` normalizzato; lo snippet condiviso risponde **444** subito in
   tutti i vhost.
2. Guard dai log (`trap-guard.mjs`, timer ogni minuto): legge il log Nginx
   di **tutti** i siti, normalizza il path (prende anche doppio encoding e
   backslash sfuggiti alla mappa) e scrive il blocco condiviso 24h.
   La sincronizzazione esistente lo applica a tutti i vhost entro ~30s.
3. Esenzioni: Google/Bing/Facebook solo con DNS inverso+diretto concordi
   (chi si finge Googlebot viene bloccato); anteprime social
   (WhatsApp/Telegram/…) non vengono bannate, la richiesta resta 444.
   IP privati/loopback mai bloccati. Prima attivazione senza retroattività.

## Opzione/spunta

Nel pannello visite: casella **«Non ho WordPress»**, attiva di default.
Stato in `data/antibot-settings.json`:

```json
{"noWordpress": true}
```

File assente o chiave assente = attiva. Spegnendola, niente blocco
automatico 24h (la singola richiesta trappola resta rifiutata da Nginx).
Serve spegnerla solo se un sito inizia davvero a usare WordPress.

## Funzione e test

- `node/wp-trap.js`: `isTrapPath`, `normalizeTrapPath`,
  `noWordpressEnabled` (default true), `TRAP_TTL_MS` (24h).
- Test: `node prove/test-wp-trap.mjs` — include gli esempi reali dai log
  (wp-admin/install 68, wp-login 24, .git/config 17, .env 16,
  wlwmanifest varianti 10–11 in 7 giorni su un sito senza WordPress).

## Path personalizzati da bloccare

Nel pannello visite, campo **«Path da bloccare»**: aggiungi un percorso
(es. `admin.php` o `/admin.php`), lista rimuovibile. Validazione stretta:
solo percorsi (niente URL/host/query/`..`), niente favicon/robots/sitemap,
max 100. Chi cerca quel path viene bloccato 24 ore su tutti i siti,
anche con spunta WordPress spenta. Pattern scanner aggiuntivi:
`cache.php` anche annidato (`/images/cache.php`), `cgi-bin`, segmenti
ripetuti (`/images/images/…`, `/cgi-bin/cgi-bin/…`) e PHP sotto
images/uploads — immagini legittime escluse.
