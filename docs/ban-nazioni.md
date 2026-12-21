# Ban nazioni (default solo Europa)

I siti di Vincenzo servono l'Italia/Europa: il traffico fuori Europa è
quasi solo scanner. Il ban nazioni blocca in Nginx (403) chi arriva da
paesi non ammessi, con selezione per sito dal pannello visite.

## Default e selezione per sito

- **Default: solo Europa** su tutti i siti (UE/SEE/Regno Unito/Svizzera,
  Balcani, Ucraina, Moldavia, Turchia; Russia e Bielorussia escluse,
  selezionabili per sito).
- Nel pannello visite, sezione **🌍 Ban nazioni**: scegli il sito e la
  modalità — Solo Europa (default), Solo nazioni ammesse, Blocca nazioni
  scelte, Spento per questo sito — con ricerca e spunte per nazione.
- **Italia sempre ammessa**: non si può bloccare, viene aggiunta da sola
  nelle ammesse e rimossa dalle bloccate.
- Effetto entro circa 30 secondi dal salvataggio (sync timer).

## Esenzioni (servizi utili)

Passano sempre, anche da fuori Europa:

- Googlebot, AdsBot/Mediapartners Google, Google-Adstxt, PlayStore-Google;
- Bingbot/BingPreview/msnbot/adidxbot, DuckDuckBot, YandexBot, Applebot
  (non Applebot-Extended);
- anteprime social: Facebook, WhatsApp, Telegram, Twitter, LinkedIn,
  Slack, Discord;
- path tecnici: `/robots.txt`, `/sitemap.xml`, `/ads.txt`,
  `/app-ads.txt`, `/llms.txt`, `/favicon.ico`, `/.well-known/`,
  `/privacy` (revisori Play/AdMob spesso da IP USA).

L'esenzione vale solo per questa regola: trappola WordPress, rate-limit
e blocklist condivisa restano attivi, e i guard verificano via DNS i
crawler dichiarati prima di eventuali ban (fake Googlebot bannato).

## Come funziona

- Paese da header `CF-IPCountry` di Cloudflare, fidato **solo** se il peer
  è in range Cloudflare (`geo $realip_remote_addr`): diretto all'origine
  o loopback non viene bloccato da questa regola.
- Paese ignoto (`XX`/vuoto): fail-open, nessun blocco.
- Settings in `data/antibot-settings.json`, chiave `countryBan`:
  `{ "defaultMode": "europe", "sites": { "automobile.casa": { "mode": "allow", "countries": ["IT", "US"] } } }`
- `sync-country.mjs` (timer 30s, root) rigenera
  `/etc/nginx/conf.d/07-antibot-country.conf` solo se cambia, valida con
  `nginx -t`, ricarica; se il test fallisce ripristina il file precedente.
- Enforcement nello snippet condiviso di ogni vhost:
  `if ($antibot_country_deny) { return 403; }`

## Attenzione

- Se viaggi fuori Europa, il pannello visite (default Europa) ti blocca:
  prima di partire metti quel sito su "Spento" o aggiungi il paese.
- Webhook/servizi server-to-server da IP fuori Europa senza UA esente
  vengono bloccati: per quei siti usa "Spento" o aggiungi il paese.

## Test

```bash
node prove/test-country-ban.mjs
```
