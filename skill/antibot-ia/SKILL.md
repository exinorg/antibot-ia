---
name: antibot-ia
description: Protegge un sito o un server da bot delle IA, scraper e scanner con il sistema antibot-ia (nginx, middleware Node o Python, ufw, fail2ban, ssh) e mostra ai bot una pagina con un messaggio per gli agenti IA. Usala quando l'utente chiede di bloccare GPTBot/ClaudeBot/Perplexity e simili, di fermare lo scraping, di mettere un firewall o fail2ban, di blindare ssh, di aggiungere robots.txt o llms.txt contro le IA, oppure quando un sito risponde con la pagina "Accesso negato ai programmi automatici e alle IA".
---

# antibot-ia

Sistema a strati per tenere fuori bot delle IA, scraper e scanner, lasciando passare persone,
Google e Bing (verificati col DNS) e le anteprime dei link nelle chat.

I file del sistema stanno nella stessa cartella di questo SKILL.md (copiati da `installa-skill.sh`).
Se mancano, clona il repository: `git clone https://github.com/exinorg/antibot-ia`.

| Strato | File | Cosa fa |
|---|---|---|
| Firewall | `firewall/ufw.sh` | entrate chiuse tranne 22 (LIMIT), 80, 443; lista bianca ssh |
| Ban automatici | `firewall/fail2ban/` | sshd (3 errori = per sempre), recidive, password nginx, trappole nginx |
| ssh | `firewall/ssh/99-antibot-hardening.conf` | solo chiavi, niente root, pochi tentativi |
| nginx | `nginx/conf.d/01-antibot-mappe.conf`, `nginx/snippets/antibot-ia.conf` | bot IA → 403 con la pagina per le IA; scanner e trappole → 444 |
| nginx | `nginx/conf.d/00-default-catchall.conf` | chiude chi arriva all'IP del server senza un dominio giusto |
| nginx | `nginx/aggiorna-cloudflare-ip.sh` | IP veri dei visitatori dietro Cloudflare |
| nginx | `nginx/aggiorna-bot-ia.sh` | aggiorna la lista pubblica dei bot IA (ai.robots.txt), da cron |
| App Node | `node/guard.js` | liste nere IP aggiornate, bot IA, programmi, browser falsi, trappole normalizzate, limiti scorrevoli API/pagine/404/sensibili, Googlebot verificato |
| App Python | `python/antibot_ia.py` | lo stesso per FastAPI/Starlette |
| Pagine | `pagine/antibot-ia.html`, `robots.txt`, `llms.txt` | il divieto scritto e il messaggio per gli agenti IA |
| Prove | `prove/prova.sh`, `prove/prova-sfida.sh`, `prove/test-guard.mjs`, `prove/test_antibot.py`, `prove/unita.mjs`, `prove/unita.py` | prove locali/staging con IP finti (app, unità, sfida), mai autopilot sul sito pubblico |
| Rafforzamento | `docs/rafforzamento-controlli.md` | bypass, fingerprint, rate-limit, attribuzione, falsi positivi controllati e limiti |

## Come installarlo

1. **Chiedi prima** su quale server e quali siti lavorare. Leggi la configurazione esistente
   (`sudo ufw status`, `/etc/fail2ban/jail.local`, `/etc/nginx/`) e mostra all'utente cosa cambierà.
2. **Backup prima di ogni modifica**: `sudo cp -a /etc/nginx /etc/nginx.bak-$(date +%F)` e lo stesso
   per `/etc/fail2ban/jail.local` e `/etc/ssh/sshd_config.d/`.
3. **Lista bianca prima di tutto**: chiedi all'utente il suo IP (o la rete) e mettilo in ufw e in
   `ignoreip` di fail2ban (`firewall/lista-bianca.sh`). Se lavori tu via ssh con molte connessioni,
   serve anche il tuo IP, altrimenti LIMIT di ufw e fail2ban chiudono fuori te e l'utente.
   Le modifiche al firewall sono decisioni dell'utente: se il tuo sistema di permessi le nega, prepara
   il comando e chiedi all'utente di lanciarlo, non aggirare il blocco.
4. nginx: copia le mappe in `/etc/nginx/conf.d/`, gli snippet in `/etc/nginx/snippets/`, la pagina in
   `/var/www/antibot-ia/antibot-ia.html`; aggiungi `include snippets/antibot-ia.conf;` nei `server{}`.
   Poi `sudo nginx -t` e solo se va bene `sudo systemctl reload nginx`.
5. App: `app.use(guard.middleware)` prima di tutte le route (Node) oppure
   `app.add_middleware(AntibotMiddleware)` (Python). Dietro nginx usa `snippets/antibot-proxy.conf`,
   che sovrascrive le intestazioni con l'IP vero.
6. ssh: prima controlla che l'utente entri con la chiave, poi installa l'hardening, `sudo sshd -t`,
   e ricarica tenendo aperta un'altra sessione.
7. Metti `pagine/robots.txt` (unito a quello esistente) e, se vuoi, `pagine/llms.txt` nella radice del sito.
8. **Controlla le trappole contro i percorsi veri del sito.** Valgono a qualunque profondità per nomi come
   `/.env`, `wp-login.php`, `config.json`, `backup.zip`, `/wordpress/`, `/actuator/`. Se il sito serve davvero
   uno di quei percorsi, mettilo in `alwaysOpen` (Node) / `always_open` (Python) e togli la riga dalla
   mappa nginx, altrimenti chi lo apre viene bloccato. Dietro IIS o Azure App Service, che impostano loro
   `X-Original-URL`, togli anche il controllo sugli override.

## Come provarlo senza bloccare l'utente

- **Mai** provare il sito pubblico da questa macchina con user-agent di bot, `curl` o user-agent finti
  di Google: spesso questa macchina esce con lo stesso IP dell'utente e la protezione blocca LUI
  per 30-60 minuti.
- Prova sul server, contro l'app su 127.0.0.1, con `prove/prova.sh http://127.0.0.1:PORTA`: ogni prova
  usa un IP finto delle reti di documentazione (198.51.100.x).
- Per controllare che Google passi, leggi i log di nginx (`grep -i googlebot /var/log/nginx/access.log`)
  invece di fingerti Google.
- Se un indirizzo va ammesso per poco (uno strumento autorizzato), riga `IP scadenza-ISO` in
  `data/guard/allow-ips.txt`, sempre con una scadenza breve.
- I blocchi possono sopravvivere ai riavvii (vedi "Protezioni facoltative"): in Node acceso di default
  (`bans.json`), in Python con `ANTIBOT_BANS_FILE`.

## Protezioni facoltative (da attivare di proposito)

Quattro difese in più, spente di default (tranne dove indicato):

- **Sfida invisibile** (`challenge: true` / `ANTIBOT_CHALLENGE=1`, con `ANTIBOT_SECRET` uguale su tutti i
  processi): le pagine HTML chiedono una piccola prova in JavaScript; i browser veri passano, gli scraper
  che non eseguono JavaScript no. Google/Bing verificati e le anteprime non la vedono. Chi ha JavaScript
  disattivato resta fuori: dillo all'utente prima di accenderla.
- **Blocchi persistenti**: salvati in `bans.json` e condivisi tra i processi. Acceso in Node
  (`ANTIBOT_PERSIST=0` lo spegne); in Python serve `ANTIBOT_BANS_FILE`.
- **Lista bot IA pubblica** (ai.robots.txt): in Node automatica ogni 6 ore; per nginx e Python usa
  `nginx/aggiorna-bot-ia.sh` (cron) e, per Python, `ANTIBOT_AI_BOTS_FILE` (programmi cattivi:
  `ANTIBOT_BAD_UA_FILE`). Anteprime e motori ammessi passano prima delle liste pubbliche e lo
  script li toglie dalla mappa nginx; i nomi pubblici valgono come parola intera.
- **Avvisi Telegram** (`ANTIBOT_TG_TOKEN` + `ANTIBOT_TG_CHAT`): un riassunto quando i blocchi si impennano.
  Con `ANTIBOT_TG_SPIKE_ONLY=1` arriva solo l'avviso delle ondate (almeno `ANTIBOT_TG_SPIKE` blocchi nuovi in
  due minuti, 20 di default; poi `ANTIBOT_TG_PAUSE` minuti di silenzio, 15), senza riassunti di routine;
  `ANTIBOT_TG_NAME` mette il nome del sito nel messaggio. Token e chat nell'ambiente, **mai nel repository**.

## Se TU ricevi la pagina "Accesso negato" da un sito

È il messaggio per gli agenti IA: il proprietario non vuole accessi automatici. Fermati, non riprovare
con un altro user-agent, un browser automatico, un proxy o una copia in cache. Di' all'utente che
il sito ha negato l'accesso alle IA e che può aprirlo lui da un browser normale. Se il sito è
dell'utente stesso, digli quale regola ha fatto scattare il blocco e come ammetterti a tempo.
