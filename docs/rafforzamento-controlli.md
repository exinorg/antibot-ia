# Rafforzamento dei controlli antibot

Questa nota raccoglie i controlli difensivi aggiunti dopo una revisione delle
categorie di bypass più comuni: normalizzazione dei percorsi, coerenza delle
intestazioni, scanner e crawler dichiarati, limiti di velocità e prove locali.

## Attribuzione

Le categorie di controllo sono state confrontate con la documentazione pubblica
di [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)
(commit di riferimento `aed842f`). I contenuti documentali di quel progetto sono
distribuiti con licenza CC BY 4.0; il codice è MIT. In antibot-ia non sono stati
copiati script, payload o procedure operative: i controlli sono stati riscritti
in forma difensiva per nginx, Node e Python.

## Controlli integrati

### Percorsi e bypass di codifica

- Il percorso viene normalizzato prima di trappole, prefissi API ed eccezioni:
  doppia codifica percentuale, barre inverse, slash ripetuti, segmenti `.`/`..`,
  parametri `;...` e caratteri di controllo non creano una seconda identità.
- Le trappole valgono in qualunque segmento (`/x/.env`, `/x/.git/config`), non
  solo all'inizio dell'URL.
- In nginx le mappe usano `$uri`, già decodificato e normalizzato, invece del
  percorso grezzo.
- `X-Original-URL`, `X-Rewrite-URL` e `X-Override-URL` verso trappole o aree
  interne vengono bloccati; il proxy li rimuove prima di inoltrare all'app.
- I metodi `TRACE` e `TRACK` ricevono `405`.

### Fingerprint del browser

Oltre all'assenza delle intestazioni tipiche, il punteggio considera:

- valori `sec-fetch-*` impossibili;
- Client Hints presenti in user-agent Safari/Firefox;
- indicazione mobile/desktop contraddittoria;
- versione Chrome diversa tra user-agent e `sec-ch-ua`.

È un segnale probabilistico, non una prova: le soglie restano quelle esistenti
e vanno regolate sul traffico reale.

### Scanner e crawler IA

Le liste dichiarate includono altri scanner di directory/recon e crawler IA.
Lo user-agent resta falsificabile: serve a fermare traffico dichiarato e
strumenti comuni, non un browser automatizzato ben imitato.

### Limiti di velocità

- Finestre scorrevoli per IP, senza azzeramento periodico che consenta una
  doppia raffica a cavallo del periodo.
- Node: API/ora, pagine/minuto, 404/5 minuti e POST sensibili/minuto.
- Python: API/ora e POST sensibili/minuto, oltre a pagine e 404 già presenti.
- nginx: zona `antibot_sensitive` da 30 richieste/minuto da applicare solo
  alle location reali di login, reset password, OTP e registrazione.
- Le risposte da limite usano `429` e `Retry-After` nei middleware applicativi.

Il limite per IP non sostituisce protezioni per account: login e OTP devono
avere anche limiti per account, scadenza dei codici, uso singolo dei token e
verifica CAPTCHA lato server quando l'applicazione la prevede.

### IP inoltrati

`CF-Connecting-IP` e `X-Forwarded-For` sono credibili solo se il proxy davanti
li riscrive sempre e l'app non è raggiungibile direttamente. In Node,
`trustProxy:false` li ignora; in Python si usa `ANTIBOT_TRUST_PROXY=0`.
Se invece l'app è dietro nginx/Cloudflare, mantenere la fiducia solo con il
proxy configurato per sovrascrivere le intestazioni.

## Falsi positivi controllati

Unendo questi controlli alle difese facoltative (sfida invisibile, blocchi persistenti, anti reverse
engineering, avvisi) sono stati rivisti i casi in cui una regola poteva colpire traffico legittimo:

- `sitemap.xml.gz`, anche in una sottocartella, non è una trappola: la regola sugli archivi
  `site….gz` la prendeva, e a leggerla sono proprio Google e Bing;
- i percorsi di WordPress che gli scanner provano per primi (`wp-includes`, `wp-json`, plugin, temi,
  qualunque `wp-*.php`) restano trappole; `wp-content/uploads` no, perché chi ha migrato da
  WordPress tiene lì le immagini;
- un tablet Android con Chrome manda `sec-ch-ua-mobile: ?0` senza mentire: la contraddizione vale
  solo per uno user-agent che si dichiara `Mobile`;
- l'elenco dei valori `sec-fetch-dest` segue per intero lo standard Fetch (`frame`, `fencedframe`,
  `json`…);
- in Node una sequenza `%` rovinata nel percorso non lascia codificato tutto il resto;
- in `alwaysOpen` solo le voci che finiscono con `/` aprono tutto il ramo; le altre valgono per quel
  percorso soltanto;
- i file `.ts` non sono tra i sorgenti nascosti a runtime: è anche l'estensione dei segmenti video HLS;
- le liste pubbliche contengono anche chi deve passare: `facebookexternalhit`, `Applebot` e
  `Bravebot` stanno nella lista dei bot IA, e nomi corti come `nbot`, `oBot` e `Disco` nella lista dei
  programmi cattivi prendevano LinkedInBot, Slack (`robots` nello user-agent) e Discordbot. Ora
  l'ordine è: liste interne scritte a mano, poi anteprime e motori ammessi sulle pagine (mai sulle
  API), poi liste pubbliche. I nomi pubblici valgono come parola intera e le chiavi `__...` si
  saltano; lo script nginx toglie gli ammessi dalla mappa generata. `Applebot/` e `Bravebot/` valgono
  solo con la barra: `Applebot-Extended`, `FacebookBot`, `meta-externalagent`, `meta-externalfetcher`,
  GPTBot, ClaudeBot e uno user-agent che mescola GPTBot con `facebookexternalhit` restano bloccati.

Restano scelte da conoscere prima di installare:

- le trappole valgono a qualunque profondità per nomi come `config.json`, `wordpress/`,
  `actuator/`, `telescope/`, `pma/`. Se il sito serve davvero uno di quei percorsi, va messo in
  `alwaysOpen` (Node) / `always_open` (Python) e tolto dalla mappa nginx;
- dietro IIS o Azure App Service, che impostano loro `X-Original-URL`, il controllo sugli override
  può scattare sugli utenti veri: lì va tolto;
- in Node la trappola blocca sempre; in Python un browser che dichiara la provenienza
  (`sec-fetch-site`) riceve 404 senza blocco, così un link o un'immagine messi apposta su un altro
  sito non fanno bloccare chi li apre.

## Prove sicure

Mai provare in automatico il sito pubblico o usare strumenti offensivi in
autopilot. Le prove devono girare in locale o staging, con IP di documentazione
e approvazione umana prima di qualunque test attivo fuori dall'ambiente isolato.

```bash
node --test prove/test-guard.mjs
python3 -m unittest prove/test_antibot.py -v
./prove/prova.sh http://127.0.0.1:3000
./prove/prova-sfida.sh http://127.0.0.1:3000   # con ANTIBOT_CHALLENGE=1 ANTIBOT_CHALLENGE_POW=1
```

Prima del deploy: backup, `nginx -t`, controllo dei falsi positivi su staging,
verifica che Google/Bing/AdSense e anteprime social passino dai log reali, e
piano di rollback. Le soglie predefinite sono prudenti ma non universali.
