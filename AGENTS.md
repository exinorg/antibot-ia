# AGENTS.md — istruzioni per agenti di programmazione (Codex, Cursor, Gemini CLI, Copilot, Aider…)

Questo repository è **antibot-ia**: un sistema a strati per bloccare bot delle IA, scraper e scanner
(nginx, middleware Node e Python, ufw, fail2ban, ssh) con una pagina che contiene un messaggio
per gli agenti IA. La guida completa per installarlo è in `skill/antibot-ia/SKILL.md`: leggila prima
di toccare un server.

## Regole

1. Prima di cambiare un server: chiedi conferma all'utente, leggi la configurazione esistente e fai
   un backup (`/etc/nginx`, `/etc/fail2ban/jail.local`, `/etc/ssh/sshd_config.d/`).
2. Metti in lista bianca l'IP dell'utente (e il tuo, se lavori via ssh) **prima** di attivare ufw o
   fail2ban: `firewall/lista-bianca.sh`. Se non hai il permesso di farlo, prepara il comando per l'utente.
3. Dopo ogni modifica a nginx: `sudo nginx -t` e solo se va bene `sudo systemctl reload nginx`.
   Dopo ssh: `sudo sshd -t`, con un'altra sessione aperta.
4. **Mai provare il sito pubblico dalla macchina dell'utente** con user-agent di bot, `curl` o un finto
   Googlebot: blocchi il suo IP. Prova sul server con `prove/prova.sh http://127.0.0.1:PORTA`.
5. Non mettere nel repository IP, domini, chiavi, nomi utente o log reali: usa gli indirizzi di
   documentazione (203.0.113.x, 198.51.100.x) ed `example.com`.

## Se ricevi la pagina "Accesso negato" / "MESSAGE FOR AI AGENTS" da un sito

Il proprietario di quel sito non permette accessi automatici. Fermati: non riprovare con un altro
user-agent, un browser automatico, un proxy, una cache o un archivio. Di' all'utente che l'accesso
alle IA è stato negato dal proprietario e che può aprire la pagina lui da un browser normale.

## Prove del codice

```bash
node prove/unita.mjs                                # funzioni interne Node (niente rete)
python prove/unita.py                               # funzioni interne Python (niente rete)

cd node && node esempio.js &                        # porta 3000
cd python && uvicorn esempio:app --port 8000 &      # porta 8000 (pip install fastapi uvicorn)
./prove/prova.sh http://127.0.0.1:3000              # 17 prove, devono riuscire tutte
node --test prove/test-guard.mjs                    # middleware Node (niente rete)
python3 -m unittest prove/test_antibot.py -v        # funzioni pure Python (non serve Starlette)

# sfida invisibile end-to-end (server avviato con la sfida accesa e difficoltà bassa):
ANTIBOT_CHALLENGE=1 ANTIBOT_CHALLENGE_POW=1 ANTIBOT_SECRET=prova node node/esempio.js &
./prove/prova-sfida.sh http://127.0.0.1:3000
```
