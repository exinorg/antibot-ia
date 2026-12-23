# Licenza firmata/cifrata + firewall community — privacy/GDPR

## Licenza
- File `antibot-license.json`: envelope firmato **Ed25519** dall'emittente,
  payload cifrato **X25519 + HKDF + AES-256-GCM** verso la chiave pubblica
  dell'installazione (chiave privata installazione sul server, `0600`).
- Il payload lega: ID installazione, impronta chiave, domini, funzioni,
  scadenza. Manomissione, altra installazione, dominio fuori lista, scadenza
  o **revoca** dal pannello (sezione Licenze) ⇒ licenza non valida.
- Onestà tecnica: chi ha accesso root al proprio server può sempre rimuovere
  file/codice; la licenza impedisce copia su altre installazioni e
  manomissioni, non è "impossibile da levare".
- Fail-safe: senza licenza valida si spengono solo community/firewall;
  protezioni base e siti restano attivi (niente blocco totale per un file).

## Sezione Licenze (pannello)
Tutte le installazioni registrate: domini, stato (attiva/revocata/non
valida), ultimo controllo, attacchi segnalati, versione. Azioni: **Revoca**,
**Riattiva/sblocca**. Solo metadati tecnici, niente dati visitatori.

## Segnalazioni community (opt-in, spento di default)
- Solo con consenso esplicito nel pannello e licenza valida.
- Dati minimi: IP attaccante (necessario al firewall), tipo attacco,
  categoria path **senza query**, sito, conteggio, date. Niente user-agent,
  cookie, contenuti, credenziali o dati di visitatori legittimi.
- In pannello l'IP è **mascherato**; l'IP completo sta solo nello store
  server `0600`, retention **30 giorni**, poi cancellazione automatica.
- Base giuridica: legittimo interesse alla sicurezza (art. 6.1.f GDPR) +
  opt-in dell'operatore per la condivisione community. Nessuna vendita,
  nessun marketing, nessun trasferimento extra-UE previsto.
- Attivazione firewall: manuale per segnalazione (24 ore, blocklist
  condivisa) oppure automatica solo se l'operatore la accende. **Sblocco
  manuale** sempre disponibile; esenzioni bot verificati restano attive.
- Diritti: chi ritiene di essere stato bloccato per errore può chiedere
  sblocco/cancellazione all'operatore del sito (contatto in privacy policy
  del sito); l'operatore sblocca dal pannello e la segnalazione scade in
  30 giorni o viene rifiutata/cancellata.
