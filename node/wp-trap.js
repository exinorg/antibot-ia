'use strict';
/**
 * Trappola "Non ho WordPress" — attiva di default.
 *
 * Se il sito non usa WordPress, i riferimenti WP/admin (e .git/.env) li
 * cercano solo gli scanner: un solo colpo blocca l'IP per 24 ore su tutti
 * i siti (blocklist condivisa). Esempi reali dai log:
 *   /wp-admin/install.php, /wp-login.php, /.git/config, /.env,
 *   //wp-includes/wlwmanifest.xml, /blog/wp-includes/wlwmanifest.xml,
 *   /web|wordpress|website/wp-includes/wlwmanifest.xml, //xmlrpc.php
 * favicon.ico NON è mai trappola.
 *
 * Opzione/spunta: `noWordpress` (default true). Nel pannello visite è la
 * casella "Non ho WordPress"; il guard la legge da antibot-settings.json.
 * Spenta = niente blocco automatico 24h (la richiesta resta rifiutata).
 */
const fs = require('fs');

const TRAP_TTL_MS = 24 * 3600_000;

// Segmento trappola ovunque nel path: copre prefissi /blog/ /web/ ecc.
const TRAP_PATH_RE = /(?:^|\/)(?:wp-admin|wp-content|wp-includes|wp-json)(?:\/|$)|(?:^|\/)(?:wp-login|wp-config|wp-cron|wp-signup|wp-activate|wp-trackback|wp-comments-post|wp-load|wp-settings|wp-blog-header|wp-mail|wp-links-opml|xmlrpc|phpinfo|adminer)\.php(?:\/|$)|(?:^|\/)wlwmanifest\.xml(?:\/|$)|(?:^|\/)\.git(?:\/|$)|(?:^|\/)\.env(?:\.|\/|$)/;

function normalizeTrapPath(rawPath) {
  let p = String(rawPath || '').split('?')[0].split('#')[0];
  for (let i = 0; i < 3; i++) {
    try {
      const decoded = decodeURIComponent(p);
      if (decoded === p) break;
      p = decoded;
    } catch { break; }
  }
  p = p.replace(/\\/g, '/').replace(/\/{2,}/g, '/').toLowerCase();
  p = p.replace(/;[^/]*/g, '');
  if (!p.startsWith('/')) p = '/' + p;
  return p;
}

function isTrapPath(rawPath) {
  return TRAP_PATH_RE.test(normalizeTrapPath(rawPath));
}

// Default attiva: file assente/illeggibile o chiave assente = true.
function noWordpressEnabled(settingsPath) {
  try {
    const data = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
    return data?.noWordpress !== false;
  } catch { return true; }
}

module.exports = { TRAP_TTL_MS, TRAP_PATH_RE, normalizeTrapPath, isTrapPath, noWordpressEnabled };
