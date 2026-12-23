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
const TRAP_PATH_RE = /(?:^|\/)(?:wp-admin|wp-content|wp-includes|wp-json|cgi-bin)(?:\/|$)|(?:^|\/)(?:wp-login|wp-config|wp-cron|wp-signup|wp-activate|wp-trackback|wp-comments-post|wp-load|wp-settings|wp-blog-header|wp-mail|wp-links-opml|xmlrpc|phpinfo|adminer|cache)\.php(?:\/|$)|(?:^|\/)wlwmanifest\.xml(?:\/|$)|(?:^|\/)\.git(?:\/|$)|(?:^|\/)\.env(?:\.|\/|$)|(?:^|\/)(?:images|uploads|img|media)(?:\/[^\/]+)?\/[^\/]+\.php(?:\/|$)|(?:^|\/)(images|uploads|cgi-bin)\/\1(?:\/|$)/;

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

const CUSTOM_FORBIDDEN = new Set(['/', '/favicon.ico', '/favicon.png', '/robots.txt', '/sitemap.xml', '/ads.txt', '/app-ads.txt', '/llms.txt']);
// Path personalizzati dal pannello (es. admin.php): solo percorsi, niente URL.
function validateCustomTrapPath(raw) {
  let p = String(raw || '').trim().toLowerCase();
  if (!p) return null;
  if (/^[a-z][a-z0-9+.-]*:/.test(p) || p.startsWith('//')) return null;
  if (/[\s?#<>"'\\]/.test(p)) return null;
  if (!p.startsWith('/')) p = '/' + p;
  p = p.replace(/\/{2,}/g, '/');
  if (p.length < 2 || p.length > 120) return null;
  if (!/^\/[a-z0-9\/._~-]+$/.test(p)) return null;
  if (p.split('/').includes('..') || p.split('/').includes('.')) return null;
  if (CUSTOM_FORBIDDEN.has(p) || p.startsWith('/.well-known/')) return null;
  return p;
}
function normalizeCustomTrapPaths(list) {
  if (!Array.isArray(list)) return [];
  const out = [];
  for (const item of list) {
    const p = validateCustomTrapPath(item);
    if (p && !out.includes(p)) out.push(p);
    if (out.length >= 100) break;
  }
  return out;
}
function isCustomTrapPath(rawPath, customTrapPaths = []) {
  const clean = normalizeTrapPath(rawPath);
  return customTrapPaths.some((p) => clean === p || (p.endsWith('/') && clean.startsWith(p)));
}

module.exports = { TRAP_TTL_MS, TRAP_PATH_RE, normalizeTrapPath, isTrapPath, noWordpressEnabled, validateCustomTrapPath, normalizeCustomTrapPaths, isCustomTrapPath };
