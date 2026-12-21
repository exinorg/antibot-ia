'use strict';
// Ban nazioni antibot-ia: default solo Europa su tutti i siti, selezione
// per sito dal pannello visite (ammesse/bloccate/spento), Italia sempre
// ammessa, esenzioni per bot/servizi utili e path tecnici.
// Enforcement in Nginx con header CF-IPCountry, fidato solo se la richiesta
// arriva davvero da Cloudflare (peer in range CF): diretto all'origine o
// loopback non viene bloccato da questa regola (altri guard restano attivi).
const fs = require('fs');

const SETTINGS_PATH = process.env.ANTIBOT_SETTINGS || '/home/debian/protezione/data/antibot-settings.json';

// Europa ammessa di default: UE/SEE/Regno Unito/Svizzera, Balcani, Ucraina,
// Moldavia, Turchia. Russia e Bielorussia escluse (già bloccate da
// Cloudflare come paesi non utili/scanner); selezionabili per sito.
const EUROPE_COUNTRIES = [
  'AD', 'AL', 'AT', 'AX', 'BA', 'BE', 'BG', 'CH', 'CY', 'CZ', 'DE', 'DK',
  'EE', 'ES', 'FI', 'FO', 'FR', 'GB', 'GG', 'GI', 'GR', 'HR', 'HU', 'IE',
  'IM', 'IS', 'IT', 'JE', 'LI', 'LT', 'LU', 'LV', 'MC', 'MD', 'ME', 'MK',
  'MT', 'NL', 'NO', 'PL', 'PT', 'RO', 'RS', 'SE', 'SI', 'SJ', 'SK', 'SM',
  'TR', 'UA', 'VA',
];

const KNOWN_SITES = [
  'automobile.casa', 'subitolavoro.top', 'tiktol.casa', 'trovato.casa',
  'agentos.tiktol.casa', 'amodei.tiktol.casa', 'babbo.tiktol.casa',
  'calcio.tiktol.casa', 'natale.tiktol.casa', 'salvavita.tiktol.casa',
  'scarica.tiktol.casa', 'simli.tiktol.casa', 'social.tiktol.casa',
  'studiorecorder.tiktol.casa', 'tripo.tiktol.casa', 'visite.tiktol.casa',
  'pi.euroapp.site', 'vibe.euroapp.site',
];

const ISO_CODES = new Set(('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW').split(' '));

const COUNTRY_MODES = ['europe', 'allow', 'block', 'off'];

function normalizeCountryList(list) {
  if (!Array.isArray(list)) return null;
  const out = [];
  for (const item of list) {
    const code = String(item || '').trim().toUpperCase();
    if (!ISO_CODES.has(code)) return null;
    if (!out.includes(code)) out.push(code);
    if (out.length > 260) return null;
  }
  return out.sort();
}

function normalizeHost(raw) {
  const host = String(raw || '').trim().toLowerCase().replace(/^www\./, '');
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(host)) return null;
  if (host.length > 120) return null;
  return host;
}

// Restituisce null se non valido. Italia protetta: sempre ammessa in
// modalita' allow, mai bloccabile in modalita' block.
function normalizeCountryBan(raw) {
  if (raw === undefined || raw === null) {
    return { defaultMode: 'europe', sites: {} };
  }
  if (typeof raw !== 'object' || Array.isArray(raw)) return null;
  const defaultMode = raw.defaultMode === undefined ? 'europe' : raw.defaultMode;
  if (!COUNTRY_MODES.includes(defaultMode) || defaultMode === 'allow' || defaultMode === 'block') return null;
  const sites = {};
  const rawSites = raw.sites === undefined ? {} : raw.sites;
  if (typeof rawSites !== 'object' || rawSites === null || Array.isArray(rawSites)) return null;
  for (const [rawHost, cfg] of Object.entries(rawSites)) {
    const host = normalizeHost(rawHost);
    if (!host || typeof cfg !== 'object' || cfg === null) return null;
    const mode = cfg.mode === undefined ? 'europe' : cfg.mode;
    if (!COUNTRY_MODES.includes(mode)) return null;
    let countries = normalizeCountryList(cfg.countries === undefined ? [] : cfg.countries);
    if (!countries) return null;
    if (mode === 'allow' && !countries.includes('IT')) countries = [...countries, 'IT'].sort();
    if (mode === 'block') countries = countries.filter((c) => c !== 'IT');
    if (mode === 'europe' || mode === 'off') countries = [];
    sites[host] = { mode, countries };
    if (Object.keys(sites).length > 60) return null;
  }
  return { defaultMode, sites };
}

function readCountryBan(settingsPath = SETTINGS_PATH) {
  try {
    const data = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
    return normalizeCountryBan(data?.countryBan) || { defaultMode: 'europe', sites: {} };
  } catch { return { defaultMode: 'europe', sites: {} }; }
}

// Decisione pura (specchio della mappa Nginx, usata dai test).
function countryDecision({ host, country, exemptUa = false, exemptPath = false, cfPeer = true }, countryBan) {
  const cfg = normalizeCountryBan(countryBan) || { defaultMode: 'europe', sites: {} };
  if (!cfPeer || exemptUa || exemptPath) return false;
  const cc = String(country || '').trim().toUpperCase();
  if (!cc || cc === 'XX') return false; // paese ignoto: fail-open
  if (cc === 'IT') return false; // Italia protetta sempre
  const site = cfg.sites[normalizeHost(host) || ''];
  const mode = site?.mode || cfg.defaultMode;
  if (mode === 'off') return false;
  if (mode === 'europe') return !EUROPE_COUNTRIES.includes(cc);
  if (mode === 'allow') return !site.countries.includes(cc);
  if (mode === 'block') return site.countries.includes(cc);
  return false;
}

const CF_RANGES = [
  '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
  '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
  '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
  '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
  '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
  '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
];

// Bot/servizi utili esenti dal ban nazioni (solo questa regola: trap,
// rate-limit e blocklist condivisa restano attivi; un UA finto Googlebot
// viene comunque verificato via DNS dai guard prima di eventuali ban).
const EXEMPT_UA_PATTERNS = [
  'googlebot', 'adsbot-google', 'mediapartners-google', 'google-adstxt',
  'playstore-google', 'bingbot', 'bingpreview', 'msnbot', 'adidxbot',
  'facebookexternalhit', 'facebookcatalog', 'whatsapp', 'telegrambot',
  'twitterbot', 'linkedinbot', 'slackbot', 'discordbot', 'duckduckbot',
  'yandexbot', 'applebot(?!-extended)',
];

function hostPattern(host) {
  const esc = host.replace(/\./g, '\\.');
  return `(?:www\\.)?${esc}`;
}

function nginxCountryConf(countryBan) {
  const cfg = normalizeCountryBan(countryBan) || { defaultMode: 'europe', sites: {} };
  const lines = [];
  lines.push('# Generato da antibot-ia sync-country — non modificare a mano.');
  lines.push('# Ban nazioni: default solo Europa, selezione per sito dal pannello visite.');
  lines.push('# CF-IPCountry fidato solo da peer Cloudflare; Italia sempre ammessa.');
  lines.push('geo $realip_remote_addr $antibot_cf_peer {');
  lines.push('    default 0;');
  for (const range of CF_RANGES) lines.push(`    ${range} 1;`);
  lines.push('    127.0.0.1/32 2;');
  lines.push('    ::1/128 2;');
  lines.push('}');
  lines.push('map $http_user_agent $antibot_country_exempt_ua {');
  lines.push('    default 0;');
  for (const p of EXEMPT_UA_PATTERNS) lines.push(`    ~*${p} 1;`);
  lines.push('}');
  lines.push('map $uri $antibot_country_exempt_path {');
  lines.push('    default 0;');
  lines.push('    =/robots.txt 1;');
  lines.push('    =/sitemap.xml 1;');
  lines.push('    =/ads.txt 1;');
  lines.push('    =/app-ads.txt 1;');
  lines.push('    =/llms.txt 1;');
  lines.push('    =/favicon.ico 1;');
  lines.push('    ~^/\\.well-known/ 1;');
  lines.push('    ~^/privacy(/|$) 1;');
  lines.push('}');
  lines.push('map "$antibot_cf_peer:$host:$http_cf_ipcountry:$antibot_country_exempt_ua:$antibot_country_exempt_path" $antibot_country_deny {');
  lines.push('    default 0;');
  lines.push('    "~^0:" 0;'); // non da Cloudflare: header non fidato
  lines.push('    "~^[12]:[^:]+:[^:]*:1:" 0;'); // bot/servizio utile
  lines.push('    "~^[12]:[^:]+:[^:]*:[01]:1$" 0;'); // path tecnico
  lines.push('    "~^1:[^:]+:(XX|):" 0;'); // paese ignoto: fail-open
  lines.push('    "~^1:[^:]+:IT:" 0;'); // Italia protetta
  for (const [host, site] of Object.entries(cfg.sites)) {
    const hp = hostPattern(host);
    if (site.mode === 'off') {
      lines.push(`    "~^1:${hp}:" 0; # ${host} spento`);
    } else if (site.mode === 'allow') {
      lines.push(`    "~^1:${hp}:(${site.countries.join('|')}):" 0; # ${host} ammesse`);
      lines.push(`    "~^1:${hp}:" 1; # ${host} altre bloccate`);
    } else if (site.mode === 'block') {
      if (site.countries.length) {
        lines.push(`    "~^1:${hp}:(${site.countries.join('|')}):" 1; # ${host} bloccate`);
      }
      lines.push(`    "~^1:${hp}:" 0; # ${host} altre ammesse`);
    }
    // mode europe: cade nella regola default sotto
  }
  if (cfg.defaultMode === 'europe') {
    lines.push(`    "~^1:[^:]+:(${EUROPE_COUNTRIES.join('|')}):" 0; # default Europa`);
    lines.push('    "~^1:" 1; # fuori Europa bloccato');
  }
  lines.push('}');
  return lines.join('\n') + '\n';
}

module.exports = { SETTINGS_PATH, EUROPE_COUNTRIES, KNOWN_SITES, COUNTRY_MODES, EXEMPT_UA_PATTERNS, normalizeCountryList, normalizeHost, normalizeCountryBan, readCountryBan, countryDecision, nginxCountryConf };
