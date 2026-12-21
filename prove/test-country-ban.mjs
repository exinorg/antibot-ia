import assert from 'node:assert';
import pkg from '../node/country-ban.js';
const { countryDecision, nginxCountryConf, normalizeCountryBan, EUROPE_COUNTRIES } = pkg;

const def = { defaultMode: 'europe', sites: {} };
// Default Europa
assert.equal(countryDecision({ host: 'automobile.casa', country: 'IT' }, def), false);
assert.equal(countryDecision({ host: 'automobile.casa', country: 'FR' }, def), false);
assert.equal(countryDecision({ host: 'automobile.casa', country: 'GB' }, def), false);
assert.equal(countryDecision({ host: 'automobile.casa', country: 'UA' }, def), false);
assert.equal(countryDecision({ host: 'automobile.casa', country: 'US' }, def), true);
assert.equal(countryDecision({ host: 'subitolavoro.top', country: 'CN' }, def), true);
assert.equal(countryDecision({ host: 'subitolavoro.top', country: 'RU' }, def), true);
assert.equal(countryDecision({ host: 'subitolavoro.top', country: 'SG' }, def), true);
assert.equal(countryDecision({ host: 'subitolavoro.top', country: 'T1' }, def), true);
// Esenzioni e fail-open
assert.equal(countryDecision({ host: 'automobile.casa', country: 'US', exemptUa: true }, def), false);
assert.equal(countryDecision({ host: 'automobile.casa', country: 'US', exemptPath: true }, def), false);
assert.equal(countryDecision({ host: 'automobile.casa', country: 'XX' }, def), false);
assert.equal(countryDecision({ host: 'automobile.casa', country: '' }, def), false);
assert.equal(countryDecision({ host: 'automobile.casa', country: 'CN', cfPeer: false }, def), false);

// Per sito: allow / block / off, Italia protetta
const cfg = normalizeCountryBan({
  defaultMode: 'europe',
  sites: {
    'automobile.casa': { mode: 'allow', countries: ['us', 'CH'] },
    'subitolavoro.top': { mode: 'block', countries: ['CN', 'IT', 'RU'] },
    'visite.tiktol.casa': { mode: 'off' },
  },
});
assert.deepEqual(cfg.sites['automobile.casa'].countries, ['CH', 'IT', 'US']);
assert.deepEqual(cfg.sites['subitolavoro.top'].countries, ['CN', 'RU']);
assert.equal(countryDecision({ host: 'www.automobile.casa', country: 'US' }, cfg), false);
assert.equal(countryDecision({ host: 'automobile.casa', country: 'FR' }, cfg), true);
assert.equal(countryDecision({ host: 'automobile.casa', country: 'IT' }, cfg), false);
assert.equal(countryDecision({ host: 'subitolavoro.top', country: 'US' }, cfg), false);
assert.equal(countryDecision({ host: 'subitolavoro.top', country: 'CN' }, cfg), true);
assert.equal(countryDecision({ host: 'subitolavoro.top', country: 'IT' }, cfg), false);
assert.equal(countryDecision({ host: 'visite.tiktol.casa', country: 'CN' }, cfg), false);
assert.equal(countryDecision({ host: 'tiktol.casa', country: 'BR' }, cfg), true);

// Validazione
assert.equal(normalizeCountryBan({ sites: { 'bad host': { mode: 'off' } } }), null);
assert.equal(normalizeCountryBan({ sites: { 'a.it': { mode: 'allow', countries: ['XX'] } } }), null);
assert.equal(normalizeCountryBan({ sites: { 'a.it': { mode: 'boh' } } }), null);
assert.equal(normalizeCountryBan({ defaultMode: 'allow' }), null);
assert.deepEqual(normalizeCountryBan(undefined), { defaultMode: 'europe', sites: {} });

// Mappa nginx generata
const conf = nginxCountryConf(cfg);
assert.match(conf, /geo \$realip_remote_addr \$antibot_cf_peer/);
assert.match(conf, /googlebot/);
assert.match(conf, /facebookexternalhit/);
assert.match(conf, /automobile\\\.casa:\(CH\|IT\|US\)/);
assert.match(conf, /subitolavoro\\\.top:\(CN\|RU\)/);
assert.match(conf, /visite\\\.tiktol\\\.casa:" 0/);
assert.ok(conf.includes(EUROPE_COUNTRIES.join('|')));
assert.match(conf, /"~ \^1:" 1;|"~\^1:" 1;/);
console.log('country-ban test ok');
