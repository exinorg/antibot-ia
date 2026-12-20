import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { canonicalPath, clientIp, createGuard, fakeBrowser, suspiciousOverride } from '../node/guard.js';

const browserHeaders = {
  'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  accept: 'text/html,application/xhtml+xml',
  'accept-language': 'it-IT,it;q=0.9',
  'accept-encoding': 'gzip, br',
  'sec-fetch-mode': 'navigate',
  'sec-fetch-site': 'none',
  'sec-fetch-dest': 'document',
  'sec-ch-ua': '"Chromium";v="131", "Google Chrome";v="131"',
  'sec-ch-ua-mobile': '?0',
};

function mockRes() {
  const listeners = {};
  return {
    statusCode: 200,
    headers: {},
    body: '',
    setHeader(name, value) { this.headers[name.toLowerCase()] = value; },
    end(body = '') { this.body = String(body); },
    once(name, fn) { listeners[name] = fn; },
    finish() { listeners.finish?.(); },
  };
}

async function call(guard, { ip, url = '/', method = 'GET', headers = {}, status = 200 }) {
  const req = {
    url,
    method,
    headers: { ...browserHeaders, 'x-forwarded-for': ip, ...headers },
    socket: { remoteAddress: '198.51.100.250' },
  };
  const res = mockRes();
  let passed = false;
  await guard.middleware(req, res, () => { passed = true; res.statusCode = status; });
  res.finish();
  return { passed, res };
}

function guard(options = {}) {
  return createGuard({
    dataDir: fs.mkdtempSync(path.join(os.tmpdir(), 'antibot-ia-test-')),
    refreshLists: false,
    ...options,
  });
}

test('canonicalPath neutralizza codifiche e segmenti di bypass', () => {
  assert.equal(canonicalPath('/%252eenv'), '/.env');
  assert.equal(canonicalPath('//wp-admin//'), '/wp-admin');
  assert.equal(canonicalPath('/a/../.env'), '/.env');
  assert.equal(canonicalPath('/x\\..\\.git\\config'), '/.git/config');
  assert.equal(canonicalPath('/login;jsessionid=abc?next=/'), '/login');
});

test('clientIp ignora header inoltrati se trustProxy è false', () => {
  const req = {
    headers: { 'x-forwarded-for': '203.0.113.9', 'cf-connecting-ip': '203.0.113.10' },
    socket: { remoteAddress: '198.51.100.7' },
  };
  assert.equal(clientIp(req, false), '198.51.100.7');
  assert.equal(clientIp(req, true), '203.0.113.10');
});

test('fingerprint incoerente viene riconosciuto', () => {
  assert.equal(fakeBrowser({ headers: browserHeaders }), false);
  assert.equal(fakeBrowser({
    headers: {
      ...browserHeaders,
      'sec-fetch-mode': 'inventato',
      'sec-ch-ua': '"Chromium";v="120"',
      'sec-ch-ua-mobile': '?1',
    },
  }), true);
});

test('override verso trappola o area interna è sospetto', () => {
  assert.equal(suspiciousOverride({ headers: { 'x-original-url': '/admin' } }, '/'), true);
  assert.equal(suspiciousOverride({ headers: { 'x-rewrite-url': '/.env' } }, '/'), true);
  assert.equal(suspiciousOverride({ headers: { 'x-original-url': '/' } }, '/'), false);
});

test('middleware blocca trappole codificate, scanner nuovi e TRACE', async () => {
  const g = guard();
  assert.equal((await call(g, { ip: '198.51.100.11', url: '/%252eenv' })).res.statusCode, 403);
  assert.equal((await call(g, { ip: '198.51.100.12', url: '/x/.git/config' })).res.statusCode, 403);
  assert.equal((await call(g, {
    ip: '198.51.100.13',
    headers: { 'user-agent': 'ffuf/2.1.0' },
  })).res.statusCode, 403);
  assert.equal((await call(g, { ip: '198.51.100.14', method: 'TRACE' })).res.statusCode, 405);
});

test('limiti scorrevoli API, sensibili, navigazione e 404', async () => {
  const g = guard({ apiPerHour: 2, sensitivePerMinute: 2, scanNavMax: 2, scan404Max: 2 });
  const apiIp = '198.51.100.21';
  assert.equal((await call(g, { ip: apiIp, url: '/api/a' })).passed, true);
  assert.equal((await call(g, { ip: apiIp, url: '/api/b' })).passed, true);
  assert.equal((await call(g, { ip: apiIp, url: '/api/c' })).res.statusCode, 429);

  const sensitiveIp = '198.51.100.22';
  assert.equal((await call(g, { ip: sensitiveIp, url: '/login', method: 'POST' })).passed, true);
  assert.equal((await call(g, { ip: sensitiveIp, url: '/login', method: 'POST' })).passed, true);
  assert.equal((await call(g, { ip: sensitiveIp, url: '/login', method: 'POST' })).res.statusCode, 429);

  const navIp = '198.51.100.23';
  assert.equal((await call(g, { ip: navIp, url: '/a' })).passed, true);
  assert.equal((await call(g, { ip: navIp, url: '/b' })).passed, true);
  assert.equal((await call(g, { ip: navIp, url: '/c' })).res.statusCode, 429);

  const notFoundGuard = guard({ scanNavMax: 100, scan404Max: 2 });
  const notFoundIp = '198.51.100.24';
  for (const url of ['/manca-1', '/manca-2', '/manca-3']) {
    assert.equal((await call(notFoundGuard, { ip: notFoundIp, url, status: 404 })).passed, true);
  }
  assert.equal((await call(notFoundGuard, { ip: notFoundIp, url: '/' })).res.statusCode, 403);
});

// ---- prove aggiunte con l'unione del rafforzamento e delle difese facoltative ----------------
import { HONEYPOT } from '../node/guard.js';

const trappola = (p) => HONEYPOT.test(canonicalPath(p));

test('trappole: i percorsi degli scanner sì, i file veri di un sito no', () => {
  for (const p of ['/.env', '/x/.env.local', '/.git/config', '/wp-login.php', '/blog/wp-login.php',
    '/wp-includes/wlwmanifest.xml', '/site/wp-includes/wlwmanifest.xml', '/wp-json/wp/v2/users',
    '/wp-content/plugins/x/readme.txt', '/wp-cron.php', '/backup.zip', '/site.zip', '/www.tar.gz',
    '/db.sql.gz', '/dump.sql', '/index.php.bak', '/phpmyadmin/', '/actuator/env', '/config.php']) {
    assert.equal(trappola(p), true, 'deve essere una trappola: ' + p);
  }
  for (const p of ['/', '/robots.txt', '/sitemap.xml', '/sitemap.xml.gz', '/sitemaps/sitemap-1.xml.gz',
    '/sitemap_index.xml.gz', '/wp-content/uploads/2019/foto.jpg', '/.well-known/security.txt',
    '/.github/workflows/prova.yml', '/environment', '/blog/2024/backup-dei-dati']) {
    assert.equal(trappola(p), false, 'NON deve essere una trappola: ' + p);
  }
});

test('canonicalPath: una sequenza % rovinata non nasconde il resto del percorso', () => {
  assert.equal(canonicalPath('/%2eenv/%ff'), '/.env/%ff');
  assert.equal(trappola('/%2eenv/%ff'), true);
  assert.equal(trappola('/x%ff/%2egit/config'), true);
});

test('tablet Android con Chrome (sec-ch-ua-mobile ?0) non prende punti da telefono finto', () => {
  const quasi = { accept: '*/*', 'sec-fetch-dest': 'inventato', 'sec-ch-ua': '"Chromium";v="120"', 'sec-ch-ua-mobile': '?0' };
  const tablet = 'Mozilla/5.0 (Linux; Android 13; SM-X700) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
  const telefono = 'Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36';
  assert.equal(fakeBrowser({ headers: { ...browserHeaders, ...quasi, 'user-agent': tablet } }), false);
  assert.equal(fakeBrowser({ headers: { ...browserHeaders, ...quasi, 'user-agent': telefono } }), true);
  // tablet con intestazioni del tutto normali: nessun sospetto
  assert.equal(fakeBrowser({ headers: { ...browserHeaders, 'sec-ch-ua-mobile': '?0', 'user-agent': tablet } }), false);
  // un valore vero di sec-fetch-dest (pagina in un frame) non conta come inventato: qui farebbe la differenza
  const alLimite = { ...browserHeaders, accept: '*/*' }; delete alLimite['accept-encoding'];
  assert.equal(fakeBrowser({ headers: { ...alLimite, 'sec-fetch-dest': 'frame' } }), false);
  assert.equal(fakeBrowser({ headers: { ...alLimite, 'sec-fetch-dest': 'inventato' } }), true);
});

test('alwaysOpen: la voce semplice apre solo quel percorso, quella con la barra finale tutto il ramo', async () => {
  const g = guard({ alwaysOpen: ['/contatti', '/pannello/'] });
  const curl = { 'user-agent': 'curl/8.5.0' };
  assert.equal((await call(g, { ip: '198.51.100.31', url: '/contatti', headers: curl })).passed, true);
  assert.equal((await call(g, { ip: '198.51.100.32', url: '/contatti/altro', headers: curl })).res.statusCode, 403);
  assert.equal((await call(g, { ip: '198.51.100.33', url: '/pannello/utenti/1', headers: curl })).passed, true);
  assert.equal((await call(g, { ip: '198.51.100.34', url: '/pannello', headers: curl })).passed, true);
  assert.equal((await call(g, { ip: '198.51.100.35', url: '/pannellone', headers: curl })).res.statusCode, 403);
});

test('anti reverse engineering: source map e sorgenti 404, segmenti video .ts serviti, backup in trappola', async () => {
  const g = guard();
  const mappa = await call(g, { ip: '198.51.100.41', url: '/app.js.map' });
  assert.equal(mappa.res.statusCode, 404); assert.equal(mappa.passed, false);
  assert.equal((await call(g, { ip: '198.51.100.41', url: '/src/App.tsx' })).res.statusCode, 404);
  assert.equal((await call(g, { ip: '198.51.100.41', url: '/package.json' })).res.statusCode, 404);
  assert.equal((await call(g, { ip: '198.51.100.41', url: '/video/seg-001.ts' })).passed, true);   // HLS, e nessun blocco finora
  assert.equal((await call(g, { ip: '198.51.100.42', url: '/index.php.bak' })).res.statusCode, 403);
  const spento = guard({ antiReverse: false });
  assert.equal((await call(spento, { ip: '198.51.100.43', url: '/app.js.map' })).passed, true);
});

test('sfida invisibile: la pagina la riceve, file statici e API no, chi martella viene comunque fermato', async () => {
  const g = guard({ challenge: true, secret: 'segreto-di-prova', challengePow: 0, scanNavMax: 3 });
  const prima = await call(g, { ip: '198.51.100.51', url: '/' });
  assert.equal(prima.passed, false);
  assert.equal(prima.res.statusCode, 200);
  assert.equal(prima.res.headers['x-antibot-challenge'], '1');
  assert.equal((await call(g, { ip: '198.51.100.51', url: '/stile.css' })).passed, true);
  assert.equal((await call(g, { ip: '198.51.100.51', url: '/api/dati' })).passed, true);
  await call(g, { ip: '198.51.100.51', url: '/a' });
  await call(g, { ip: '198.51.100.51', url: '/b' });
  assert.equal((await call(g, { ip: '198.51.100.51', url: '/c' })).res.statusCode, 429);          // quarta pagina in un minuto
});

// Telegram: nessuna rete, si intercetta fetch
async function conFetchFinto(fn) {
  const vero = globalThis.fetch; const inviati = [];
  globalThis.fetch = (url, opt) => { inviati.push({ url: String(url), ...JSON.parse(opt.body) }); return Promise.resolve({ ok: true }); };
  try { await fn(inviati); } finally { globalThis.fetch = vero; }
}
const blocca = (g, n, da = 0) => Promise.all(Array.from({ length: n }, (_, i) =>
  call(g, { ip: `203.0.113.${da + i + 1}`, url: '/', headers: { 'user-agent': 'curl/8.5.0' } })));

test('Telegram solo ondate: tace sotto la soglia, un avviso alla soglia, poi silenzio', async () => {
  await conFetchFinto(async (inviati) => {
    const g = guard({ telegram: { token: 'GETTONE', chat: '42', spikeOnly: true, spike: 5, pauseMin: 15, name: 'Sito di prova' } });
    await blocca(g, 3);
    await call(g, { ip: '203.0.113.90', url: '/.env?chiave=<b>x</b>', headers: { 'user-agent': 'curl/8.5.0' } });
    assert.equal(inviati.length, 0);
    await blocca(g, 1, 10);
    assert.equal(inviati.length, 1);
    const m = inviati[0];
    assert.match(m.url, /\/botGETTONE\/sendMessage$/);
    assert.equal(m.chat_id, '42');
    assert.match(m.text, /Sito di prova — ondata di blocchi/);
    assert.match(m.text, /5 indirizzi bloccati negli ultimi 2 minuti/);
    assert.match(m.text, /• 4× programma automatico/);
    assert.match(m.text, /• 1× trappola\n/);
    assert.doesNotMatch(m.text, /\.env|<b>/);               // il percorso scelto da chi attacca non entra nel messaggio
    assert.match(m.text, /203\.0\.113\.x/);
    assert.doesNotMatch(m.text, /203\.0\.113\.\d/);          // IP mascherati
    await blocca(g, 30, 20);
    assert.equal(inviati.length, 1);                         // pausa: niente raffica di messaggi
  });
});

test('Telegram solo ondate: soglia scritta male vale 20, e un IP già bloccato non fa numero', async () => {
  await conFetchFinto(async (inviati) => {
    const g = guard({ telegram: { token: 'GETTONE', chat: '42', spikeOnly: true, spike: 'abc' } });
    await blocca(g, 19);
    for (let i = 0; i < 10; i++) await call(g, { ip: '203.0.113.1', url: '/', headers: { 'user-agent': 'curl/8.5.0' } });
    assert.equal(inviati.length, 0);
    await blocca(g, 1, 50);
    assert.equal(inviati.length, 1);
    assert.match(inviati[0].text, /antibot-ia — ondata di blocchi\n20 indirizzi/);
  });
});

test('Telegram normale: riassunto al primo blocco, poi mai più di un messaggio al minuto', async () => {
  await conFetchFinto(async (inviati) => {
    const g = guard({ telegram: { token: 'GETTONE', chat: '42' } });
    await blocca(g, 1);
    assert.equal(inviati.length, 1);
    assert.match(inviati[0].text, /antibot-ia — 1 blocchi/);
    await blocca(g, 60, 100);
    assert.equal(inviati.length, 1);
  });
});

test('Telegram spento se mancano token o chat', async () => {
  await conFetchFinto(async (inviati) => {
    const g = guard({ telegram: { token: '', chat: '42', spikeOnly: true, spike: 3 } });
    await blocca(g, 10);
    assert.equal(inviati.length, 0);
  });
});

test('Telegram solo ondate: un solo indirizzo che fa scattare più volte lo stesso blocco non è un\'ondata', async () => {
  await conFetchFinto(async (inviati) => {
    const g = guard({ scan404Max: 2, scanNavMax: 100, telegram: { token: 'GETTONE', chat: '42', spikeOnly: true, spike: 3 } });
    // sei richieste "in volo" dallo stesso IP: passano tutte, poi finiscono tutte con 404
    const inVolo = [];
    for (let i = 0; i < 6; i++) {
      const req = { url: '/manca-' + i, method: 'GET', headers: { ...browserHeaders, 'x-forwarded-for': '203.0.113.77' }, socket: { remoteAddress: '198.51.100.250' } };
      const res = mockRes();
      await g.middleware(req, res, () => { res.statusCode = 404; });
      inVolo.push(res);
    }
    for (const res of inVolo) res.finish();
    assert.equal(g.info().bans, 1);
    assert.equal(inviati.length, 0);
  });
});

// ---- liste pubbliche: gli ammessi passano prima, i nomi valgono come parola intera -------------
function guardConListePubbliche() {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'antibot-liste-'));
  fs.writeFileSync(path.join(dataDir, 'ai-bots.txt'), [
    'facebookexternalhit', 'facebookcatalog', 'WhatsApp', 'TelegramBot', 'Twitterbot',
    'LinkedInBot', 'Pinterest', 'Slackbot', 'Discordbot', 'SkypeUriPreview', 'Applebot',
    'Bravebot', 'DuckDuckBot', 'YandexBot', 'Applebot-Extended', 'FacebookBot', 'nbot',
    'GPTBot', '__chiave-interna',
  ].join('\n') + '\n');
  fs.writeFileSync(path.join(dataDir, 'bad-user-agents.txt'), 'oBot\nDisco\n__programma-interno\n');
  return guard({ dataDir });
}

test('liste pubbliche: anteprime e motori ammessi leggono le pagine, non le API', async () => {
  const g = guardConListePubbliche();
  const ammessi = [
    'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_11_1) AppleWebKit/601.2.4 (KHTML, like Gecko) Version/9.0.1 Safari/601.2.4 facebookexternalhit/1.1 Facebot Twitterbot/1.0',
    'facebookcatalog/1.0',
    'WhatsApp/2.23.20.0',
    'TelegramBot (like TwitterBot)',
    'Twitterbot/1.0',
    'LinkedInBot/1.0 (compatible; Mozilla/5.0; Jakarta Commons-HttpClient/3.1 +http://www.linkedin.com)',
    'Pinterest/0.2 (+https://www.pinterest.com/bot.html)',
    'Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)',
    'Discordbot/2.0; +https://discordapp.com',
    'SkypeUriPreview Preview/0.5',
    'Mozilla/5.0 (compatible; Applebot/0.1; +http://www.apple.com/go/applebot)',
    'Bravebot/1.0',
    'DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)',
    'Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)',
  ];
  for (const [i, ua] of ammessi.entries()) {
    const ip = `198.51.100.${100 + i}`;
    const pagina = await call(g, { ip, url: '/', headers: { 'user-agent': ua } });
    assert.equal(pagina.passed, true, 'deve passare sulla pagina: ' + ua);
    const api = await call(g, { ip, url: '/api/dati', headers: { 'user-agent': ua } });
    assert.equal(api.passed, false, 'non deve passare sulle API: ' + ua);
    assert.equal(api.res.statusCode, 403, 'API rifiutata con 403: ' + ua);
  }
});

test('liste pubbliche: bot IA e programmi restano bloccati, anche travestiti da anteprima', async () => {
  const g = guardConListePubbliche();
  const bloccati = [
    'Applebot-Extended/1.0',
    'FacebookBot/1.0',
    'meta-externalagent/1.1',
    'meta-externalfetcher/1.1',
    'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)',
    'Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)',
    'GPTBot/1.2 facebookexternalhit/1.1',
    'nbot/1.0',
    'oBot/1.0',
    'Disco/1.0',
  ];
  for (const [i, ua] of bloccati.entries()) {
    const esito = await call(g, { ip: `203.0.113.${100 + i}`, url: '/', headers: { 'user-agent': ua } });
    assert.equal(esito.passed, false, 'deve restare bloccato: ' + ua);
    assert.equal(esito.res.statusCode, 403, 'bloccato con 403: ' + ua);
  }
});

test('liste pubbliche: un nome dentro un altra parola non blocca e le chiavi __ si saltano', async () => {
  const g = guardConListePubbliche();
  const passano = [
    'MyLinkedInBotClone/1.0',       // contiene "nbot" solo come pezzo di parola
    'RobotDiscoParty/1.0',          // contiene "oBot" e "Disco" solo come pezzi di parola
    '__chiave-interna/1.0',
    '__programma-interno/1.0',
  ];
  for (const [i, ua] of passano.entries()) {
    const esito = await call(g, { ip: `192.0.2.${100 + i}`, url: '/', headers: { 'user-agent': ua } });
    assert.equal(esito.passed, true, 'non deve essere bloccato da un pezzo di parola: ' + ua);
  }
});
