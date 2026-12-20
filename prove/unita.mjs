// Prove di unità delle funzioni interne di node/guard.js (niente rete, niente server).
//   node prove/unita.mjs
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createGuard, fakeBrowser } from '../node/guard.js';

let ok = 0;
const t = (nome, fn) => { try { fn(); ok++; console.log('ok   ' + nome); } catch (e) { console.log('NO   ' + nome + ' -> ' + e.message); process.exitCode = 1; } };

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'antibot-unita-'));
const g = createGuard({ dataDir: dir, enabled: false, challenge: true, secret: 'segreto-di-prova', challengePow: 2, challengeTtlH: 12, persist: true });
const x = g._test;
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0 Safari/537.36';

t('lasciapassare: firma valida accettata', () => assert.equal(x.okClear(x.issueClear(UA), UA), true));
t('lasciapassare: firma manomessa respinta', () => { const c = x.issueClear(UA); assert.equal(x.okClear(c.slice(0, -2) + 'ZZ', UA), false); });
t('lasciapassare: legato allo user-agent', () => assert.equal(x.okClear(x.issueClear(UA), UA + '-diverso'), false));
t('lasciapassare: scaduto respinto', () => assert.equal(x.okClear((Date.now() - 1000) + '.qualunque', UA), false));
t('lasciapassare: vuoto respinto', () => assert.equal(x.okClear('', UA), false));

t('sfida: firma del token verificata', () => { const c = x.makeChal(); assert.equal(x.verifyChallengeSig(c.c, c.s), true); assert.equal(x.verifyChallengeSig(c.c, 'falsa'), false); });
t('prova di lavoro (pow=2): un nonce valido è accettato', () => {
  const c = x.makeChal();
  let n = 0; while (!crypto.createHash('sha256').update(c.c + '.' + n).digest('hex').startsWith('00')) n++;
  assert.equal(x.powOk(c.c, n), true);
});

t('lista IA pubblica da JSON', () => { x.loadAiBots(JSON.stringify({ MegaCrawlerBot: {}, FooScraper: {} })); assert.equal(x.aiMatch('x MegaCrawlerBot/1'), true); assert.equal(x.aiMatch('FooScraper'), true); assert.equal(x.aiMatch('Mozilla normale'), false); });
t('lista IA pubblica da righe (commenti ignorati)', () => { x.loadAiBots('# nota\nBarBot\nBazSpider\n'); assert.equal(x.aiMatch('BarBot/2'), true); assert.equal(x.aiMatch('BazSpider'), true); });
t('lista IA: caratteri speciali non rompono la regex', () => { x.loadAiBots('A.B+C\n(evil)\n'); assert.equal(x.aiMatch('A.B+C'), true); assert.equal(x.aiMatch('AxBxC'), false); });

t('blocchi persistenti: salvati e ricaricati, scaduti scartati', () => {
  x.bans.clear();
  x.bans.set('203.0.113.5', Date.now() + 60000);
  x.bans.set('198.51.100.9', Date.now() - 1000); // già scaduto: non deve tornare
  x.saveBans();
  const g2 = createGuard({ dataDir: dir, enabled: false, persist: true });
  g2._test.loadBans();
  assert.equal(g2._test.bans.get('203.0.113.5') > Date.now(), true);
  assert.equal(g2._test.bans.has('198.51.100.9'), false);
});

t('IP mascherato per gli avvisi', () => { assert.equal(x.maskIp('203.0.113.5'), '203.0.113.x'); });
t('browser vero non è falso, programma senza intestazioni sì', () => {
  assert.equal(fakeBrowser({ headers: { 'user-agent': UA, 'accept-language': 'it', accept: 'text/html', 'sec-fetch-mode': 'navigate', 'accept-encoding': 'gzip', 'sec-ch-ua': '"Chromium";v="131"' } }), false);
  assert.equal(fakeBrowser({ headers: { 'user-agent': UA } }), true);
});

fs.rmSync(dir, { recursive: true, force: true });
console.log(`---- ${ok} prove ok`);
