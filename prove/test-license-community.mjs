import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { ensureInstallKey, issueLicense, verifyLicense, reportAttack, listReports, activateReport, rejectReport } from '../node/license-community.js';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'antibot-lic-'));
const installKey = path.join(dir, 'install.pem');
const licenseFile = path.join(dir, 'license.json');
const store = path.join(dir, 'community.json');
const issuer = crypto.generateKeyPairSync('ed25519');
const install = ensureInstallKey(installKey);
assert.equal(fs.statSync(installKey).mode & 0o777, 0o600);

const env = issueLicense({ issuerPrivateKey: issuer.privateKey, installPublicKey: install.pub,
  domains: ['automobile.casa', 'subitolavoro.top'], installId: 'test-1' });
fs.writeFileSync(licenseFile, JSON.stringify(env));
let v = verifyLicense({ issuerPublicKey: issuer.publicKey, licenseFile, installKeyFile: installKey, domain: 'automobile.casa' });
assert.equal(v.ok, true); assert.ok(v.features.includes('community'));
// manomissione -> firma non valida
const bad = { ...env, data: Buffer.from('x').toString('base64url') };
fs.writeFileSync(licenseFile, JSON.stringify(bad));
assert.equal(verifyLicense({ issuerPublicKey: issuer.publicKey, licenseFile, installKeyFile: installKey }).ok, false);
fs.writeFileSync(licenseFile, JSON.stringify(env));
// dominio fuori licenza
assert.equal(verifyLicense({ issuerPublicKey: issuer.publicKey, licenseFile, installKeyFile: installKey, domain: 'altro.it' }).reason, 'domain-mismatch');
// altra installazione -> payload non decifrabile/mismatch
assert.equal(verifyLicense({ issuerPublicKey: issuer.publicKey, licenseFile, installKeyFile: path.join(dir, 'other.pem') }).ok, false);
// file mancante -> fail-safe, niente eccezione
assert.equal(verifyLicense({ issuerPublicKey: issuer.publicKey, licenseFile: path.join(dir, 'nope.json'), installKeyFile: installKey }).reason, 'license-missing');

// community: senza opt-in niente; con opt-in IP mascherato in lista
assert.equal(reportAttack({ ip: '45.115.26.10', type: 'wordpress', pathCategory: '/wp-admin/install.php?x=1', site: 'subitolavoro.top' },
  { optIn: false, license: v, storeFile: store }), null);
const r = reportAttack({ ip: '45.115.26.10', type: 'wordpress', pathCategory: '/wp-admin/install.php?x=1', site: 'subitolavoro.top', count: 136 },
  { optIn: true, license: v, storeFile: store });
assert.equal(r.ip, '45.115.26.x'); assert.equal(r.pathCategory, '/wp-admin/install.php');
assert.equal(listReports(store).length, 1);
// attivazione firewall 24h + rifiuto
let blocked = null;
const act = activateReport(r.id, { storeFile: store, addBlock: (b) => { blocked = b; return b; } });
assert.equal(act.blocked, true); assert.equal(blocked.ttlMs, 24 * 3600_000);
const r2 = reportAttack({ ip: '34.82.54.9', type: 'env-git', pathCategory: '/.env', site: 'automobile.casa' },
  { optIn: true, license: v, storeFile: store });
assert.equal(rejectReport(r2.id, store).status, 'rejected');
console.log('license-community test OK');
import { checkIn, listInstallations, revokeInstall, unrevokeInstall } from '../node/license-community.js';
const instStore = path.join(dir, 'installations.json'); const revStore = path.join(dir, 'revoked.json');
checkIn({ installId: 'test-1', domains: ['automobile.casa'], version: '1', attacks: 5, licenseOk: true },
  { storeFile: instStore, revokedFile: revStore });
assert.equal(listInstallations(instStore, revStore)[0].status, 'active');
revokeInstall('test-1', revStore);
assert.equal(listInstallations(instStore, revStore)[0].status, 'revoked');
unrevokeInstall('test-1', revStore);
assert.equal(listInstallations(instStore, revStore)[0].status, 'active');
console.log('installations/revoke test OK');
