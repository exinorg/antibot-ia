// antibot-ia — licenza firmata/cifrata + firewall community opt-in.
// Licenza: envelope firmato Ed25519 dall'emittente; payload cifrato
// X25519+HKDF+AES-256-GCM verso la chiave pubblica dell'installazione.
// Senza licenza valida restano attive le protezioni base; si spengono solo
// community/firewall (mai siti irraggiungibili per un file mancante).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';

export const LICENSE_FILE = process.env.ANTIBOT_LICENSE_FILE || '/home/debian/protezione/data/antibot-license.json';
export const INSTALL_KEY_FILE = process.env.ANTIBOT_INSTALL_KEY || '/home/debian/protezione/data/antibot-install-key.pem';
export const COMMUNITY_STORE = process.env.ANTIBOT_COMMUNITY_STORE || '/home/debian/protezione/data/community-reports.json';
const RETENTION_MS = 30 * 24 * 3600_000;
const b64 = (buf) => Buffer.from(buf).toString('base64url');
const unb64 = (s) => Buffer.from(String(s || ''), 'base64url');
const canonical = (o) => JSON.stringify(o, Object.keys(o).sort());

export function ensureInstallKey(file = INSTALL_KEY_FILE) {
  try {
    const priv = crypto.createPrivateKey(fs.readFileSync(file, 'utf8'));
    const pub = crypto.createPublicKey(priv);
    return { priv, pub, fingerprint: fingerprint(pub) };
  } catch {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('x25519');
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    fs.chmodSync(file, 0o600);
    return { priv: privateKey, pub: publicKey, fingerprint: fingerprint(publicKey) };
  }
}
export function fingerprint(pub) {
  return crypto.createHash('sha256').update(pub.export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 32);
}

// Emissione (solo lato emittente: la chiave privata Ed25519 non va mai nel repo).
export function issueLicense({ issuerPrivateKey, installPublicKey, domains, features = ['community', 'firewall'], days = 365, installId }) {
  const payload = {
    v: 1, installId: String(installId || crypto.randomUUID()),
    fingerprint: fingerprint(installPublicKey),
    domains: [...new Set((domains || []).map((d) => String(d).toLowerCase()))].slice(0, 50),
    features, issuedAt: Date.now(), expiresAt: Date.now() + days * 24 * 3600_000,
  };
  const eph = crypto.generateKeyPairSync('x25519');
  const secret = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: installPublicKey });
  const key = crypto.hkdfSync('sha256', secret, Buffer.from(payload.fingerprint), Buffer.from('antibot-license-v1'), 32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(payload), 'utf8'), cipher.final()]);
  const envelope = {
    v: 1, alg: 'Ed25519+X25519-AES256GCM',
    epk: b64(eph.publicKey.export({ type: 'spki', format: 'der' })),
    iv: b64(iv), tag: b64(cipher.getAuthTag()), data: b64(data),
  };
  envelope.sig = b64(crypto.sign(null, Buffer.from(canonical(envelope)), issuerPrivateKey));
  return envelope;
}

export function verifyLicense({ issuerPublicKey, licenseFile = LICENSE_FILE, installKeyFile = INSTALL_KEY_FILE, domain, now = Date.now() } = {}) {
  try {
    if (!issuerPublicKey) return { ok: false, reason: 'issuer-key-missing', features: [] };
    const env = JSON.parse(fs.readFileSync(licenseFile, 'utf8'));
    const { sig, ...unsigned } = env;
    const issuerPub = typeof issuerPublicKey === 'string' ? crypto.createPublicKey(issuerPublicKey) : issuerPublicKey;
    if (!crypto.verify(null, Buffer.from(canonical(unsigned)), issuerPub, unb64(sig))) {
      return { ok: false, reason: 'bad-signature', features: [] };
    }
    const install = ensureInstallKey(installKeyFile);
    const epk = crypto.createPublicKey({ key: unb64(env.epk), format: 'der', type: 'spki' });
    const secret = crypto.diffieHellman({ privateKey: install.priv, publicKey: epk });
    const key = crypto.hkdfSync('sha256', secret, Buffer.from(install.fingerprint), Buffer.from('antibot-license-v1'), 32);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, unb64(env.iv));
    decipher.setAuthTag(unb64(env.tag));
    const payload = JSON.parse(Buffer.concat([decipher.update(unb64(env.data)), decipher.final()]).toString('utf8'));
    if ((() => { try { return (JSON.parse(fs.readFileSync(process.env.ANTIBOT_REVOKED_STORE || '/home/debian/protezione/data/antibot-revoked.json','utf8')).revoked||[]).includes(payload.installId); } catch { return false; } })()) return { ok: false, reason: 'revoked', features: [], installId: payload.installId };
    if (payload.fingerprint !== install.fingerprint) return { ok: false, reason: 'install-mismatch', features: [] };
    if (payload.expiresAt <= now) return { ok: false, reason: 'expired', features: [], expiresAt: payload.expiresAt };
    if (domain && payload.domains.length && !payload.domains.includes(String(domain).toLowerCase())) {
      return { ok: false, reason: 'domain-mismatch', features: [] };
    }
    return { ok: true, reason: 'valid', features: payload.features || [], domains: payload.domains,
      installId: payload.installId, expiresAt: payload.expiresAt, fingerprint: install.fingerprint };
  } catch (e) {
    return { ok: false, reason: e?.code === 'ENOENT' ? 'license-missing' : 'license-invalid', features: [] };
  }
}

// --- Community: segnalazioni opt-in, minimizzate, retention 30 giorni ---
export const maskIp = (ip) => {
  const s = String(ip || '');
  if (net.isIP(s) === 4) return s.split('.').slice(0, 3).join('.') + '.x';
  if (net.isIP(s) === 6) return s.split(':').slice(0, 3).join(':') + ':…';
  return '—';
};
const TYPES = new Set(['wordpress', 'env-git', 'php-scanner', '404-scanner', 'ai-crawler', 'rate-abuse', 'altro']);
function readStore(file = COMMUNITY_STORE) {
  try { const d = JSON.parse(fs.readFileSync(file, 'utf8')); return Array.isArray(d?.reports) ? d.reports : []; }
  catch { return []; }
}
function writeStore(reports, file = COMMUNITY_STORE) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify({ reports }, null, 1), { mode: 0o600 });
  fs.renameSync(tmp, file); fs.chmodSync(file, 0o600);
}
// Solo se opt-in attivo e licenza valida: IP (necessario al firewall), tipo,
// categoria path senza query, sito, conteggio. Niente UA, cookie o contenuti.
export function reportAttack({ ip, type, pathCategory, site, count = 1 }, { optIn, license, storeFile = COMMUNITY_STORE, now = Date.now() } = {}) {
  if (!optIn || !license?.ok || !license.features.includes('community')) return null;
  if (!net.isIP(String(ip || ''))) return null;
  const cleanType = TYPES.has(type) ? type : 'altro';
  const cleanPath = String(pathCategory || '/').split('?')[0].slice(0, 80);
  let reports = readStore(storeFile).filter((r) => r.lastSeen > now - RETENTION_MS);
  let r = reports.find((x) => x.ip === ip && x.type === cleanType && x.status === 'pending');
  if (r) { r.count += Math.max(1, Number(count) || 1); r.lastSeen = now; }
  else {
    r = { id: crypto.randomUUID(), ip: String(ip), type: cleanType, pathCategory: cleanPath,
      site: String(site || '').slice(0, 60), count: Math.max(1, Number(count) || 1),
      firstSeen: now, lastSeen: now, status: 'pending' };
    reports.push(r);
  }
  writeStore(reports.slice(-2000), storeFile);
  return publicReport(r);
}
export const publicReport = (r) => ({ id: r.id, ip: maskIp(r.ip), type: r.type,
  pathCategory: r.pathCategory, site: r.site, count: r.count,
  firstSeen: r.firstSeen, lastSeen: r.lastSeen, status: r.status });
export function listReports(storeFile = COMMUNITY_STORE, now = Date.now()) {
  return readStore(storeFile).filter((r) => r.lastSeen > now - RETENTION_MS)
    .sort((a, b) => b.lastSeen - a.lastSeen).map(publicReport);
}
// Attivazione firewall: solo su approvazione manuale (o auto se l'utente lo
// accende in pannello). addBlock/removeBlock arrivano da shared-blocks.mjs.
export function activateReport(id, { addBlock, storeFile = COMMUNITY_STORE, ttlMs = 24 * 3600_000 } = {}) {
  const reports = readStore(storeFile);
  const r = reports.find((x) => x.id === id);
  if (!r) return null;
  const entry = addBlock({ ip: r.ip, site: 'community', reason: `community:${r.type}`, ttlMs });
  r.status = entry ? 'active' : 'rejected';
  r.activatedAt = Date.now();
  writeStore(reports, storeFile);
  return { report: publicReport(r), blocked: Boolean(entry) };
}
export function rejectReport(id, storeFile = COMMUNITY_STORE) {
  const reports = readStore(storeFile);
  const r = reports.find((x) => x.id === id);
  if (!r) return null;
  r.status = 'rejected'; writeStore(reports, storeFile);
  return publicReport(r);
}
export function manualUnblock(ip, { removeBlock } = {}) {
  return removeBlock(ip);
}

// --- Registro installazioni (sezione Licenze del pannello) ---
export const INSTALLATIONS_STORE = process.env.ANTIBOT_INSTALLATIONS_STORE || '/home/debian/protezione/data/antibot-installations.json';
export const REVOKED_STORE = process.env.ANTIBOT_REVOKED_STORE || '/home/debian/protezione/data/antibot-revoked.json';
function readJson(file, fallback) { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; } }
function writeJson(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 1), { mode: 0o600 });
  fs.renameSync(tmp, file); fs.chmodSync(file, 0o600);
}
export const revokedIds = (file = REVOKED_STORE) => new Set(readJson(file, { revoked: [] }).revoked || []);
// Check-in installazione: solo metadati tecnici, niente contenuti/visitatori.
export function checkIn({ installId, domains, version, attacks = 0, licenseOk = false },
  { storeFile = INSTALLATIONS_STORE, revokedFile = REVOKED_STORE, now = Date.now() } = {}) {
  const id = String(installId || '').slice(0, 80);
  if (!id) return null;
  const data = readJson(storeFile, { installations: [] });
  let inst = data.installations.find((i) => i.installId === id);
  const cleanDomains = [...new Set((domains || []).map((d) => String(d).toLowerCase()).filter((d) => /^[a-z0-9.-]+$/.test(d)))].slice(0, 50);
  if (!inst) { inst = { installId: id, firstSeen: now, attacks: 0 }; data.installations.push(inst); }
  inst.domains = cleanDomains; inst.version = String(version || '').slice(0, 30);
  inst.attacks = Math.max(inst.attacks || 0, Number(attacks) || 0);
  inst.lastCheck = now; inst.licenseOk = Boolean(licenseOk);
  inst.status = revokedIds(revokedFile).has(id) ? 'revoked' : (licenseOk ? 'active' : 'invalid');
  writeJson(data, storeFile);
  return inst;
}
export function listInstallations(storeFile = INSTALLATIONS_STORE, revokedFile = REVOKED_STORE) {
  const revoked = revokedIds(revokedFile);
  return (readJson(storeFile, { installations: [] }).installations || [])
    .map((i) => ({ ...i, status: revoked.has(i.installId) ? 'revoked' : i.status }))
    .sort((a, b) => (b.lastCheck || 0) - (a.lastCheck || 0));
}
export function revokeInstall(installId, revokedFile = REVOKED_STORE) {
  const revoked = revokedIds(revokedFile); revoked.add(String(installId));
  writeJson({ revoked: [...revoked] }, revokedFile);
  return true;
}
export function unrevokeInstall(installId, revokedFile = REVOKED_STORE) {
  const revoked = revokedIds(revokedFile); const had = revoked.delete(String(installId));
  writeJson({ revoked: [...revoked] }, revokedFile);
  return had;
}
export function unblockReport(id, { removeBlock, storeFile = COMMUNITY_STORE } = {}) {
  const reports = readStore(storeFile);
  const r = reports.find((x) => x.id === id);
  if (!r) return null;
  const removed = removeBlock(r.ip);
  r.status = 'pending'; delete r.activatedAt;
  writeStore(reports, storeFile);
  return { report: publicReport(r), removed };
}
