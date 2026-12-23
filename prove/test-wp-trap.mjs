import assert from 'node:assert';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { isTrapPath, normalizeTrapPath, noWordpressEnabled, TRAP_TTL_MS, validateCustomTrapPath, normalizeCustomTrapPaths, isCustomTrapPath } = require('../node/wp-trap.js');

for (const p of [
  '/wp-admin/install.php', '/wp-login.php', '/.git/config', '/.env',
  '//wp-includes/wlwmanifest.xml',
  '/blog/wp-includes/wlwmanifest.xml',
  '/web/wp-includes/wlwmanifest.xml',
  '/wordpress/wp-includes/wlwmanifest.xml',
  '/website/wp-includes/wlwmanifest.xml',
  '/xmlrpc.php', '/phpinfo.php', '/adminer.php', '//phpinfo.php', '//xmlrpc.php', '/blog/xmlrpc.php',
  '/wp-content/plugins/my-calendar/readme.txt', '/.env.production',
  '///wp-admin///install.php', '/%77p-admin/install.php', '/%2eenv',
  '/%252eenv', '\\wp-admin\\install.php', '/WP-ADMIN/INSTALL.PHP',
]) assert.equal(isTrapPath(p), true, `trappola attesa: ${p}`);

for (const p of [
  '/favicon.ico', '/favicon.png', '/', '/robots.txt', '/sitemap.xml',
  '/guide/wp-admin-guida', '/api/config/', '/ambiente', '/git',
  '/images/auto.jpg', '/uploads/documento.pdf', '/cache',
]) assert.equal(isTrapPath(p), false, `non trappola attesa: ${p}`);

assert.equal(normalizeTrapPath('//wp-includes/wlwmanifest.xml'), '/wp-includes/wlwmanifest.xml');
assert.equal(TRAP_TTL_MS, 24 * 3600_000);

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wp-trap-'));
const settings = path.join(dir, 'antibot-settings.json');
assert.equal(noWordpressEnabled(settings), true); // default attiva
fs.writeFileSync(settings, JSON.stringify({ noWordpress: false }));
assert.equal(noWordpressEnabled(settings), false);
fs.writeFileSync(settings, JSON.stringify({ noWordpress: true }));
assert.equal(noWordpressEnabled(settings), true);

console.log('test-wp-trap ok');

assert.equal(validateCustomTrapPath('admin.php'), '/admin.php');
assert.equal(validateCustomTrapPath('https://evil.example/admin.php'), null);
assert.equal(validateCustomTrapPath('/favicon.ico'), null);
assert.deepEqual(normalizeCustomTrapPaths(['admin.php', '/admin.php']), ['/admin.php']);
assert.equal(isCustomTrapPath('/ADMIN.PHP', ['/admin.php']), true);
