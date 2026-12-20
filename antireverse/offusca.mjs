#!/usr/bin/env node
// antibot-ia · anti reverse engineering
// Copia la cartella pubblica di un sito in una nuova cartella pronta da servire:
// - i file .js vengono offuscati (javascript-obfuscator, MIT), senza source map;
// - dai file .html e .css vengono tolti i commenti;
// - source map, sorgenti e file di sviluppo NON vengono copiati.
// Rende molto più difficile leggere e copiare il codice del sito: non lo rende impossibile.
//
// Uso:  node offusca.mjs <cartella-sorgente> <cartella-uscita> [--dominio example.com]
//   --dominio  il codice offuscato funziona solo su quel dominio (e sui suoi sottodomini)
import fs from 'node:fs';
import path from 'node:path';
import JavaScriptObfuscator from 'javascript-obfuscator';

const args = process.argv.slice(2);
const i = args.indexOf('--dominio');
const dominio = i >= 0 ? args.splice(i, 2)[1] : '';
const [src, out] = args;
if (!src || !out) { console.error('uso: node offusca.mjs <sorgente> <uscita> [--dominio example.com]'); process.exit(1); }
if (path.resolve(src) === path.resolve(out)) { console.error('la cartella di uscita deve essere diversa dalla sorgente'); process.exit(1); }

// file che non devono mai finire online
const SALTA = /(\.map|\.ts|\.tsx|\.scss|\.sass|\.less|\.bak|\.old|\.orig|\.swp|~)$|(^|\/)(\.git|\.env[^/]*|node_modules|\.DS_Store|package(-lock)?\.json|(webpack|vite|rollup)\.config\.[cm]?js|tsconfig\.json)(\/|$)/;

const OPZIONI = {
  compact: true,
  identifierNamesGenerator: 'hexadecimal',
  renameGlobals: false,           // i nomi usati da altri file e dall'HTML restano uguali
  stringArray: true,
  stringArrayEncoding: ['base64'],
  stringArrayThreshold: 0.75,
  splitStrings: true,
  splitStringsChunkLength: 8,
  controlFlowFlattening: true,
  controlFlowFlatteningThreshold: 0.4,
  deadCodeInjection: true,
  deadCodeInjectionThreshold: 0.1,
  selfDefending: true,            // se qualcuno lo riformatta per leggerlo, smette di funzionare
  sourceMap: false,
  ...(dominio ? { domainLock: [dominio, '.' + dominio] } : {}),
};

const togliCommentiHtml = (t) => t.replace(/<!--(?!\[if)[\s\S]*?-->/g, '');
const togliCommentiCss = (t) => t.replace(/\/\*[\s\S]*?\*\//g, '');

let conta = { js: 0, altri: 0, saltati: 0, uguali: 0 };
function copia(da, a, rel = '') {
  for (const voce of fs.readdirSync(da, { withFileTypes: true })) {
    const r = rel ? `${rel}/${voce.name}` : voce.name;
    if (SALTA.test(r)) { conta.saltati++; continue; }
    const s = path.join(da, voce.name), d = path.join(a, voce.name);
    if (voce.isDirectory()) { fs.mkdirSync(d, { recursive: true }); copia(s, d, r); continue; }
    if (!voce.isFile()) continue;
    // mai due volte lo stesso lavoro: se l'uscita è più nuova della sorgente la lascio
    if (fs.existsSync(d) && fs.statSync(d).mtimeMs >= fs.statSync(s).mtimeMs) { conta.uguali++; continue; }
    const ext = path.extname(voce.name).toLowerCase();
    if (ext === '.js' || ext === '.mjs') {
      const codice = fs.readFileSync(s, 'utf8').replace(/\/\/# sourceMappingURL=.*$/gm, '');
      fs.writeFileSync(d, JavaScriptObfuscator.obfuscate(codice, OPZIONI).getObfuscatedCode());
      conta.js++;
    } else if (ext === '.html' || ext === '.htm') { fs.writeFileSync(d, togliCommentiHtml(fs.readFileSync(s, 'utf8'))); conta.altri++; }
    else if (ext === '.css') { fs.writeFileSync(d, togliCommentiCss(fs.readFileSync(s, 'utf8')).replace(/\/\*# sourceMappingURL=.*?\*\//g, '')); conta.altri++; }
    else { fs.copyFileSync(s, d); conta.altri++; }
  }
}

fs.mkdirSync(out, { recursive: true });
copia(src, out);
console.log(`offuscati ${conta.js} file js · copiati ${conta.altri} · saltati ${conta.saltati} (sorgenti e file di sviluppo) · già pronti ${conta.uguali}`);
