#!/usr/bin/env node
/*
 * check-titelprijzen.js
 * Een prijs in de <title> of description van een commerciële pagina (homepage, diensten,
 * tarieven, senioren, plaatspagina's, NL en EN) moet een bedrag uit data/bedrijf.json
 * ("prijzen") zijn. In de tekst komen prijzen uit <span data-prijs>, maar title en
 * description worden niet automatisch gevuld: na een prijswijziging zou Google
 * anders nog de oude prijs tonen.
 *
 * Gebruik: node scripts/check-titelprijzen.js   (exit 1 bij een afwijking)
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const data = JSON.parse(fs.readFileSync(path.join(ROOT, 'data', 'bedrijf.json'), 'utf8'));
const toegestaan = new Set();
for (const p of Object.values(data.prijzen || {})) {
  if (!p || typeof p !== 'object') continue;
  for (const k of ['bedrag', 'partner']) if (typeof p[k] === 'number') toegestaan.add(p[k]);
  if (typeof p.bedrag === 'number' && typeof p.partner === 'number') toegestaan.add(p.partner - p.bedrag); // "met partner €30 extra"
}
// Box 3 werkt op no cure no pay met een maximum; dat bedrag staat bij de placeholders.
for (const k of ['FEE_BOX3_MIN', 'FEE_BOX3_MAX']) if (typeof (data.placeholders || {})[k] === 'number') toegestaan.add(data.placeholders[k]);
if (data.startkorting && typeof data.startkorting.bedrag === 'number') toegestaan.add(data.startkorting.bedrag);

const PLAATSEN = ['zaandam', 'zaandijk', 'koog-aan-de-zaan', 'wormerveer', 'krommenie', 'assendelft', 'westzaan', 'oostzaan', 'wormerland'];
const COMMERCIEEL = new RegExp('^(en/)?(index\\.html$|diensten/|services/|tarieven/|senioren/|(' + PLAATSEN.join('|') + ')/)');

const fouten = [];
let gecontroleerd = 0;
(function loop(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.name.startsWith('.') || ['node_modules', 'scripts', 'data', 'docs', 'reports', 'server-setup', 'app', 'seo-data'].includes(e.name)) continue;
    const vol = path.join(dir, e.name);
    if (e.isDirectory()) { loop(vol); continue; }
    if (e.name !== 'index.html') continue;
    const rel = path.relative(ROOT, vol).split(path.sep).join('/');
    if (!COMMERCIEEL.test(rel)) continue;
    const html = fs.readFileSync(vol, 'utf8');
    if (/http-equiv="refresh"/i.test(html)) continue;
    gecontroleerd++;
    const velden = [
      ['title', (html.match(/<title>([^<]*)<\/title>/) || [])[1]],
      ['description', (html.match(/<meta name="description" content="([^"]*)"/) || [])[1]],
    ];
    for (const [veld, tekst] of velden) {
      for (const m of (tekst || '').matchAll(/€\s?(\d{1,3}(?:[.,]\d{3})*)(?![\d,.]*\d)/g)) {
        const n = Number(m[1].replace(/[.,]/g, ''));
        if (!toegestaan.has(n)) fouten.push(`${rel}: ${veld} noemt €${m[1]}, dat staat niet in data/bedrijf.json (prijzen)`);
      }
    }
  }
})(ROOT);

console.log(gecontroleerd + ' commerciële pagina\'s gecontroleerd; toegestane bedragen: ' + [...toegestaan].sort((a, b) => a - b).map((x) => '€' + x).join(', '));
if (fouten.length) { fouten.forEach((f) => console.log('  ! ' + f)); process.exit(1); }
console.log('Geen afwijkende prijzen in titles of descriptions.');
