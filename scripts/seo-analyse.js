#!/usr/bin/env node
/*
 * seo-analyse.js — maakt van de laatste map in seo-data/ een leesbare analyse:
 * seo-data/nulmeting-<site>-<datum>.md
 *
 *   1. totalen (28 dagen tegen dezelfde 28 dagen vorig jaar, en 16 maanden)
 *   2. bijna pagina 1: zoekopdrachten op positie 5–20 met veel vertoningen
 *   3. veel vertoningen, lage CTR: kandidaten voor een betere title en description
 *   4. kannibalisatie: zoekopdrachten waarvoor meer eigen URL's verschijnen
 *   5. pagina's uit de sitemap zonder vertoningen, en de indexeringsstatus
 *   6. stijgers en dalers ten opzichte van vorig jaar
 *   7. GA4: landingspagina's, bronnen en welke conversie-events er zijn
 *   8. Core Web Vitals
 *
 * Alleen Node, geen pakketten. Gebruik: node scripts/seo-analyse.js [map]
 */
'use strict';
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const BASIS = path.join(ROOT, 'seo-data');
const mappen = fs.existsSync(BASIS) ? fs.readdirSync(BASIS).filter((d) => /^\d{4}-\d{2}-\d{2}$/.test(d)).sort() : [];
const MAP = path.join(BASIS, process.argv[2] || mappen[mappen.length - 1] || '');
if (!mappen.length || !fs.existsSync(MAP)) { console.error('Geen data. Draai eerst: node scripts/seo-data.js'); process.exit(1); }
const DATUM = path.basename(MAP);
const env = fs.existsSync(path.join(ROOT, '.env.seo')) ? fs.readFileSync(path.join(ROOT, '.env.seo'), 'utf8') : '';
const SITE = ((env.match(/^SITE_URL=(.*)$/m) || [])[1] || '').trim().replace(/\/$/, '');
const NAAM = SITE.replace(/^https?:\/\/(www\.)?/, '').replace(/\..*$/, '') || 'site';

/* ---------- csv ---------- */
function leesCsv(naam) {
  const f = path.join(MAP, naam);
  if (!fs.existsSync(f)) return null;
  const regels = fs.readFileSync(f, 'utf8').replace(/\n$/, '').split('\n');
  const splits = (l) => { const uit = []; let cel = '', q = false; for (let i = 0; i < l.length; i++) { const c = l[i];
    if (q) { if (c === '"' && l[i + 1] === '"') { cel += '"'; i++; } else if (c === '"') q = false; else cel += c; }
    else if (c === '"') q = true; else if (c === ',') { uit.push(cel); cel = ''; } else cel += c; } uit.push(cel); return uit; };
  const kop = splits(regels[0]);
  return regels.slice(1).filter(Boolean).map((l) => { const c = splits(l); const o = {}; kop.forEach((k, i) => { o[k] = /^-?\d+(\.\d+)?$/.test(c[i]) ? Number(c[i]) : c[i]; }); return o; });
}
const kort = (u) => (u || '').replace(SITE, '') || '/';
const pct = (x) => (x * 100).toFixed(1) + '%';
const tabel = (kop, rijen) => rijen.length ? '| ' + kop.join(' | ') + ' |\n|' + kop.map(() => ' --- ').join('|') + '|\n' + rijen.map((r) => '| ' + r.join(' | ') + ' |').join('\n') + '\n' : '_Geen._\n';
// Gemiddelde CTR per positie (ruwe vuistregel voor organische resultaten zonder extra's).
const verwacht = (pos) => pos < 1.5 ? 0.28 : pos < 2.5 ? 0.15 : pos < 3.5 ? 0.10 : pos < 5.5 ? 0.06 : pos < 10.5 ? 0.03 : pos < 20.5 ? 0.01 : 0.003;

let md = `# SEO-nulmeting ${SITE || NAAM}\n\nData opgehaald op ${DATUM} met \`node scripts/seo-data.js\`. Dit is de nulmeting: leg hem naast latere rapporten.\n\n`;
const perioden = fs.existsSync(path.join(MAP, 'gsc-perioden.json')) ? JSON.parse(fs.readFileSync(path.join(MAP, 'gsc-perioden.json'), 'utf8')) : {};

/* 1. totalen */
const som = (rijen) => rijen ? rijen.reduce((a, r) => ({ c: a.c + r.clicks, i: a.i + r.impressions, pw: a.pw + r.position * r.impressions }), { c: 0, i: 0, pw: 0 }) : null;
const p28 = leesCsv('gsc-28d-page'.concat('.csv')), p28v = leesCsv('gsc-28d-vorig-jaar-page.csv'), p16 = leesCsv('gsc-16m-page.csv');
md += '## 1. Totalen (Search Console, web)\n\n';
if (p28) {
  const r = [['Laatste 28 dagen', perioden['28d']], ['Zelfde 28 dagen vorig jaar', perioden['28d-vorig-jaar']], ['Laatste 16 maanden', perioden['16m']]]
    .map(([n, per], i) => { const s = som([p28, p28v, p16][i]); return s ? [n, (per || []).join(' t/m '), s.c, s.i, s.i ? pct(s.c / s.i) : '-', s.i ? (s.pw / s.i).toFixed(1) : '-'] : null; }).filter(Boolean);
  md += tabel(['Periode', 'Datums', 'Klikken', 'Vertoningen', 'CTR', 'Gem. positie'], r);
  md += '\nTotalen per pagina opgeteld; Search Console laat zeldzame zoekopdrachten weg, dus per zoekopdracht tel je iets minder terug.\n\n';
  const dev = leesCsv('gsc-28d-device.csv'), land = leesCsv('gsc-28d-country.csv');
  if (dev) md += '**Apparaat (28 dagen):** ' + dev.map((d) => `${d.device} ${d.clicks} klikken / ${d.impressions} vert.`).join(' · ') + '\n\n';
  if (land) md += '**Landen (28 dagen, top 5):** ' + land.sort((a, b) => b.impressions - a.impressions).slice(0, 5).map((d) => `${d.country} ${d.impressions}`).join(' · ') + '\n\n';
} else md += '_Geen Search Console-data in deze map._\n\n';

/* 2–4 en 6 op basis van zoekopdracht+pagina */
const qp16 = leesCsv('gsc-16m-query-page.csv') || [], qp28 = leesCsv('gsc-28d-query-page.csv') || [];
const q16 = leesCsv('gsc-16m-query.csv') || [];
md += '## 2. Bijna pagina 1: positie 5–20, veel vertoningen (16 maanden)\n\nHier staat de pagina al in beeld. Een betere title, een antwoord bovenaan of een extra kopje kan hem naar de top-5 brengen.\n\n';
md += tabel(['Zoekopdracht', 'Pagina', 'Pos', 'Vert.', 'Klik', 'CTR'], qp16.filter((r) => r.position >= 5 && r.position <= 20).sort((a, b) => b.impressions - a.impressions).slice(0, 40)
  .map((r) => [r.query, kort(r.page), r.position.toFixed(1), r.impressions, r.clicks, pct(r.ctr)]));

md += '\n## 3. Veel vertoningen, lage CTR (16 maanden, per pagina)\n\nDe CTR ligt onder de helft van wat bij die positie gebruikelijk is. Eerste kandidaten om title en meta description te herschrijven.\n\n';
md += tabel(['Pagina', 'Pos', 'Vert.', 'Klik', 'CTR', 'Gebruikelijk'], (p16 || []).filter((r) => r.impressions >= 100 && r.ctr < verwacht(r.position) / 2).sort((a, b) => b.impressions - a.impressions).slice(0, 30)
  .map((r) => [kort(r.page), r.position.toFixed(1), r.impressions, r.clicks, pct(r.ctr), pct(verwacht(r.position))]));

md += '\n## 4. Kannibalisatie (16 maanden)\n\nZoekopdrachten waarvoor twee of meer eigen pagina\'s elk minstens 15% van de vertoningen krijgen. Kies per zoekopdracht één pagina die het antwoord geeft en laat de andere daarnaar linken, of voeg samen.\n\n';
const perQ = {};
for (const r of qp16) (perQ[r.query] = perQ[r.query] || []).push(r);
const kan = Object.entries(perQ).map(([q, rs]) => { const tot = rs.reduce((a, r) => a + r.impressions, 0); return { q, tot, rs: rs.filter((r) => r.impressions >= 0.15 * tot && r.impressions >= 10).sort((a, b) => b.impressions - a.impressions) }; })
  .filter((x) => x.rs.length >= 2 && x.tot >= 30).sort((a, b) => b.tot - a.tot).slice(0, 30);
md += tabel(['Zoekopdracht', 'Vert.', 'Pagina\'s (vert. / pos)'], kan.map((x) => [x.q, x.tot, x.rs.map((r) => `${kort(r.page)} (${r.impressions} / ${r.position.toFixed(1)})`).join('<br>')]));

/* 5. sitemap zonder vertoningen + indexering */
md += '\n## 5. Indexering en pagina\'s zonder vertoningen\n\n';
const insp = leesCsv('inspectie.csv');
if (insp) {
  const metVert = new Set((p16 || []).filter((r) => r.impressions > 0).map((r) => r.page));
  const telling = {}; for (const r of insp) telling[r.coverage || r.fout || 'onbekend'] = (telling[r.coverage || r.fout || 'onbekend'] || 0) + 1;
  md += '**Status van de ' + insp.length + ' URL\'s in de sitemap:**\n\n' + tabel(['Status (Google)', 'Aantal'], Object.entries(telling).sort((a, b) => b[1] - a[1])) + '\n';
  const probleem = insp.filter((r) => r.verdict !== 'PASS' || (r.googleCanonical && r.userCanonical && r.googleCanonical !== r.userCanonical));
  md += '**Niet geïndexeerd of andere canonical gekozen:**\n\n' + tabel(['URL', 'Status', 'Laatste crawl', 'Canonical volgens Google'], probleem.map((r) => [kort(r.url), r.coverage || r.fout || '', (r.laatsteCrawl || '').slice(0, 10), r.googleCanonical && r.googleCanonical !== r.userCanonical ? kort(r.googleCanonical) : ''])) + '\n';
  md += '**In de sitemap, maar 16 maanden geen enkele vertoning:**\n\n' + tabel(['URL', 'Status'], insp.filter((r) => !metVert.has(r.url)).map((r) => [kort(r.url), r.coverage || ''])) + '\n';
} else md += '_Nog geen URL Inspection-data (node scripts/seo-data.js inspect)._\n\n';

/* 6. stijgers en dalers */
md += '## 6. Stijgers en dalers: laatste 28 dagen tegen dezelfde periode vorig jaar\n\n';
const q28 = leesCsv('gsc-28d-query.csv'), q28v = leesCsv('gsc-28d-vorig-jaar-query.csv');
function verschil(nu, toen, sleutel) {
  if (!nu || !toen) return [];
  const m = {}; for (const r of toen) m[r[sleutel]] = { t: r }; for (const r of nu) (m[r[sleutel]] = m[r[sleutel]] || {}).n = r;
  return Object.entries(m).map(([k, v]) => ({ k, klikNu: v.n ? v.n.clicks : 0, klikToen: v.t ? v.t.clicks : 0, vertNu: v.n ? v.n.impressions : 0, vertToen: v.t ? v.t.impressions : 0, posNu: v.n ? v.n.position : null, posToen: v.t ? v.t.position : null }));
}
for (const [titel, lijst, sleutel] of [['Pagina\'s', verschil(p28, p28v, 'page'), 'page'], ['Zoekopdrachten', verschil(q28, q28v, 'query'), 'query']]) {
  const rij = (x) => [sleutel === 'page' ? kort(x.k) : x.k, `${x.vertToen} → ${x.vertNu}`, `${x.klikToen} → ${x.klikNu}`, `${x.posToen ? x.posToen.toFixed(1) : '-'} → ${x.posNu ? x.posNu.toFixed(1) : '-'}`];
  md += `**${titel}: stijgers (vertoningen)**\n\n` + tabel([titel, 'Vert.', 'Klik', 'Pos'], lijst.sort((a, b) => (b.vertNu - b.vertToen) - (a.vertNu - a.vertToen)).slice(0, 12).map(rij)) + '\n';
  md += `**${titel}: dalers (vertoningen)**\n\n` + tabel([titel, 'Vert.', 'Klik', 'Pos'], lijst.sort((a, b) => (a.vertNu - a.vertToen) - (b.vertNu - b.vertToen)).slice(0, 12).filter((x) => x.vertNu < x.vertToen).map(rij)) + '\n';
}
md += 'Let bij een seizoenssite op het seizoen: vergelijk altijd met dezelfde weken vorig jaar, niet met de vorige maand.\n\n';

/* 7. GA4 */
md += '## 7. GA4: landingspagina\'s, bronnen en conversies (28 dagen)\n\n';
const ev = leesCsv('ga4-28d-events.csv'), lp = leesCsv('ga4-28d-landingspagina.csv'), bm = leesCsv('ga4-28d-bron-medium.csv');
if (ev) {
  md += tabel(['Event', 'Key event', 'Aantal'], ev.sort((a, b) => b.eventCount - a.eventCount).map((r) => [r.eventName, r.isKeyEvent, r.eventCount])) + '\n';
  const namen = ev.map((r) => r.eventName.toLowerCase()).join(' ');
  const mist = [['WhatsApp-klik', /whatsapp/], ['klik op telefoonnummer', /tel|bel|phone|call/], ['formulier verstuurd', /form|aanvraag|lead|generate_lead/]].filter(([, re]) => !re.test(namen)).map(([n]) => n);
  md += mist.length ? '**Niet gemeten in GA4:** ' + mist.join(', ') + '. Zie SEO.md voor hoe je ze toevoegt.\n\n' : '**Conversie-events zijn aanwezig.** Controleer dat ze als key event staan.\n\n';
  if (lp) md += '**Landingspagina\'s:**\n\n' + tabel(['Pagina', 'Sessies', 'Betrokken', 'Key events'], lp.sort((a, b) => b.sessions - a.sessions).slice(0, 20).map((r) => [r.landingPage, r.sessions, r.engagedSessions, r.keyEvents])) + '\n';
  if (bm) md += '**Bron / medium:**\n\n' + tabel(['Bron / medium', 'Sessies', 'Key events'], bm.sort((a, b) => b.sessions - a.sessions).slice(0, 12).map((r) => [r.sessionSourceMedium, r.sessions, r.keyEvents])) + '\n';
} else md += '_Geen GA4-data in deze map._\n\n';

/* 8. PSI */
md += '## 8. Core Web Vitals (PageSpeed Insights)\n\nVeldgegevens komen van echte Chrome-gebruikers (28 dagen); bij weinig verkeer heeft Google ze niet en staat er "geen veldgegevens". Grenzen voor goed: LCP ≤ 2.500 ms, INP ≤ 200 ms, CLS ≤ 0,10.\n\n';
const ps = leesCsv('psi.csv');
md += ps ? tabel(['Pagina', 'Apparaat', 'Labscore', 'Veld LCP', 'Veld INP', 'Veld CLS', 'Oordeel', 'Lab LCP', 'Lab CLS'], ps.map((r) => [kort(r.url), r.strategie, r.labScore, r.veld_LCP_ms, r.veld_INP_ms, r.veld_CLS_x100 === '' ? '' : (r.veld_CLS_x100 / 100).toFixed(2), r.fout || r.veld_oordeel, r.lab_LCP_ms, r.lab_CLS])) : '_Geen PageSpeed-data in deze map._\n';

const bestand = path.join(BASIS, `nulmeting-${NAAM}-${DATUM}.md`);
fs.writeFileSync(bestand, md, 'utf8');
console.log('OK  ' + path.relative(ROOT, bestand));
