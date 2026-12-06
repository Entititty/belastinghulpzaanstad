#!/usr/bin/env node
/*
 * seo-data.js — haalt SEO-data uit Google en bewaart die in seo-data/<datum>/.
 *
 * Alleen Node (18 of nieuwer), geen pakketten. Dezelfde code staat in de repo van
 * belastinghulpzaanstad.nl en functioneelbeheer247.nl; wat per site verschilt, staat
 * in .env.seo (zie .env.seo.voorbeeld). .env.seo en seo-data/ staan in .gitignore:
 * de repo is de webroot, en zoekwoorden en bezoekcijfers zijn bedrijfsinformatie.
 * Draai dit op je eigen computer, niet op de server.
 *
 * Wat het ophaalt:
 *   gsc      Search Console: laatste 28 dagen, dezelfde 28 dagen een jaar eerder, en de
 *            laatste 16 maanden; per zoekopdracht, per pagina, per zoekopdracht+pagina,
 *            per apparaat, per land en per dag.
 *   inspect  URL Inspection: indexeringsstatus van elke URL uit de sitemap. Het quotum is
 *            2.000 per dag per property; URL's die korter dan 7 dagen geleden zijn
 *            bekeken, worden overgeslagen, dus een volgende run gaat verder waar hij was.
 *   ga4      Analytics Data API: sessies per landingspagina en per bron/medium, en alle
 *            events met aantallen (zo zie je welke conversie-events er al zijn).
 *   psi      PageSpeed Insights: Core Web Vitals (veldgegevens) en de labscore, mobiel en
 *            desktop, voor de homepage en de 10 landingspagina's met de meeste klikken.
 *
 * Gebruik:
 *   node scripts/seo-data.js                 alles
 *   node scripts/seo-data.js gsc psi         alleen deze onderdelen
 *   node scripts/seo-data.js inspect --max 300
 * Daarna: node scripts/seo-analyse.js
 */
'use strict';
const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

const ROOT = path.resolve(__dirname, '..');
const VANDAAG = new Date().toISOString().slice(0, 10);
const UIT = path.join(ROOT, 'seo-data', VANDAAG);

/* ---------- instellingen uit .env.seo ---------- */
function leesEnv() {
  const f = path.join(ROOT, '.env.seo');
  const env = {};
  if (fs.existsSync(f)) {
    for (const regel of fs.readFileSync(f, 'utf8').split(/\r?\n/)) {
      const m = regel.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
      if (m && !regel.trim().startsWith('#')) env[m[1]] = m[2].replace(/^["']|["']$/g, '');
    }
  }
  return { ...env, ...Object.fromEntries(Object.entries(process.env).filter(([k]) => /^(GOOGLE_KEY_FILE|GSC_SITE|GA4_PROPERTY_ID|PSI_API_KEY|SITE_URL|SITEMAP)$/.test(k))) };
}
const ENV = leesEnv();
const thuis = (p) => (p || '').replace(/^~(?=$|[\\/])/, os.homedir());
const CFG = {
  sleutel: thuis(ENV.GOOGLE_KEY_FILE || path.join('~', '.secrets', 'google-seo.json')),
  gsc: ENV.GSC_SITE,
  ga4: ENV.GA4_PROPERTY_ID,
  psiKey: ENV.PSI_API_KEY,
  site: (ENV.SITE_URL || '').replace(/\/$/, ''),
  sitemap: ENV.SITEMAP,
};

const args = process.argv.slice(2);
const onderdelen = args.filter((a) => !a.startsWith('--') && !/^\d+$/.test(a));
const wil = (x) => !onderdelen.length || onderdelen.includes(x);
const MAX_INSPECT = args.includes('--max') ? Number(args[args.indexOf('--max') + 1]) || 1900 : 1900;

/* ---------- hulpjes ---------- */
const dag = (d) => d.toISOString().slice(0, 10);
const plus = (d, n) => { const x = new Date(d); x.setUTCDate(x.getUTCDate() + n); return x; };
const plusMaanden = (d, n) => { const x = new Date(d); x.setUTCMonth(x.getUTCMonth() + n); return x; };
const wacht = (ms) => new Promise((r) => setTimeout(r, ms));
function csv(bestand, kop, rijen) {
  const cel = (v) => { const s = v === undefined || v === null ? '' : String(v); return /[",\n;]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
  fs.mkdirSync(path.dirname(bestand), { recursive: true });
  fs.writeFileSync(bestand, [kop.join(','), ...rijen.map((r) => r.map(cel).join(','))].join('\n') + '\n', 'utf8');
  console.log('  ' + path.relative(ROOT, bestand) + '  (' + rijen.length + ' rijen)');
}
const b64url = (b) => Buffer.from(b).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/* ---------- Google-authenticatie met een serviceaccount (JWT, node:crypto) ---------- */
let sleutelData = null;
const tokens = {};
async function token(scope) {
  if (tokens[scope] && tokens[scope].tot > Date.now() + 60000) return tokens[scope].t;
  if (!sleutelData) {
    if (!fs.existsSync(CFG.sleutel)) throw new Error('Sleutelbestand niet gevonden: ' + CFG.sleutel + ' (zet GOOGLE_KEY_FILE in .env.seo)');
    sleutelData = JSON.parse(fs.readFileSync(CFG.sleutel, 'utf8'));
  }
  const nu = Math.floor(Date.now() / 1000);
  const kop = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claims = b64url(JSON.stringify({ iss: sleutelData.client_email, scope, aud: sleutelData.token_uri, iat: nu, exp: nu + 3600 }));
  const handtekening = b64url(crypto.createSign('RSA-SHA256').update(kop + '.' + claims).sign(sleutelData.private_key));
  const res = await fetch(sleutelData.token_uri, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=' + encodeURIComponent('urn:ietf:params:oauth:grant-type:jwt-bearer') + '&assertion=' + kop + '.' + claims + '.' + handtekening });
  const j = await res.json();
  if (!res.ok) throw new Error('Token mislukt: ' + JSON.stringify(j));
  tokens[scope] = { t: j.access_token, tot: Date.now() + j.expires_in * 1000 };
  return j.access_token;
}
async function api(url, scope, body, poging = 0) {
  const res = await fetch(url, { method: body ? 'POST' : 'GET', headers: { authorization: 'Bearer ' + await token(scope), 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  if ((res.status === 429 || res.status >= 500) && poging < 4) { await wacht(2000 * 2 ** poging); return api(url, scope, body, poging + 1); }
  const j = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(res.status + ' ' + url.split('?')[0] + ': ' + (j.error && j.error.message || JSON.stringify(j).slice(0, 300)));
  return j;
}

/* ---------- Search Console ---------- */
const GSC_SCOPE = 'https://www.googleapis.com/auth/webmasters.readonly';
async function gscQuery(start, eind, dims) {
  const url = 'https://www.googleapis.com/webmasters/v3/sites/' + encodeURIComponent(CFG.gsc) + '/searchAnalytics/query';
  const rijen = [];
  for (let startRow = 0; ; startRow += 25000) {
    const j = await api(url, GSC_SCOPE, { startDate: start, endDate: eind, dimensions: dims, type: 'web', rowLimit: 25000, startRow });
    rijen.push(...(j.rows || []));
    if (!j.rows || j.rows.length < 25000) break;
  }
  return rijen;
}
async function gsc() {
  if (!CFG.gsc) throw new Error('GSC_SITE ontbreekt in .env.seo');
  console.log('Search Console (' + CFG.gsc + ')');
  const eind = plus(new Date(), -3); // Search Console loopt een paar dagen achter
  const perioden = {
    '28d': [plus(eind, -27), eind],
    '28d-vorig-jaar': [plusMaanden(plus(eind, -27), -12), plusMaanden(eind, -12)],
    '16m': [plus(plusMaanden(eind, -16), 1), eind],
  };
  const sets = { query: ['query'], page: ['page'], 'query-page': ['query', 'page'], device: ['device'], country: ['country'] };
  for (const [p, [s, e]] of Object.entries(perioden)) {
    for (const [naam, dims] of Object.entries(sets)) {
      const r = await gscQuery(dag(s), dag(e), dims);
      csv(path.join(UIT, `gsc-${p}-${naam}.csv`), [...dims, 'clicks', 'impressions', 'ctr', 'position'],
        r.map((x) => [...x.keys, x.clicks, x.impressions, x.ctr.toFixed(4), x.position.toFixed(2)]));
    }
  }
  const [s, e] = perioden['16m'];
  const perDag = await gscQuery(dag(s), dag(e), ['date']);
  csv(path.join(UIT, 'gsc-16m-date.csv'), ['date', 'clicks', 'impressions', 'ctr', 'position'], perDag.map((x) => [x.keys[0], x.clicks, x.impressions, x.ctr.toFixed(4), x.position.toFixed(2)]));
  fs.writeFileSync(path.join(UIT, 'gsc-perioden.json'), JSON.stringify(Object.fromEntries(Object.entries(perioden).map(([k, [a, b]]) => [k, [dag(a), dag(b)]])), null, 1));
}

/* ---------- sitemap ---------- */
async function sitemapUrls() {
  if (!CFG.sitemap) throw new Error('SITEMAP ontbreekt in .env.seo');
  const urls = []; const rij = [CFG.sitemap];
  while (rij.length) {
    const t = await (await fetch(rij.shift())).text();
    for (const m of t.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/g)) (t.includes('<sitemapindex') ? rij : urls).push(m[1]);
  }
  return [...new Set(urls)];
}

/* ---------- URL Inspection ---------- */
async function inspect() {
  console.log('URL Inspection');
  const cacheBestand = path.join(ROOT, 'seo-data', 'inspectie.json');
  const cache = fs.existsSync(cacheBestand) ? JSON.parse(fs.readFileSync(cacheBestand, 'utf8')) : {};
  const urls = await sitemapUrls();
  const grens = Date.now() - 7 * 864e5;
  // Alleen een geslaagde inspectie telt als bekeken; een fout wordt de volgende keer opnieuw geprobeerd.
  const todo = urls.filter((u) => !cache[u] || cache[u].fout || Date.parse(cache[u].bekeken) < grens).slice(0, MAX_INSPECT);
  if (todo.length) await token(GSC_SCOPE); // geen sleutel of geen toegang: meteen stoppen, niets in de cache zetten
  console.log('  ' + urls.length + ' URL\'s in de sitemap, ' + todo.length + ' nu te bekijken');
  for (const [i, u] of todo.entries()) {
    try {
      const j = await api('https://searchconsole.googleapis.com/v1/urlInspection/index:inspect', GSC_SCOPE, { inspectionUrl: u, siteUrl: CFG.gsc, languageCode: 'nl' });
      const r = (j.inspectionResult || {}).indexStatusResult || {};
      cache[u] = { bekeken: new Date().toISOString(), verdict: r.verdict, coverage: r.coverageState, indexing: r.indexingState, robots: r.robotsTxtState, fetch: r.pageFetchState,
        laatsteCrawl: r.lastCrawlTime, googleCanonical: r.googleCanonical, userCanonical: r.userCanonical };
    } catch (e) { cache[u] = { bekeken: new Date().toISOString(), fout: e.message }; if (/quota|429/i.test(e.message)) { console.log('  quotum bereikt, de rest volgt bij de volgende run'); break; } }
    if (i % 25 === 24) { fs.writeFileSync(cacheBestand, JSON.stringify(cache, null, 1)); console.log('  ' + (i + 1) + '/' + todo.length); }
    await wacht(150); // ruim onder 600 per minuut
  }
  fs.mkdirSync(path.dirname(cacheBestand), { recursive: true });
  fs.writeFileSync(cacheBestand, JSON.stringify(cache, null, 1));
  csv(path.join(UIT, 'inspectie.csv'), ['url', 'verdict', 'coverage', 'indexing', 'fetch', 'laatsteCrawl', 'googleCanonical', 'userCanonical', 'bekeken', 'fout'],
    urls.map((u) => { const c = cache[u] || {}; return [u, c.verdict, c.coverage, c.indexing, c.fetch, c.laatsteCrawl, c.googleCanonical, c.userCanonical, c.bekeken, c.fout]; }));
}

/* ---------- GA4 ---------- */
const GA_SCOPE = 'https://www.googleapis.com/auth/analytics.readonly';
async function gaRapport(dims, metrics, start, eind = 'yesterday', extra = {}) {
  const j = await api(`https://analyticsdata.googleapis.com/v1beta/properties/${CFG.ga4}:runReport`, GA_SCOPE,
    { dateRanges: [{ startDate: start, endDate: eind }], dimensions: dims.map((name) => ({ name })), metrics: metrics.map((name) => ({ name })), limit: 100000, ...extra });
  return (j.rows || []).map((r) => [...r.dimensionValues.map((v) => v.value), ...r.metricValues.map((v) => v.value)]);
}
async function ga4() {
  if (!CFG.ga4) throw new Error('GA4_PROPERTY_ID ontbreekt in .env.seo');
  console.log('GA4 (property ' + CFG.ga4 + ')');
  for (const [p, start] of [['28d', '28daysAgo'], ['365d', '365daysAgo']]) {
    csv(path.join(UIT, `ga4-${p}-landingspagina.csv`), ['landingPage', 'sessions', 'engagedSessions', 'keyEvents'], await gaRapport(['landingPage'], ['sessions', 'engagedSessions', 'keyEvents'], start));
    csv(path.join(UIT, `ga4-${p}-bron-medium.csv`), ['sessionSourceMedium', 'sessions', 'engagedSessions', 'keyEvents'], await gaRapport(['sessionSourceMedium'], ['sessions', 'engagedSessions', 'keyEvents'], start));
    csv(path.join(UIT, `ga4-${p}-events.csv`), ['eventName', 'isKeyEvent', 'eventCount'], await gaRapport(['eventName', 'isKeyEvent'], ['eventCount'], start));
    csv(path.join(UIT, `ga4-${p}-events-per-pagina.csv`), ['eventName', 'pagePath', 'eventCount'], await gaRapport(['eventName', 'pagePath'], ['eventCount'], start));
  }
}

/* ---------- PageSpeed Insights ---------- */
async function psi() {
  console.log('PageSpeed Insights');
  let paginas = [CFG.site + '/'];
  const top = path.join(UIT, 'gsc-28d-page.csv');
  if (fs.existsSync(top)) {
    const r = fs.readFileSync(top, 'utf8').trim().split('\n').slice(1).map((l) => l.split(','));
    paginas.push(...r.sort((a, b) => b[1] - a[1]).map((x) => x[0]).filter((u) => u !== CFG.site + '/'));
  } else {
    const extra = (ENV.PSI_PAGINAS || '').split(/\s+/).filter(Boolean).map((p) => CFG.site + p);
    paginas.push(...extra);
  }
  paginas = [...new Set(paginas)].slice(0, 11);
  const rijen = [];
  buiten: for (const u of paginas) for (const strategie of ['mobile', 'desktop']) {
    const q = new URLSearchParams({ url: u, strategy: strategie, category: 'performance' });
    if (CFG.psiKey) q.set('key', CFG.psiKey);
    let j;
    for (let poging = 0; poging < 3; poging++) {
      const res = await fetch('https://www.googleapis.com/pagespeedonline/v5/runPagespeed?' + q);
      j = await res.json();
      if (res.ok || /quota/i.test((j.error || {}).message || '')) break;
      await wacht(5000);
    }
    if (j.error) {
      rijen.push([u, strategie, '', '', '', '', '', '', '', j.error.message.slice(0, 120)]);
      if (/quota/i.test(j.error.message)) { console.log('  quotum op: zet PSI_API_KEY in .env.seo (zie SEO.md)'); break buiten; }
      continue;
    }
    const veld = (j.loadingExperience || {}).metrics || {};
    const v = (k) => (veld[k] ? veld[k].percentile : '');
    const lab = j.lighthouseResult.audits;
    rijen.push([u, strategie, Math.round(j.lighthouseResult.categories.performance.score * 100),
      v('LARGEST_CONTENTFUL_PAINT_MS'), v('INTERACTION_TO_NEXT_PAINT'), v('CUMULATIVE_LAYOUT_SHIFT_SCORE'), (j.loadingExperience || {}).overall_category || 'geen veldgegevens',
      lab['largest-contentful-paint'].numericValue.toFixed(0), lab['cumulative-layout-shift'].numericValue.toFixed(3), '']);
    console.log('  ' + strategie.padEnd(7) + u);
  }
  csv(path.join(UIT, 'psi.csv'), ['url', 'strategie', 'labScore', 'veld_LCP_ms', 'veld_INP_ms', 'veld_CLS_x100', 'veld_oordeel', 'lab_LCP_ms', 'lab_CLS', 'fout'], rijen);
}

/* ---------- start ---------- */
(async () => {
  console.log('seo-data → ' + path.relative(ROOT, UIT) + '/');
  const taken = [['gsc', gsc], ['inspect', inspect], ['ga4', ga4], ['psi', psi]];
  let fouten = 0;
  for (const [naam, f] of taken) {
    if (!wil(naam)) continue;
    try { await f(); } catch (e) { fouten++; console.error('! ' + naam + ': ' + e.message); }
  }
  console.log(fouten ? '\nKlaar, met ' + fouten + ' fout(en) hierboven.' : '\nKlaar. Analyse: node scripts/seo-analyse.js');
  process.exitCode = fouten ? 1 : 0;
})();
