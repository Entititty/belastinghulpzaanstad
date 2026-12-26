'use strict';
/*
 * voorwaarden.js — de tekst van /algemene-voorwaarden/ als gewone tekst.
 *
 * De akkoordpagina toont de voorwaarden, de bevestigingsmail bevat ze, en bij
 * elk akkoord bewaren wij de tekst die toen gold. Eén bron: de pagina zelf.
 * De tekst begint bij de kop "1." en loopt tot het einde van de laatste
 * genummerde paragraaf.
 */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const TEKENS = { amp: '&', lt: '<', gt: '>', quot: '"', nbsp: ' ', middot: '·', ndash: '–', mdash: '—', ldquo: '“', rdquo: '”', lsquo: '‘', rsquo: '’', euro: '€', eacute: 'é', euml: 'ë', hellip: '…' };
function plat(s) {
  return s.replace(/<br\s*\/?>/gi, ' ').replace(/<[^>]+>/g, '')
    .replace(/&#(\d+);/g, (m, n) => String.fromCodePoint(Number(n)))
    .replace(/&([a-z]+);/gi, (m, n) => { if (!(n in TEKENS)) throw new Error('onbekend teken in de voorwaarden: ' + m); return TEKENS[n]; })
    .replace(/\s+/g, ' ').trim();
}

function lees(html) {
  const s = html.replace(/<!--[\s\S]*?-->/g, '');
  const blokken = [];
  let bezig = false;
  for (const m of s.matchAll(/<(h2|p|li)\b[^>]*>([\s\S]*?)<\/\1>/g)) {
    const t = plat(m[2]);
    if (m[1] === 'h2') {
      const kop = /^\d+\. /.test(t);
      if (!kop && bezig) break;
      bezig = kop;
    }
    if (!bezig || !t) continue;
    if (/^Vragen over deze voorwaarden/.test(t)) break;
    blokken.push({ soort: m[1], tekst: t });
  }
  if (blokken.filter((b) => b.soort === 'h2').length < 5) throw new Error('de voorwaarden zijn niet te lezen uit de pagina');
  const tekst = blokken.map((b) => (b.soort === 'h2' ? '\n' + b.tekst : b.soort === 'li' ? '- ' + b.tekst : b.tekst)).join('\n').trim();
  return { blokken, tekst, versie: crypto.createHash('sha256').update(tekst).digest('hex').slice(0, 16) };
}

function voorwaarden(root) { return lees(fs.readFileSync(path.join(root, 'algemene-voorwaarden', 'index.html'), 'utf8')); }

module.exports = { voorwaarden, lees };
