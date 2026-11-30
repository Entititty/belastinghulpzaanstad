// og-maken.js: maakt de deelafbeeldingen in og/ (1200x630) uit scripts/og/og-specs.json.
// Vraagt Playwright (npm i playwright, buiten de repo). Gebruik: node scripts/og/og-maken.js . scripts/og/og-specs.json
const { chromium } = require('playwright');
const fs = require('fs'); const path = require('path');
const [,, REPO, SPECS] = process.argv;
const specs = JSON.parse(fs.readFileSync(SPECS, 'utf8'));
const font = (f) => 'data:font/woff2;base64,' + fs.readFileSync(path.join(REPO, 'fonts', f)).toString('base64');
const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;');
const html = (s) => `<!doctype html><html><head><meta charset="utf-8"><style>
@font-face{font-family:BHZSerif;src:url(${font('bhz-serif-2026-10.woff2')}) format('woff2');font-weight:100 900}
@font-face{font-family:BHZSans;src:url(${font('nunito-sans-2026-10.woff2')}) format('woff2');font-weight:100 900}
*{margin:0;padding:0;box-sizing:border-box}
body{width:1200px;height:630px;background:#faf8f4;position:relative;overflow:hidden;font-family:BHZSans}
.glow{position:absolute;right:-180px;top:-220px;width:720px;height:720px;border-radius:50%;background:radial-gradient(circle,rgba(21,117,106,0.10) 0%,rgba(21,117,106,0) 65%)}
.bar{position:absolute;left:0;top:0;bottom:0;width:14px;background:#15756a}
.logo{position:absolute;left:80px;top:70px;display:flex;align-items:center;gap:20px}
.bz{width:74px;height:74px;border-radius:16px;background:#15756a;color:#fff;font:800 32px BHZSans;display:flex;align-items:center;justify-content:center;box-shadow:0 8px 22px rgba(21,117,106,0.28)}
.naam{font:700 30px BHZSerif;color:#14695f}
.badge{position:absolute;right:72px;top:64px;background:#e07a2e;color:#fff;font:800 28px BHZSans;padding:14px 26px;border-radius:40px;box-shadow:0 8px 22px rgba(224,122,46,0.30)}
.tekst{position:absolute;left:80px;right:80px;top:218px}
.eyebrow{font:800 21px BHZSans;letter-spacing:3.2px;color:#15756a;text-transform:uppercase}
h1{margin-top:18px;font:700 ${s.klein ? 54 : 64}px/1.12 BHZSerif;color:#2c2520}
h1 em{font-style:normal;color:#15756a}
.sub{margin-top:22px;margin-right:140px;font:400 26px/1.45 BHZSans;color:#6b5e50}
.pills{position:absolute;left:80px;bottom:70px;display:flex;gap:14px}
.pill{background:#e6f5f3;color:#14695f;font:700 21px BHZSans;padding:14px 22px;border-radius:30px}
.dom{position:absolute;right:80px;bottom:84px;font:800 22px BHZSans;color:#2c2520}
</style></head><body><div class="glow"></div><div class="bar"></div>
<div class="logo"><div class="bz">BZ</div><div class="naam">Belastinghulp Zaanstad</div></div>
${s.badge ? `<div class="badge">${esc(s.badge)}</div>` : ''}
<div class="tekst"><div class="eyebrow">${esc(s.eyebrow)}</div>
<h1>${esc(s.titel)}${s.accent ? ' <em>' + esc(s.accent) + '</em>' : ''}</h1>
<div class="sub">${esc(s.sub)}</div></div>
<div class="pills">${s.pills.map((p) => `<div class="pill">✓ ${esc(p)}</div>`).join('')}</div>
<div class="dom">belastinghulpzaanstad.nl</div></body></html>`;
(async () => {
  const b = await chromium.launch({ args: ['--disable-dev-shm-usage', '--no-sandbox'] });
  const p = await b.newPage({ viewport: { width: 1200, height: 630 } });
  for (const s of specs) {
    await p.setContent(html(s), { waitUntil: 'load' }); await p.evaluate(() => document.fonts.ready);
    // tekst die te breed is, kleiner maken tot hij past
    await p.evaluate(() => { const h = document.querySelector('h1'); let f = parseFloat(getComputedStyle(h).fontSize); while (h.scrollHeight > f * 1.15 * (h.textContent.length > 34 ? 2 : 1) + 4 && f > 40) { f -= 2; h.style.fontSize = f + 'px'; } });
    await p.screenshot({ path: path.join(REPO, 'og', s.bestand) });
    console.log('gemaakt', s.bestand);
  }
  await b.close();
})();
