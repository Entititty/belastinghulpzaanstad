'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp, terugbellen } = require('./hulp');
const { bedenktijdTot } = require('../lib/akkoord');
const { voorwaarden } = require('../lib/voorwaarden');
const { ROOT } = require('./hulp');

const HTML = { Accept: 'text/html' };
const versie = voorwaarden(ROOT).versie;
let t, b, ip = 1;

test.before(async () => { t = await startApp(); b = await t.beheer(); });
test.after(async () => { await t.stop(); });

const rij = (id) => t.db.prepare('SELECT * FROM akkoorden WHERE id = ?').get(id);
const pad = (id) => new URL(t.ctx.akkoord.link(rij(id))).pathname + new URL(t.ctx.akkoord.link(rij(id))).search;
const open = (id, extra) => fetch(t.basis + pad(id) + (extra || ''), { redirect: 'manual' });
const doe = (id, velden, kop) => t.post('/api/akkoord', Object.assign({ t: t.ctx.akkoord.token(rij(id)) }, velden), Object.assign({ 'X-Real-IP': '192.0.2.' + (ip++ % 250) }, HTML, kop));
const ja = (extra) => Object.assign({ actie: 'akkoord', versie, naam: 'Jan de Vries', email: 'jan@voorbeeld.nl', akkoord: 'ja' }, extra);
const mailtekst = (m) => Buffer.from(/text\/plain[\s\S]*?\r\n\r\n([A-Za-z0-9+/=\r\n]+)/.exec(typeof m === 'string' ? m : m.data)[1], 'base64').toString('utf8');

async function maak(extra) {
  await t.post('/api/aanvraag', terugbellen({ telefoon: '06120' + String(10000 + ip) }), { 'X-Real-IP': '198.51.100.' + (ip++ % 250) });
  const a = t.db.prepare('SELECT MAX(id) AS id FROM aanvragen').get().id;
  const r = await b.stuur('/beheer/aanvraag/' + a + '/akkoord', Object.assign({ opdracht: 'Belastingaangifte over 2025', prijs: '59', naam: 'Jan de Vries', email: '', vraag_gezondheid: 'ja', vraag_geloof: 'ja' }, extra));
  assert.equal(r.status, 303, await r.text());
  const ids = t.db.prepare('SELECT id FROM akkoorden WHERE aanvraag_id = ? ORDER BY id').all(a).map((x) => x.id);
  return { a, ids };
}

test('de pagina: opdracht en prijs, niets vooraf aangevinkt, geen scripts, niet te indexeren', async () => {
  const { ids } = await maak({ opdracht: '<b>Aangifte</b>' });
  const r = await open(ids[0]);
  const s = await r.text();
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-security-policy'), /default-src 'none'/);
  assert.equal(r.headers.get('x-robots-tag'), 'noindex, nofollow');
  assert.match(s, /&lt;b&gt;Aangifte/);
  assert.match(s, /€ 59,00/);
  assert.match(s, /met betalingsverplichting/);
  assert.match(s, /7\. Aansprakelijkheid/);
  assert.equal((s.match(/type="checkbox"/g) || []).length, 4);
  assert.ok(!/ checked/.test(s));
  assert.ok(!/<script/.test(s));
});

test('een verkeerd of verlopen token geeft niets prijs', async () => {
  const { ids } = await maak();
  const goed = t.ctx.akkoord.token(rij(ids[0]));
  for (const x of ['', 'x', '1.' + '0'.repeat(32), goed.slice(0, -1) + (goed.endsWith('0') ? '1' : '0')]) {
    const r = await fetch(t.basis + '/api/akkoord?t=' + x);
    assert.equal(r.status, 404);
    assert.ok(!(await r.text()).includes('Belastingaangifte'));
  }
  t.db.prepare("UPDATE akkoorden SET verloopt = '2020-01-01T00:00:00.000Z' WHERE id = ?").run(ids[0]);
  assert.equal((await open(ids[0])).status, 404);
  assert.equal((await doe(ids[0], ja())).status, 404);
  assert.equal(rij(ids[0]).status, 'open');
});

test('zonder vinkje, van een andere site of met oude voorwaarden: geen akkoord', async () => {
  const { ids } = await maak();
  assert.equal((await doe(ids[0], ja({ akkoord: '' }))).status, 422);
  assert.equal((await doe(ids[0], ja({ email: 'geen adres' }))).status, 422);
  assert.equal((await doe(ids[0], ja({ versie: 'oud' }))).status, 422);
  assert.equal((await doe(ids[0], ja(), { Origin: 'https://kwaad.nl' })).status, 403);
  assert.equal(rij(ids[0]).status, 'open');
});

test('akkoord: bewijs, status klant, mail met voorwaarden, en maar één keer', async () => {
  const { a, ids } = await maak();
  await t.wachtrijLeeg(); t.smtp.berichten.length = 0;
  const r = await doe(ids[0], ja({ start: 'ja', gezondheid: 'ja' }));
  assert.equal(r.status, 303);
  const k = rij(ids[0]);
  assert.deepEqual([k.status, k.start_direct, k.gezondheid, k.geloof], ['akkoord', 1, 1, 0]);
  assert.equal(JSON.parse(k.teksten).length, 3);
  assert.match(k.voorwaarden_tekst, /7\. Aansprakelijkheid/);
  const x = t.db.prepare('SELECT status, klant_sinds, email FROM aanvragen WHERE id = ?').get(a);
  assert.equal(x.status, 'klant');
  assert.ok(x.klant_sinds);
  assert.equal(x.email, 'jan@voorbeeld.nl');
  const m = (await t.mails(2)).map(mailtekst);
  const klant = m.find((s) => /ALGEMENE VOORWAARDEN/.test(s));
  assert.ok(klant.includes('€ 59,00') && klant.includes('gezondheid') && klant.includes('10. Toepasselijk recht') && !klant.includes('over mijn geloof'));
  const stan = m.find((s) => s !== klant);
  assert.ok(!stan.includes('Vries') && !stan.includes('gezondheid'));
  await doe(ids[0], ja({ naam: 'Iemand Anders', geloof: 'ja' }));
  assert.deepEqual(rij(ids[0]), k);
  assert.ok(!t.logs.join('\n').includes('jan@'));
});

test('niet gevraagd om eerder te beginnen: Stan krijgt een waarschuwing', async () => {
  const { a, ids } = await maak();
  await t.wachtrijLeeg(); t.smtp.berichten.length = 0;
  await doe(ids[0], ja());
  assert.ok((await t.mails(2)).map(mailtekst).some((s) => /begin pas na/.test(s)));
  assert.match(await (await b.haal('/beheer/aanvraag/' + a)).text(), /pas na/);
});

test('herroepen: twee stappen, ontvangstbewijs met tijdstip, en daarna niet nog eens', async () => {
  const { ids } = await maak();
  await doe(ids[0], ja({ start: 'ja' }));
  assert.match(await (await open(ids[0])).text(), /Opdracht hier herroepen/);
  assert.match(await (await open(ids[0], '&stap=herroepen')).text(), /Herroeping bevestigen/);
  assert.equal(rij(ids[0]).status, 'akkoord');
  await t.wachtrijLeeg(); t.smtp.berichten.length = 0;
  assert.equal((await doe(ids[0], { actie: 'herroepen', naam: 'Jan de Vries', email: 'jan@voorbeeld.nl' })).status, 303);
  const k = rij(ids[0]);
  assert.equal(k.status, 'herroepen');
  assert.ok((await t.mails(2)).map(mailtekst).some((s) => /ontvangen op .* om \d\d:\d\d uur/.test(s) && s.includes('Opdrachtnummer: ' + k.id)));
  assert.match(await (await open(ids[0])).text(), /is herroepen/);
});

test('toestemming intrekken: apart per soort, en alleen als die gegeven was', async () => {
  const { ids } = await maak();
  await doe(ids[0], ja({ gezondheid: 'ja' }));
  await doe(ids[0], { actie: 'intrekken', soort: 'geloof' });
  await doe(ids[0], { actie: 'intrekken', soort: 'status' });
  await doe(ids[0], { actie: 'intrekken', soort: 'constructor' });
  assert.equal(rij(ids[0]).geloof_ingetrokken, null);
  await doe(ids[0], { actie: 'intrekken', soort: 'gezondheid' });
  assert.ok(rij(ids[0]).gezondheid_ingetrokken);
  assert.equal(rij(ids[0]).status, 'akkoord');
});

test('partner: eigen link zonder betaling, en ziet de vinkjes van de ander niet', async () => {
  const { ids } = await maak({ prijs: '89', partner_naam: 'Els Bakker', partner_email: 'els@voorbeeld.nl' });
  assert.equal(ids.length, 2);
  await doe(ids[0], ja({ gezondheid: 'ja' }));
  assert.equal(rij(ids[1]).status, 'open');
  const s = await (await open(ids[1])).text();
  assert.ok(!s.includes('89,00') && !s.includes('betalingsverplichting<') && !/ checked/.test(s));
  await doe(ids[1], ja({ naam: 'Els Bakker', email: 'els@voorbeeld.nl', start: 'ja' }));
  assert.deepEqual([rij(ids[1]).status, rij(ids[1]).start_direct], ['akkoord', 0]);
  /* privacy: de partner is met het eigen adres te vinden, te exporteren en te verwijderen */
  const e = JSON.parse(await (await b.haal('/beheer/persoon.json?q=els@voorbeeld.nl')).text());
  assert.equal(e.akkoorden_bij_een_ander.length, 1);
  await b.stuur('/beheer/persoon/verwijderen', { q: 'els@voorbeeld.nl' });
  assert.equal(rij(ids[1]), undefined);
  assert.equal(rij(ids[0]).status, 'akkoord');
});

test('beheer: link mailen en intrekken; na akkoord kan intrekken niet meer; verwijderen neemt alles mee', async () => {
  const { a, ids } = await maak({ email: 'jan@voorbeeld.nl' });
  await t.wachtrijLeeg(); t.smtp.berichten.length = 0;
  await b.stuur('/beheer/akkoord/' + ids[0] + '/mail', {});
  assert.ok(mailtekst((await t.mails(1))[0]).includes(t.ctx.akkoord.link(rij(ids[0]))));
  await b.stuur('/beheer/akkoord/' + ids[0] + '/intrekken', {});
  assert.equal(rij(ids[0]), undefined);
  const twee = await maak();
  await doe(twee.ids[0], ja());
  assert.equal((await b.stuur('/beheer/akkoord/' + twee.ids[0] + '/intrekken', {})).status, 404);
  await b.stuur('/beheer/aanvraag/' + twee.a + '/verwijderen', {});
  assert.equal(rij(twee.ids[0]), undefined);
  assert.equal((await t.post('/beheer/aanvraag/' + a + '/akkoord', { opdracht: 'x', prijs: '1', naam: 'Jan' }, HTML)).status, 403);
});

test('bedenktijd: 14 dagen in Nederlandse tijd, een weekend schuift door; daarna geen knop', async () => {
  assert.equal(bedenktijdTot('2026-11-02T19:00:00Z'), '2026-11-16');
  assert.equal(bedenktijdTot('2026-11-06T19:00:00Z'), '2026-11-20');
  assert.equal(bedenktijdTot('2026-11-07T19:00:00Z'), '2026-11-23');
  assert.equal(bedenktijdTot('2026-11-02T23:30:00Z'), '2026-11-17');
  const { ids } = await maak();
  await doe(ids[0], ja());
  t.verder(22 * 864e5);
  assert.ok(!(await (await open(ids[0])).text()).includes('Opdracht hier herroepen'));
  await doe(ids[0], { actie: 'herroepen', naam: 'Jan de Vries', email: 'jan@voorbeeld.nl' });
  assert.equal(rij(ids[0]).status, 'akkoord');
});
