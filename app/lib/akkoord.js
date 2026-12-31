'use strict';
/*
 * akkoord.js — de akkoordlink: een klant geeft online akkoord op de opdracht.
 *
 * Stan maakt in /beheer een link bij een aanvraag. De klant ziet de opdracht,
 * de prijs en de voorwaarden, vinkt zelf aan en klikt op de knop. Wij bewaren
 * wat er is aangevinkt, de letterlijke teksten, de voorwaarden van dat moment
 * en het tijdstip; de klant krijgt alles per mail.
 *
 * REGELS DIE HIER IN ZITTEN (niet weghalen zonder ze na te lezen):
 * - de knop zegt dat er een betalingsverplichting is (art. 6:230v lid 3 BW)
 * - beginnen binnen de bedenktijd alleen op uitdrukkelijk verzoek (6:230v lid 8)
 * - bevestiging met de voorwaarden op een duurzame drager (6:230v lid 7)
 * - herroepen via dezelfde pagina, in twee stappen, met ontvangstbewijs (6:230oa)
 * - toestemming voor gezondheid en geloof: los, vrijwillig, niet vooraf
 *   aangevinkt, en net zo makkelijk in te trekken (art. 7 en 9 AVG)
 * - een partner geeft zelf akkoord, via een eigen link
 *
 * De pagina draait zonder JavaScript en zonder statistieken. Het token is een
 * HMAC, net als bij de herinneringslijst; het staat niet in de database. Het
 * zit in de querystring, die nginx voor /api/ niet logt.
 */
const crypto = require('crypto');
const v = require('./valideer');
const http = require('./http');
const dbm = require('./db');
const berichten = require('./berichten');
const { Limiet } = require('./limiet');
const { voorwaarden } = require('./voorwaarden');
const { h, veilig } = require('./html');
const { nl, leesbaar, datumTekst } = require('./tijd');

const GELDIG_DAGEN = 30;
const BEDENK_DAGEN = 14;
const SPELING_DAGEN = 5; /* de herroepknop blijft iets langer staan; de termijn zelf niet */
const PAD = '/api/akkoord';
const WIE = 'Belastinghulp Zaanstad';

const TEKST = {
  klant: 'Ik geef deze opdracht en ga akkoord met de prijs en de algemene voorwaarden.',
  partner: 'Ik wil dat ' + WIE + ' ook mijn deel van deze opdracht doet, en ga akkoord met de algemene voorwaarden.',
  start: 'Ik vraag ' + WIE + ' om binnen de bedenktijd van 14 dagen te beginnen. Stop ik daarna, dan betaal ik het werk dat al is gedaan. Is de opdracht helemaal klaar, dan vervalt mijn bedenktijd.',
  gezondheid: 'Ik geef toestemming om gegevens over mijn gezondheid te gebruiken voor deze opdracht, bijvoorbeeld zorgkosten.',
  geloof: 'Ik geef toestemming om gegevens over mijn geloof te gebruiken voor deze opdracht, bijvoorbeeld giften aan een kerk of moskee.'
};
const SOORTEN = { gezondheid: 'gezondheid', geloof: 'geloof' };

function euro(c) { return '€ ' + (c / 100).toLocaleString('nl-NL', { minimumFractionDigits: 2, maximumFractionDigits: 2 }); }
function plusDagen(datum, n) { const d = new Date(datum + 'T12:00:00Z'); d.setUTCDate(d.getUTCDate() + n); return d; }
/* Laatste dag van de bedenktijd (JJJJ-MM-DD). Valt die in het weekend, dan de maandag erna. */
function bedenktijdTot(iso) {
  let d = plusDagen(nl(new Date(iso)).datum, BEDENK_DAGEN);
  while (d.getUTCDay() === 0 || d.getUTCDay() === 6) d = plusDagen(d.toISOString().slice(0, 10), 1);
  return d.toISOString().slice(0, 10);
}
const dag = (datum) => datumTekst(datum + 'T12:00:00Z');

const STIJL = `
*{box-sizing:border-box}body{margin:0;background:#faf6f0;color:#2c2520;font:18px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:640px;margin:0 auto;padding:24px 16px 56px}a{color:#15756a}.merk{font-weight:800;color:#15756a;margin:0 0 20px}
h1{font-size:1.7rem;line-height:1.25;margin:0 0 12px}h2{font-size:1.2rem;margin:0 0 10px}h3{font-size:1rem;margin:18px 0 4px}p{margin:0 0 12px}
.kaart{background:#fff;border:1px solid rgba(44,37,32,.16);border-radius:12px;padding:18px;margin:0 0 16px}
.opdracht{font-size:1.15rem;font-weight:700;margin:0 0 4px}.prijs{font-size:1.7rem;font-weight:800;margin:0}
.klein{font-size:.92rem;color:#5f5248}.melding{border:2px solid #14695f;background:#e6f5f3;color:#14695f;border-radius:10px;padding:12px 14px;font-weight:600}
.melding.fout{border-color:#b3261e;background:#fff3f2;color:#b3261e}
.vink{display:flex;gap:12px;align-items:flex-start;padding:12px 0;cursor:pointer}.vink input{flex:0 0 auto;width:26px;height:26px;margin:2px 0 0;accent-color:#15756a}
label.veld{display:block;font-weight:700;margin:12px 0 6px}input[type=text],input[type=email]{width:100%;font:inherit;padding:11px 12px;min-height:50px;border:1px solid #857a70;border-radius:10px;background:#fff}
button,.knop{display:inline-flex;align-items:center;justify-content:center;min-height:54px;padding:10px 24px;border:0;border-radius:999px;background:#15756a;color:#fff;font:inherit;font-weight:700;text-decoration:none;cursor:pointer}
button.breed{width:100%}button:hover,.knop:hover{background:#0f5a51}.licht{background:#fff;color:#2c2520;border:2px solid #857a70}.licht:hover{background:#f1ebe2}
summary{cursor:pointer;color:#15756a;font-weight:700;padding:6px 0}ul{padding-left:22px;margin:0 0 12px}li{margin:0 0 6px}
:focus-visible{outline:3px solid #b35a00;outline-offset:2px}`;
const CSP = "default-src 'none'; style-src 'sha256-" + crypto.createHash('sha256').update(STIJL).digest('base64') + "'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
const KOPPEN = { 'Content-Security-Policy': CSP, 'X-Robots-Tag': 'noindex, nofollow' };

/* referrer: anders staat het token in de verwijzer als iemand doorklikt */
function toon(res, status, titel, inhoud) {
  return http.html(res, status, '<!doctype html><html lang="nl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">' +
    '<meta name="robots" content="noindex, nofollow"><meta name="referrer" content="strict-origin"><title>' + h`${titel}` + ' | ' + WIE + '</title><style>' + STIJL + '</style></head><body><main>' +
    '<p class="merk">' + WIE + '</p>' + h`${inhoud}` + h`<p class="klein">Vragen? Bel of app <a href="tel:${berichten.TELEFOON.e164}">${berichten.TELEFOON.weergave}</a>.</p>` + '</main></body></html>', KOPPEN);
}

function maakAkkoord(ctx) {
  const { db, config: cfg } = ctx;
  const perIp = new Limiet(30, 3600e3);
  const nuIso = () => ctx.klok().toISOString();
  const b = cfg.bedrijf.bedrijf;

  function hmac(r) { return crypto.createHmac('sha256', ctx.env.BHZ_GEHEIM).update('akkoord:' + r.id + ':' + r.aangemaakt).digest('hex').slice(0, 32); }
  function token(r) { return r.id + '.' + hmac(r); }
  function link(r) { return ctx.basisUrl + PAD + '?t=' + token(r); }
  function haal(id) { return db.prepare('SELECT * FROM akkoorden WHERE id = ?').get(Number(id)); }
  function zoek(t) {
    const m = /^(\d{1,12})\.([0-9a-f]{32})$/.exec(String(t || ''));
    const r = m && haal(m[1]);
    return r && crypto.timingSafeEqual(Buffer.from(hmac(r)), Buffer.from(m[2])) ? r : null;
  }
  const verlopen = (r) => r.status === 'open' && r.verloopt < nuIso();
  const magHerroepen = (r) => r.status === 'akkoord' && r.rol === 'klant' &&
    nl(ctx.klok()).datum <= plusDagen(bedenktijdTot(r.akkoord_tijd), SPELING_DAGEN).toISOString().slice(0, 10);
  function notitie(aanvraagId, tekst) {
    db.prepare('INSERT INTO notities (aanvraag_id, tijd, tekst) VALUES (?, ?, ?)').run(aanvraagId, nuIso(), tekst);
  }

  /* ---------------- mail ---------------- */
  function mailKlant(r, soort, onderwerp, delen) {
    const slot = 'Met vriendelijke groet,\n' + b.eigenaar + '\n' + b.naam;
    const alles = ['Goedendag,'].concat(delen, [slot]);
    ctx.mail.inWachtrij({
      soort, aan: r.email, onderwerp, aanvraag_id: r.aanvraag_id, tekst: alles.concat([berichten.afzender(cfg)]).join('\n\n'),
      html: berichten.omhulsel(alles.map((d) => berichten.alinea(berichten.esc(d).replace(/https?:\/\/[^\s]+/g, (u) => '<a href="' + u + '">' + u + '</a>').replace(/\n/g, '<br>'))).join(''), berichten.esc(berichten.afzender(cfg)))
    });
  }
  /* geen naam en geen inhoud: het onderwerp staat op het vergrendelscherm */
  function mailStan(r, onderwerp, regel) {
    if (!ctx.env.MAIL_MELDINGEN_AAN) return;
    const m = berichten.signaal(onderwerp, [regel, 'Bekijk het in beheer: ' + ctx.basisUrl + '/beheer/aanvraag/' + r.aanvraag_id]);
    ctx.mail.inWachtrij({ soort: 'signaal', aan: ctx.env.MAIL_MELDINGEN_AAN, onderwerp: m.onderwerp, tekst: m.tekst, aanvraag_id: r.aanvraag_id });
  }

  function mailLink(r) {
    mailKlant(r, 'akkoordlink', 'Uw opdracht bij ' + WIE, [
      'Hierbij de afspraak: ' + r.opdracht + (r.rol === 'klant' ? ', voor ' + euro(r.prijs_centen) + ' in totaal.' : '.'),
      'Bekijk de opdracht en geef akkoord via deze persoonlijke link:\n' + link(r),
      'De link werkt tot en met ' + datumTekst(r.verloopt) + '. Klopt er iets niet? Geef dan geen akkoord, maar bel of app ons.'
    ]);
  }

  function mailBevestiging(r) {
    const tot = dag(bedenktijdTot(r.akkoord_tijd));
    const gegeven = JSON.parse(r.teksten);
    const delen = ['Bedankt voor uw akkoord. Bewaar deze mail: het is uw bewijs van de afspraak.',
      'Opdracht: ' + r.opdracht + (r.rol === 'klant' ? '\nPrijs: ' + euro(r.prijs_centen) + ' in totaal. U betaalt na afronding.' : '') + '\nNaam: ' + r.naam + '\nAkkoord gegeven: ' + leesbaar(r.akkoord_tijd) + ' (' + datumTekst(r.akkoord_tijd) + ')\nOpdrachtnummer: ' + r.id,
      'Dit heeft u aangevinkt:\n' + gegeven.map((t) => '- ' + t).join('\n')];
    if (r.rol === 'klant') {
      delen.push(r.start_direct ? 'Wij mogen meteen beginnen.' : 'U heeft niet gevraagd om binnen de bedenktijd te beginnen. Wij beginnen daarom na ' + tot + '.');
      delen.push('Bedenktijd: u kunt de opdracht zonder reden herroepen tot en met ' + tot + '. Dat kan met de knop "Opdracht hier herroepen" op uw persoonlijke pagina, of met een mail aan ' + b.email + '.' + (r.start_direct ? ' Is de opdracht dan al helemaal klaar, dan vervalt de bedenktijd.' : ''));
    }
    delen.push('Uw persoonlijke pagina, ook om een toestemming in te trekken:\n' + link(r));
    delen.push('ALGEMENE VOORWAARDEN\n\n' + r.voorwaarden_tekst);
    mailKlant(r, 'akkoord', 'Bevestiging van uw opdracht bij ' + WIE, delen);
  }

  /* ---------------- de pagina voor de klant ---------------- */
  function nietGeldig(res) {
    return toon(res, 404, 'Deze link werkt niet', h`<h1>Deze link werkt niet (meer)</h1><p>Controleer of u de hele link heeft geopend. Lukt het niet, vraag ons dan om een nieuwe.</p>`);
  }
  function opdrachtKaart(r) {
    const klant = r.hoofd_id ? haal(r.hoofd_id) : null;
    return h`<section class="kaart"><h2>De opdracht</h2><p class="opdracht">${r.opdracht}</p>
      ${r.rol === 'klant' ? h`<p class="prijs">${euro(r.prijs_centen)}</p><p class="klein">Totaalprijs. U betaalt na afronding.</p>`
        : h`<p>Deze opdracht doen wij samen met die van ${klant ? klant.naam : 'uw partner'}. U betaalt hiervoor niet apart.</p>`}
      <p class="klein">Uitgevoerd door ${b.naam} van ${b.eigenaar}, ${b.vestigingsplaats}. KvK-nummer ${cfg.bedrijf.placeholders.KVK_NUMMER}. ${b.email}, ${berichten.TELEFOON.weergave}.</p></section>`;
  }
  function vink(naam, tekst, aan, verplicht) {
    return h`<label class="vink"><input type="checkbox" name="${naam}" value="ja"${veilig(verplicht ? ' required' : '')}${veilig(aan ? ' checked' : '')}><span>${tekst}</span></label>`;
  }

  function formulierPagina(res, r, w, fout) {
    const vw = voorwaarden(ctx.root);
    const i = w || {};
    return toon(res, fout ? 422 : 200, 'Uw opdracht', h`<h1>Uw opdracht</h1>
      ${fout ? h`<p class="melding fout" role="alert">${fout}</p>` : h`<p>Klopt alles hieronder? Geef dan akkoord. Dat duurt een minuut.</p>`}
      ${opdrachtKaart(r)}
      <form method="post" action="${PAD}"><input type="hidden" name="t" value="${token(r)}"><input type="hidden" name="actie" value="akkoord"><input type="hidden" name="versie" value="${vw.versie}">
      <section class="kaart"><h2>Uw gegevens</h2>
        <label class="veld" for="naam">Uw naam</label><input type="text" id="naam" name="naam" required maxlength="80" autocomplete="name" value="${w ? i.naam || '' : r.naam}">
        <label class="veld" for="email">Uw e-mailadres</label><input type="email" id="email" name="email" required maxlength="254" autocomplete="email" value="${w ? i.email || '' : r.email || ''}">
        <p class="klein">Hier sturen wij uw bevestiging met de voorwaarden naartoe.</p></section>
      ${r.vraag_gezondheid || r.vraag_geloof ? h`<section class="kaart"><h2>Alleen als het voor u geldt</h2>
        <p>Wilt u zorgkosten of giften aan een kerk of moskee aftrekken? Dan hebben wij uw toestemming nodig. U bent niet verplicht die te geven: zonder toestemming nemen wij die aftrek niet mee. Intrekken kan altijd, via deze pagina.</p>
        ${r.vraag_gezondheid ? vink('gezondheid', TEKST.gezondheid, i.gezondheid === 'ja') : ''}${r.vraag_geloof ? vink('geloof', TEKST.geloof, i.geloof === 'ja') : ''}</section>` : ''}
      ${r.rol === 'klant' ? h`<section class="kaart"><h2>Wanneer beginnen wij?</h2>
        <p>U heeft 14 dagen bedenktijd. Daarin kunt u de opdracht zonder reden herroepen, via deze pagina of per mail. Wilt u dat wij eerder beginnen, vink dit dan aan. Anders beginnen wij na de bedenktijd.</p>
        ${vink('start', TEKST.start, i.start === 'ja')}</section>` : ''}
      <section class="kaart"><h2>Akkoord</h2>
        <details><summary>Lees de algemene voorwaarden</summary>${vw.blokken.map((x) => x.soort === 'h2' ? h`<h3>${x.tekst}</h3>` : h`<p>${x.soort === 'li' ? '• ' : ''}${x.tekst}</p>`)}</details>
        <p class="klein">Hoe wij met uw gegevens omgaan, staat in ons <a href="/privacy/" target="_blank" rel="noopener noreferrer">privacybeleid</a>.</p>
        ${vink('akkoord', TEKST[r.rol], i.akkoord === 'ja', true)}
        <button type="submit" class="breed">${r.rol === 'klant' ? 'Opdracht geven met betalingsverplichting' : 'Akkoord geven'}</button>
      </section></form>`);
  }

  function statusPagina(res, r, gedaan) {
    const tot = r.akkoord_tijd ? dag(bedenktijdTot(r.akkoord_tijd)) : '';
    const knop = (soort) => {
      if (!r[soort]) return '';
      if (r[soort + '_ingetrokken']) return h`<p>Toestemming voor gegevens over uw ${SOORTEN[soort]}: ingetrokken op ${datumTekst(r[soort + '_ingetrokken'])}.</p>`;
      return h`<form method="post" action="${PAD}"><input type="hidden" name="t" value="${token(r)}"><input type="hidden" name="actie" value="intrekken"><input type="hidden" name="soort" value="${soort}">
        <p>U gaf toestemming voor gegevens over uw ${SOORTEN[soort]}.</p><p><button type="submit" class="licht">Toestemming ${SOORTEN[soort]} intrekken</button></p></form>`;
    };
    const herroepen = r.status === 'herroepen';
    return toon(res, 200, 'Uw opdracht', h`<h1>${herroepen ? 'Uw opdracht is herroepen' : gedaan ? 'Bedankt, uw akkoord is binnen' : 'U heeft akkoord gegeven'}</h1>
      <p class="melding" role="status">${herroepen ? 'Herroepen op ' + leesbaar(r.herroepen_tijd) + '. De bevestiging sturen wij naar ' + r.email + '.'
        : 'Akkoord gegeven op ' + leesbaar(r.akkoord_tijd) + '. De bevestiging met de voorwaarden sturen wij naar ' + r.email + '.'}</p>
      ${opdrachtKaart(r)}
      ${!herroepen && r.rol === 'klant' ? h`<section class="kaart"><h2>Bedenktijd</h2><p>${r.start_direct ? 'Wij mogen meteen beginnen.' : 'Wij beginnen na ' + tot + '.'} U kunt de opdracht zonder reden herroepen tot en met ${tot}${r.start_direct ? ', zolang die nog niet helemaal klaar is' : ''}.</p>
        ${magHerroepen(r) ? h`<p><a class="knop licht" href="${PAD}?t=${token(r)}&amp;stap=herroepen">Opdracht hier herroepen</a></p>` : ''}</section>` : ''}
      ${r.gezondheid || r.geloof ? h`<section class="kaart"><h2>Uw toestemming</h2>${knop('gezondheid')}${knop('geloof')}</section>` : ''}`);
  }

  function herroepPagina(res, r, w, fout) {
    const i = w || r;
    return toon(res, fout ? 422 : 200, 'Opdracht herroepen', h`<h1>Opdracht herroepen</h1>
      ${fout ? h`<p class="melding fout" role="alert">${fout}</p>` : ''}
      <p>Hiermee herroept u deze opdracht: <strong>${r.opdracht}</strong>, opdrachtnummer ${r.id}, akkoord gegeven op ${datumTekst(r.akkoord_tijd)}. U hoeft geen reden te geven.</p>
      ${r.start_direct ? h`<p>U vroeg ons om meteen te beginnen. Zijn wij al bezig, dan betaalt u alleen het werk dat al is gedaan.</p>` : ''}
      <form method="post" action="${PAD}" class="kaart"><input type="hidden" name="t" value="${token(r)}"><input type="hidden" name="actie" value="herroepen">
        <label class="veld" for="naam">Uw naam</label><input type="text" id="naam" name="naam" required maxlength="80" value="${i.naam || ''}">
        <label class="veld" for="email">E-mailadres voor de bevestiging</label><input type="email" id="email" name="email" required maxlength="254" value="${i.email || ''}">
        <p></p><button type="submit" class="breed">Herroeping bevestigen</button></form>
      <p><a href="${PAD}?t=${token(r)}">Terug, ik wil niet herroepen</a></p>`);
  }

  function bekijk(req, res, url) {
    const r = zoek(url.searchParams.get('t'));
    if (!r || verlopen(r)) return nietGeldig(res);
    if (r.status === 'open') return formulierPagina(res, r);
    if (url.searchParams.get('stap') === 'herroepen' && magHerroepen(r)) return herroepPagina(res, r);
    return statusPagina(res, r, url.searchParams.get('klaar') === '1');
  }

  async function verwerk(req, res) {
    if (!http.vanEigenSite(req, ctx.origins)) return toon(res, 403, 'Geweigerd', h`<h1>Dit kan alleen vanaf onze eigen site</h1><p>Open de link uit ons bericht opnieuw.</p>`);
    if (!perIp.mag(http.ipVan(req), ctx.klok().getTime())) return toon(res, 429, 'Even wachten', h`<h1>Even wachten</h1><p>Dit is te vaak geprobeerd. Probeer het over een uur opnieuw, of bel ons.</p>`);
    const f = await http.leesFormulier(req, 8 * 1024);
    const r = zoek(f.t);
    if (!r || verlopen(r)) return nietGeldig(res);
    const terug = (extra) => http.doorsturen(res, PAD + '?t=' + token(r) + (extra || ''));
    if (f.actie === 'akkoord') return r.status === 'open' ? geefAkkoord(res, r, f, terug) : terug();
    if (f.actie === 'herroepen') return magHerroepen(r) ? herroep(res, r, f, terug) : terug();
    if (f.actie === 'intrekken') return trekIn(r, f, terug);
    return terug();
  }

  function geefAkkoord(res, r, f, terug) {
    const naam = v.naam(f.naam);
    const email = v.email(f.email);
    if (naam.fout || !naam.waarde) return formulierPagina(res, r, f, 'Vul uw naam in.');
    if (email.fout || !email.waarde) return formulierPagina(res, r, f, 'Vul een geldig e-mailadres in. Daar sturen wij uw bevestiging naartoe.');
    if (f.akkoord !== 'ja') return formulierPagina(res, r, f, 'Vink onderaan aan dat u akkoord gaat. Zonder akkoord kunnen wij niet beginnen.');
    const vw = voorwaarden(ctx.root);
    if (f.versie !== vw.versie) return formulierPagina(res, r, Object.assign({}, f, { akkoord: '' }), 'Onze voorwaarden zijn net aangepast. Lees ze opnieuw en geef daarna akkoord.');
    const keuze = { start: r.rol === 'klant' && f.start === 'ja', gezondheid: !!r.vraag_gezondheid && f.gezondheid === 'ja', geloof: !!r.vraag_geloof && f.geloof === 'ja' };
    const teksten = [TEKST[r.rol]].concat(Object.keys(keuze).filter((k) => keuze[k]).map((k) => TEKST[k]));
    const nu = nuIso();
    dbm.transactie(db, () => {
      db.prepare(`UPDATE akkoorden SET status = 'akkoord', akkoord_tijd = ?, naam = ?, email = ?, start_direct = ?, gezondheid = ?, geloof = ?, teksten = ?,
        voorwaarden_versie = ?, voorwaarden_tekst = ? WHERE id = ? AND status = 'open'`).run(nu, naam.waarde, email.waarde, +keuze.start, +keuze.gezondheid, +keuze.geloof,
        JSON.stringify(teksten), vw.versie, vw.tekst, r.id);
      if (r.rol === 'klant') {
        /* vanaf nu een klant: dan geldt ook de bewaartermijn voor klanten */
        db.prepare("UPDATE aanvragen SET status = 'klant', status_tijd = ?, klant_sinds = COALESCE(klant_sinds, ?), email = COALESCE(email, ?), gewijzigd = ? WHERE id = ?").run(nu, nu, email.waarde, nu, r.aanvraag_id);
      }
      notitie(r.aanvraag_id, (r.rol === 'klant' ? 'Klant' : 'Partner') + ' gaf online akkoord (opdrachtnummer ' + r.id + ').');
      dbm.log(db, ctx.klok, 'akkoord gegeven', 'nummer ' + r.id);
      mailBevestiging(haal(r.id));
      mailStan(r, 'Een ' + (r.rol === 'klant' ? 'klant' : 'partner') + ' gaf akkoord', keuze.start || r.rol !== 'klant' ? 'Er is online akkoord gegeven op een opdracht.'
        : 'Er is online akkoord gegeven. LET OP: begin pas na ' + dag(bedenktijdTot(nu)) + ', want de klant vroeg niet om eerder te beginnen.');
    });
    return terug('&klaar=1');
  }

  function herroep(res, r, f, terug) {
    const naam = v.naam(f.naam);
    const email = v.email(f.email);
    if (naam.fout || !naam.waarde || email.fout || !email.waarde) return herroepPagina(res, r, f, 'Vul uw naam en een geldig e-mailadres in.');
    const nu = nuIso();
    dbm.transactie(db, () => {
      db.prepare("UPDATE akkoorden SET status = 'herroepen', herroepen_tijd = ?, herroepen_naam = ?, email = ? WHERE id = ?").run(nu, naam.waarde, email.waarde, r.id);
      notitie(r.aanvraag_id, 'Klant heeft de opdracht herroepen (opdrachtnummer ' + r.id + ').');
      dbm.log(db, ctx.klok, 'opdracht herroepen', 'nummer ' + r.id);
      const x = haal(r.id);
      mailKlant(x, 'herroeping', 'Ontvangstbevestiging: u heeft uw opdracht herroepen', [
        'Wij hebben uw herroeping ontvangen op ' + datumTekst(nu) + ' om ' + nl(new Date(nu)).tijd + ' uur.',
        'Uw verklaring: ik herroep de overeenkomst over de volgende dienst.\nDienst: ' + x.opdracht + '\nOpdrachtnummer: ' + x.id + '\nAkkoord gegeven op: ' + datumTekst(x.akkoord_tijd) + '\nNaam: ' + naam.waarde + '\nE-mail: ' + email.waarde,
        'Heeft u al betaald, dan krijgt u het bedrag binnen 14 dagen terug' + (x.start_direct ? ', min het deel dat wij op uw verzoek al hebben gedaan.' : '.')
      ]);
      mailStan(r, 'STOP: een klant heeft de opdracht herroepen', 'Een klant heeft een opdracht herroepen. Stop met het werk. Is er al betaald, betaal dan binnen 14 dagen terug.');
    });
    return terug();
  }

  function trekIn(r, f, terug) {
    const k = Object.hasOwn(SOORTEN, f.soort) ? f.soort : null;
    if (!k || !r[k] || r[k + '_ingetrokken']) return terug();
    dbm.transactie(db, () => {
      db.prepare('UPDATE akkoorden SET ' + k + '_ingetrokken = ? WHERE id = ?').run(nuIso(), r.id);
      notitie(r.aanvraag_id, (r.rol === 'klant' ? 'Klant' : 'Partner') + ' trok de toestemming voor gegevens over ' + SOORTEN[k] + ' in (opdrachtnummer ' + r.id + ').');
      dbm.log(db, ctx.klok, 'toestemming ingetrokken', 'nummer ' + r.id);
      mailKlant(r, 'intrekking', 'U heeft een toestemming ingetrokken', [
        'Wij hebben ontvangen dat u uw toestemming voor gegevens over uw ' + SOORTEN[k] + ' intrekt. Vanaf nu gebruiken wij die gegevens niet meer.',
        'Wat wij daarvoor al met uw toestemming hebben gedaan, blijft geldig.']);
      mailStan(r, 'Een toestemming is ingetrokken', 'Een klant of partner heeft een toestemming ingetrokken. Gebruik die gegevens niet meer. Welke het is, staat in beheer.');
    });
    return terug();
  }

  /* ---------------- /beheer ---------------- */
  const NAAM = { open: 'Wacht op akkoord', akkoord: 'Akkoord', herroepen: 'Herroepen' };
  const KLEUR = { open: 'nieuw', akkoord: 'klant', herroepen: 'verdacht' };

  function lijst(aanvraagId) { return db.prepare('SELECT * FROM akkoorden WHERE aanvraag_id = ? ORDER BY id').all(aanvraagId); }

  function blok(a, sessie) {
    const csrf = ctx.beheer.csrfVeld(sessie);
    const rijen = lijst(a.id);
    return h`<section class="kaart" id="akkoord"><h2>Opdracht en akkoord</h2>
      ${rijen.map((r) => {
        const oud = verlopen(r);
        const bericht = 'Goedendag, hierbij uw opdracht bij ' + WIE + '. Bekijk hem en geef akkoord via deze persoonlijke link: ' + link(r) + ' Groet, Stan';
        const ja = (k) => r[k] ? (r[k + '_ingetrokken'] ? 'INGETROKKEN op ' + leesbaar(r[k + '_ingetrokken']) : 'ja') : 'nee, niet gebruiken';
        const regels = [['Wie', r.naam + (r.rol === 'partner' ? ' (partner)' : '')], ['Opdracht', r.opdracht], r.rol === 'klant' ? ['Prijs', euro(r.prijs_centen)] : null, ['Nummer', r.id]]
          .concat(r.status === 'open' ? [['Geldig tot en met', datumTekst(r.verloopt)]] : [['Akkoord', leesbaar(r.akkoord_tijd)], ['Bevestiging naar', r.email],
            r.rol === 'klant' ? ['Beginnen', r.start_direct ? 'mag meteen' : 'pas na ' + dag(bedenktijdTot(r.akkoord_tijd))] : null,
            r.vraag_gezondheid ? ['Gezondheid', ja('gezondheid')] : null, r.vraag_geloof ? ['Geloof', ja('geloof')] : null, r.herroepen_tijd ? ['Herroepen', leesbaar(r.herroepen_tijd)] : null]).filter(Boolean);
        return h`<p><span class="badge ${oud ? 'gestopt' : KLEUR[r.status]}">${oud ? 'Link verlopen' : NAAM[r.status]}</span></p>
          <dl class="gegevens">${regels.map(([k, w]) => h`<dt>${k}</dt><dd>${w}</dd>`)}</dl>
          ${r.status === 'open' ? h`${oud ? '' : h`<label for="link-${r.id}">Persoonlijke link</label><div class="rij link-rij"><input type="text" id="link-${r.id}" readonly value="${link(r)}"><button type="button" class="licht" data-kopieer="link-${r.id}">Kopieer</button></div>
            <p class="rij">${r.rol === 'klant' && a.telefoon && a.telefoon_soort !== 'vast' ? h`<a class="knop wa" href="${berichten.waLink(a.telefoon, bericht)}" rel="noopener noreferrer">Stuur via WhatsApp</a>` : ''}</p>
            ${r.email ? h`<form method="post" action="/beheer/akkoord/${r.id}/mail" data-bevestig="De link mailen naar ${r.email}?">${csrf}<button type="submit" class="licht">Mail naar ${r.email}</button></form>` : ''}`}
            <form method="post" action="/beheer/akkoord/${r.id}/intrekken" data-bevestig="Deze link intrekken? Hij werkt dan niet meer.">${csrf}<p><button type="submit" class="gevaar">Link intrekken</button></p></form>`
            : h`<details><summary>Bewijs: wat er is aangevinkt</summary><ul>${JSON.parse(r.teksten).map((t) => h`<li>${t}</li>`)}</ul><details><summary>De voorwaarden van dat moment</summary><pre class="mail">${r.voorwaarden_tekst}</pre></details></details>`}`;
      })}
      <p><a class="knop${rijen.length ? ' licht' : ''}" href="/beheer/aanvraag/${a.id}/akkoord">${rijen.length ? 'Nog een akkoordlink maken' : 'Akkoordlink maken'}</a></p></section>`;
  }

  /* een voorstel voor omschrijving en prijs; Stan past het aan */
  function voorstel(a) {
    const n = nl(ctx.klok()).datum;
    const jaar = Number(n.slice(0, 4));
    const p = cfg.bedrijf.prijzen;
    const vt = Number(n.slice(5, 7)) >= 11 ? jaar + 1 : jaar;
    const m = {
      aangifte: ['Belastingaangifte over ' + (jaar - 1), p.aangifte], 'aangifte-senioren': ['Belastingaangifte over ' + (jaar - 1), p.aangifte],
      'eerste-baan': ['Eerste belastingaangifte over ' + (jaar - 1), p.eerste_baan], 'voorlopige-teruggave': ['Voorlopige teruggave ' + vt, p.voorlopige_teruggave],
      correctie: ['Correctie of late aangifte over ' + (jaar - 2), p.correctie], toeslagen: ['Toeslag aanvragen of wijzigen', p.toeslag]
    }[a.dienst];
    return m && m[1] ? { opdracht: m[0], prijs: String(m[1].bedrag) } : { opdracht: '', prijs: '' };
  }

  function maakPagina(res, sessie, a, w, fout) {
    const i = w || Object.assign({ naam: a.naam, email: a.email || '', vraag_gezondheid: 'ja', vraag_geloof: 'ja' }, voorstel(a));
    const prijzen = Object.values(cfg.bedrijf.prijzen).filter((x) => x && typeof x.bedrag === 'number');
    const aan = (k) => veilig(i[k] === 'ja' ? ' checked' : '');
    return ctx.beheer.pagina(res, sessie, 'Akkoordlink maken', 'aanvragen', h`<p><a href="/beheer/aanvraag/${a.id}">&larr; ${a.naam}</a></p><h1>Akkoordlink maken</h1>
      <form method="post" action="/beheer/aanvraag/${a.id}/akkoord" class="kaart">${ctx.beheer.csrfVeld(sessie)}
        <label for="ak-opdracht">Opdracht, zoals de klant hem ziet</label><input type="text" id="ak-opdracht" name="opdracht" required maxlength="160" value="${i.opdracht || ''}">
        <p class="klein">Controleer het jaar.</p>
        <label for="ak-prijs">Totaalprijs in euro's (met partner: voor samen)</label><input type="text" id="ak-prijs" name="prijs" required inputmode="decimal" value="${i.prijs || ''}">
        <details><summary>Prijzen op de site</summary><ul>${prijzen.map((x) => h`<li>${x.omschrijving}: € ${x.bedrag}${x.partner ? ', met partner € ' + x.partner : ''}</li>`)}</ul></details>
        <label for="ak-naam">Naam van de klant</label><input type="text" id="ak-naam" name="naam" required maxlength="80" value="${i.naam || ''}">
        <label for="ak-email">E-mailadres (mag leeg; de klant vult het dan zelf in)</label><input type="email" id="ak-email" name="email" maxlength="254" value="${i.email || ''}">
        <h2>Fiscale partner</h2><p class="klein">Alleen invullen als u ook voor de partner werkt. Die krijgt een eigen link en geeft zelf akkoord.</p>
        <label for="ak-pnaam">Naam van de partner</label><input type="text" id="ak-pnaam" name="partner_naam" maxlength="80" value="${i.partner_naam || ''}">
        <label for="ak-pemail">E-mailadres van de partner</label><input type="email" id="ak-pemail" name="partner_email" maxlength="254" value="${i.partner_email || ''}">
        <h2>Toestemming vragen voor</h2>
        <label><input type="checkbox" name="vraag_gezondheid" value="ja"${aan('vraag_gezondheid')}> Gezondheid (zorgkosten)</label>
        <label><input type="checkbox" name="vraag_geloof" value="ja"${aan('vraag_geloof')}> Geloof (giften aan een kerk of moskee)</label>
        <p><button type="submit">Link maken</button></p><p class="klein">Er wordt nog niets verstuurd. De link werkt ${GELDIG_DAGEN} dagen.</p></form>`, fout ? { melding: fout, fout: true, status: 422 } : {});
  }

  function maak(res, sessie, a, f) {
    const { centen } = require('./beheer');
    const opdracht = v.tekst(f.opdracht, 160).waarde;
    const prijs = centen(f.prijs);
    const naam = v.naam(f.naam);
    const email = v.email(f.email);
    const metPartner = !!(String(f.partner_naam || '').trim() || String(f.partner_email || '').trim());
    const pn = metPartner ? v.naam(f.partner_naam) : {};
    const pe = metPartner ? v.email(f.partner_email) : {};
    const fout = !opdracht ? 'Vul de opdracht in.' : !prijs ? 'Vul de prijs in, bijvoorbeeld 59 of 59,50.' : naam.fout || !naam.waarde ? 'Vul de naam van de klant in.' : email.fout ? 'Het e-mailadres klopt niet.'
      : metPartner && (pn.fout || !pn.waarde) ? 'Vul de naam van de partner in.' : pe.fout ? 'Het e-mailadres van de partner klopt niet.' : null;
    if (fout) return maakPagina(res, sessie, a, f, fout);
    const nu = nuIso();
    const tot = new Date(ctx.klok().getTime() + GELDIG_DAGEN * 864e5).toISOString();
    const zet = db.prepare(`INSERT INTO akkoorden (aanvraag_id, hoofd_id, rol, naam, email, opdracht, prijs_centen, vraag_gezondheid, vraag_geloof, aangemaakt, verloopt)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
    dbm.transactie(db, () => {
      const g = +(f.vraag_gezondheid === 'ja');
      const l = +(f.vraag_geloof === 'ja');
      const id = Number(zet.run(a.id, null, 'klant', naam.waarde, email.waarde || null, opdracht, prijs, g, l, nu, tot).lastInsertRowid);
      if (metPartner) zet.run(a.id, id, 'partner', pn.waarde, pe.waarde || null, opdracht, prijs, g, l, nu, tot);
      dbm.log(db, ctx.klok, 'akkoordlink gemaakt', 'nummer ' + id + (metPartner ? ', met partner' : ''));
    });
    return ctx.beheer.terug(res, '/beheer/aanvraag/' + a.id, 'akkoordlink');
  }

  function registreer() {
    const metAanvraag = (fn) => (req, res, url, s, m, f) => {
      const a = db.prepare('SELECT * FROM aanvragen WHERE id = ?').get(Number(m[1]));
      return a ? fn(res, s, a, f) : ctx.beheer.nietGevonden(res, s);
    };
    ctx.beheer.route('GET', /^\/beheer\/aanvraag\/(\d+)\/akkoord$/, metAanvraag((res, s, a) => maakPagina(res, s, a)));
    ctx.beheer.route('POST', /^\/beheer\/aanvraag\/(\d+)\/akkoord$/, metAanvraag(maak));
    const metOpen = (fn) => (req, res, url, s, m) => {
      const r = haal(m[1]);
      return r && r.status === 'open' ? fn(res, r) : ctx.beheer.nietGevonden(res, s);
    };
    ctx.beheer.route('POST', /^\/beheer\/akkoord\/(\d+)\/mail$/, metOpen((res, r) => {
      if (r.email && !verlopen(r)) mailLink(r);
      return ctx.beheer.terug(res, '/beheer/aanvraag/' + r.aanvraag_id, 'akkoordmail');
    }));
    /* de partnerlink gaat mee (hoofd_id, ON DELETE CASCADE), tenzij de partner al akkoord gaf */
    ctx.beheer.route('POST', /^\/beheer\/akkoord\/(\d+)\/intrekken$/, metOpen((res, r) => {
      dbm.transactie(db, () => {
        db.prepare("UPDATE akkoorden SET hoofd_id = NULL WHERE hoofd_id = ? AND status != 'open'").run(r.id);
        db.prepare('DELETE FROM akkoorden WHERE id = ?').run(r.id);
        dbm.log(db, ctx.klok, 'akkoordlink ingetrokken', 'nummer ' + r.id);
      });
      return ctx.beheer.terug(res, '/beheer/aanvraag/' + r.aanvraag_id, 'akkoordweg');
    }));
  }

  return { bekijk, verwerk, blok, registreer, lijst, link, token };
}

module.exports = { maakAkkoord, bedenktijdTot, TEKST };
