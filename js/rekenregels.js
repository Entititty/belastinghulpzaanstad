/*
 * rekenregels.js
 * De rekenregels achter de rekentools, los van de pagina.
 *
 * WAAROM APART
 * Dezelfde berekening wordt op drie plekken gebruikt: in de browser
 * (rekenhulp.js), voor de vaste tabellen in de HTML (scripts/rekentabellen.js)
 * en in de controle op de officiële rekenvoorbeelden
 * (scripts/check-rekenregels.js). Staat de formule op één plek, dan kunnen
 * de rekentool, de tabel en de controle niet uit elkaar lopen.
 *
 * DE CIJFERS
 * Komen uit data/fiscale-cijfers.json; cijfers() zet "€2.119" om in 2119 en
 * "13,73%" in 0.1373. Bij de jaarlijkse update volgen de rekentools en de
 * tabellen dus vanzelf.
 *
 * TWEE JAREN DOOR ELKAAR
 * De aangifte gaat over het jaar dat voorbij is (belastingjaar), een toeslag
 * over het lopende jaar (toeslagjaar). In "cijfers" staan de toeslagen en de
 * erf- en schenkbelasting daarom al op 2027 en de aangifte nog op 2026.
 * metArchief(data, 2026) geeft de bedragen van 2026 terug.
 *
 * BRONNEN
 * De formules komen uit de brochures van 2026; voor 2027 zijn alleen de
 * bedragen gewijzigd (bronnen per bedrag in fiscale-cijfers.json).
 * - Zorgtoeslag: "Berekening zorgtoeslag 2026" van Dienst Toeslagen.
 * - Huurtoeslag: "Berekening huurtoeslag 2026" van Dienst Toeslagen, en de
 *   Wet op de huurtoeslag (art. 13, 20 en 21) waar de brochure kort is.
 * - Inkomstenbelasting: de tarieven box 1 en de tabellen algemene
 *   heffingskorting en arbeidskorting 2026 van de Belastingdienst.
 * - Box 3: de berekening van het box 3-inkomen 2026 van de Belastingdienst.
 * - Kindgebonden budget: "Berekening kindgebonden budget 2026" van Dienst
 *   Toeslagen.
 * De rekenvoorbeelden uit de brochures en de randen van de tabellen staan in
 * check-rekenregels.js.
 *
 * Werkt in de browser (window.BHZRekenregels) en in Node (require).
 */
(function (root, maak) {
  var regels = maak();
  if (typeof module === 'object' && module.exports) module.exports = regels;
  else root.BHZRekenregels = regels;
})(this, function () {
  'use strict';

  // "€38.883" -> 38883, "35,75%" -> 0.3575, "€932,93" -> 932.93
  function getal(waarde) {
    var s = String(waarde).replace(/[€\s]/g, '');
    var pct = s.indexOf('%') !== -1;
    s = s.replace('%', '').replace(/\./g, '').replace(',', '.');
    var n = parseFloat(s);
    return pct ? n / 100 : n;
  }

  // de "cijfers" uit fiscale-cijfers.json als getallen
  function cijfers(lijst) {
    var C = {};
    Object.keys(lijst).forEach(function (k) {
      if (lijst[k] && lijst[k].waarde !== undefined) C[k] = getal(lijst[k].waarde);
    });
    return C;
  }

  // de cijfers met de bedragen van een eerder jaar erin (data.archief)
  function metArchief(data, jaar) {
    var C = cijfers(data.cijfers), oud = cijfers((data.archief || {})[jaar] || {});
    Object.keys(oud).forEach(function (k) { C[k] = oud[k]; });
    return C;
  }

  // Dienst Toeslagen betaalt per maand in hele euro's, naar beneden afgerond.
  // De kleine marge vangt afrondingsruis op (307,9999999 is 308).
  function heleEuroOmlaag(n) {
    return n <= 0 ? 0 : Math.floor(n + 1e-9);
  }

  /*
   * ZORGTOESLAG
   * invoer: {
   *   partner: true/false          toeslagpartner?
   *   inkomen: getal                (gezamenlijk) toetsingsinkomen per jaar
   *   partnerVerzekerd: true/false  is de partner verzekerd voor de Wet op de
   *                                 zorgtoeslag (standaard ja; nee: 50%)
   *   vermogenTeHoog: true/false
   * }
   * Alleen voor wie in Nederland woont; de woonlandfactor voor het
   * buitenland zit er bewust niet in.
   */
  function zorgtoeslag(C, inv) {
    var partner = !!inv.partner;
    var inkomen = Math.max(0, Number(inv.inkomen) || 0);
    var standaardpremie = C.zorgtoeslag_standaardpremie * (partner ? 2 : 1);
    var normpct = partner ? C.zorgtoeslag_normpercentage_partners : C.zorgtoeslag_normpercentage_alleenstaand;
    var drempel = C.zorgtoeslag_drempelinkomen;
    var normpremie = normpct * drempel + C.zorgtoeslag_afbouwpercentage * Math.max(0, inkomen - drempel);
    var grens = partner ? C.zorgtoeslag_inkomensgrens_partners : C.zorgtoeslag_inkomensgrens_alleenstaand;
    var vermogensgrens = partner ? C.zorgtoeslag_vermogensgrens_partners : C.zorgtoeslag_vermogensgrens_alleenstaand;
    var half = partner && inv.partnerVerzekerd === false;

    var uit = {
      standaardpremie: standaardpremie, normpremie: normpremie, drempelinkomen: drempel,
      inkomensgrens: grens, vermogensgrens: vermogensgrens, half: half,
      jaar: 0, maandExact: 0, maand: 0, reden: ''
    };
    if (inv.vermogenTeHoog) { uit.reden = 'vermogen'; return uit; }
    if (inkomen > grens) { uit.reden = 'inkomen'; return uit; }
    var jaar = Math.max(0, standaardpremie - normpremie) * (half ? 0.5 : 1);
    if (jaar <= 0) { uit.reden = 'inkomen'; return uit; }
    uit.jaar = jaar;
    uit.maandExact = jaar / 12;
    uit.maand = heleEuroOmlaag(jaar / 12);
    if (!uit.maand) uit.reden = 'inkomen';
    return uit;
  }

  /*
   * HUURTOESLAG
   * invoer: {
   *   kaleHuur: getal          per maand, zonder servicekosten (die tellen
   *                            sinds 2026 niet meer mee)
   *   personen: 1, 2 of 3      3 = drie of meer
   *   iemand21: true/false     is iemand in het huishouden 21 of ouder?
   *   kindOfHandicap: true/false  alleen van belang als iedereen jonger is
   *                            dan 21: dan geldt toch de gewone huurgrens
   *   inkomen: getal           rekeninkomen: de toetsingsinkomens van het hele
   *                            huishouden samen (kinderen onder 23 alleen
   *                            boven de vrijstelling)
   *   vermogenTeHoog: true/false
   * }
   * Stap 1 t/m 7 uit de brochure. De brochure laat jongeren onder 21 alleen
   * deel A berekenen; dat volgt vanzelf uit de lage huurgrens (gelijk aan de
   * kwaliteitskortingsgrens). De inkomenscorrectie geldt volgens art. 21 lid 2
   * van de wet voor elk huishouden, dus ook hier.
   */
  function huurtoeslag(C, inv) {
    var personen = Number(inv.personen) >= 3 ? 3 : Number(inv.personen) === 2 ? 2 : 1;
    var meer = personen > 1;
    var kaleHuur = Math.max(0, Number(inv.kaleHuur) || 0);
    var inkomen = Math.max(0, Number(inv.inkomen) || 0);
    var jongeren = inv.iemand21 === false && !inv.kindOfHandicap;

    var huurgrens = jongeren ? C.huurtoeslag_jongerengrens : C.huurtoeslag_rekenhuur_max;
    var rekenhuur = Math.min(kaleHuur, huurgrens);
    var basishuur = meer ? C.huurtoeslag_basishuur_meerpersoons : C.huurtoeslag_minimum_basishuur_eenpersoons;
    var kkg = C.huurtoeslag_kwaliteitskortingsgrens;
    var atg = personen >= 3 ? C.huurtoeslag_aftoppingsgrens_hoog : C.huurtoeslag_aftoppingsgrens_laag;
    var ijkpunt = meer ? C.huurtoeslag_inkomensijkpunt_meerpersoons : C.huurtoeslag_inkomensijkpunt_eenpersoons;
    var afbouw = meer ? C.huurtoeslag_afbouwpercentage_meerpersoons : C.huurtoeslag_afbouwpercentage_eenpersoons;

    var a = Math.max(0, Math.min(rekenhuur, kkg) - basishuur);
    var b = rekenhuur > kkg ? C.huurtoeslag_vergoeding_tot_aftoppingsgrens * (Math.min(rekenhuur, atg) - kkg) : 0;
    var c = rekenhuur > atg ? C.huurtoeslag_vergoeding_boven_aftoppingsgrens * (rekenhuur - atg) : 0;
    var d = Math.max(0, inkomen - ijkpunt) * afbouw / 12;
    var bruto = a + b + c;

    var uit = {
      rekenhuur: rekenhuur, huurgrens: huurgrens, boven_huurgrens: kaleHuur > huurgrens,
      basishuur: basishuur, kwaliteitskortingsgrens: kkg, aftoppingsgrens: atg,
      ijkpunt: ijkpunt, afbouw: afbouw, jongeren: jongeren, personen: personen,
      a: a, b: b, c: c, d: d,
      // tot dit inkomen is er bij deze huur nog minstens 1 euro per maand, zoals in de tabellen
      nulpunt: bruto > 1 ? ijkpunt + (bruto - 1) * 12 / afbouw : 0,
      maandExact: 0, maand: 0, jaar: 0, reden: ''
    };
    if (inv.vermogenTeHoog) { uit.reden = 'vermogen'; return uit; }
    if (rekenhuur <= basishuur) { uit.reden = 'huur'; return uit; }
    var totaal = bruto - d;
    if (totaal <= 0) { uit.reden = 'inkomen'; return uit; }
    uit.maandExact = totaal;
    uit.maand = heleEuroOmlaag(totaal);
    uit.jaar = uit.maand * 12;
    if (!uit.maand) uit.reden = 'inkomen';
    return uit;
  }

  /*
   * INKOMSTENBELASTING BOX 1, voor wie de AOW-leeftijd nog niet heeft
   * Tarieven en de tabellen algemene heffingskorting en arbeidskorting 2026
   * van de Belastingdienst. De schijfgrenzen in die tabellen ("vanaf € 11.966")
   * en de formules ("- € 11.965") staan hier zoals daar.
   */
  function box1(C, inkomen) {
    var g1 = C.box1_schijf1_grens, g2 = C.box1_schijf2_grens;
    return Math.min(inkomen, g1) * C.box1_schijf1_tarief +
      Math.max(0, Math.min(inkomen, g2) - g1) * C.box1_schijf2_tarief +
      Math.max(0, inkomen - g2) * C.box1_schijf3_tarief;
  }

  function algemeneHeffingskorting(C, verzamelinkomen) {
    if (verzamelinkomen <= C.ahk_afbouwgrens) return C.algemene_heffingskorting_max;
    return Math.max(0, C.algemene_heffingskorting_max - C.ahk_afbouwpercentage * (verzamelinkomen - C.ahk_afbouwgrens));
  }

  function arbeidskorting(C, arbeidsinkomen) {
    var ai = arbeidsinkomen;
    if (ai <= 0) return 0;
    if (ai <= C.arbeidskorting_grens1) return C.arbeidskorting_pct1 * ai;
    if (ai <= C.arbeidskorting_grens2) return C.arbeidskorting_bedrag2 + C.arbeidskorting_pct2 * (ai - C.arbeidskorting_grens1);
    if (ai <= C.arbeidskorting_grens3) return C.arbeidskorting_bedrag3 + C.arbeidskorting_pct3 * (ai - C.arbeidskorting_grens2);
    return Math.max(0, C.arbeidskorting_max - C.arbeidskorting_afbouwpercentage * (ai - C.arbeidskorting_grens3));
  }

  /*
   * BELASTINGTERUGGAVE voor wie alleen loon heeft
   * invoer: { loon: fiscaal loon (loon voor de loonheffing, alle werkgevers samen),
   *           ingehouden: ingehouden loonheffing, aow: true/false }
   * Verschuldigd = box 1 min de heffingskortingen, nooit minder dan nul: een
   * heffingskorting verlaagt alleen de belasting die er is. Zonder
   * aftrekposten, ander inkomen of box 3.
   */
  function belastingteruggave(C, inv) {
    var loon = Math.max(0, Number(inv.loon) || 0);
    var ingehouden = Math.max(0, Number(inv.ingehouden) || 0);
    var heffing = box1(C, loon);
    var ahk = algemeneHeffingskorting(C, loon);
    var ak = arbeidskorting(C, loon);
    var kortingen = Math.min(heffing, ahk + ak);
    var verschuldigd = heffing - kortingen;
    return {
      reden: inv.aow ? 'aow' : '',
      heffing: heffing, ahk: ahk, ak: ak, kortingen: kortingen,
      verschuldigd: verschuldigd, ingehouden: ingehouden,
      verschil: inv.aow ? 0 : ingehouden - verschuldigd
    };
  }

  /*
   * ERFBELASTING EN SCHENKBELASTING
   * invoer: { soort: 'erf' of 'schenk', relatie, bedrag }
   * Belastbaar is het bedrag min de vrijstelling. Daarover het lage tarief tot
   * de schijfgrens en het hoge daarboven (vrijstellingen en tarieven van
   * de Belastingdienst). Per relatie: [sleutel van de vrijstelling, tariefgroep].
   * Groep 1: partner en kinderen; 1a: kleinkinderen en verder; 2: de rest,
   * ook ouders, broers en zussen.
   */
  var ERFSCHENK = {
    erf: {
      partner: ['erf_vrijstelling_partner', '1'],
      kind: ['erf_vrijstelling_kind', '1'],
      'kind-beperking': ['erf_vrijstelling_kind_beperking', '1'],
      kleinkind: ['erf_vrijstelling_kind', '1a'],
      achterkleinkind: ['erf_vrijstelling_overig', '1a'],
      ouder: ['erf_vrijstelling_ouders', '2'],
      overig: ['erf_vrijstelling_overig', '2']
    },
    schenk: {
      kind: ['schenk_vrijstelling_kind', '1'],
      'kind-eenmalig': ['schenk_vrijstelling_kind_eenmalig', '1'],
      'kind-studie': ['schenk_vrijstelling_studie', '1'],
      kleinkind: ['erf_vrijstelling_overig', '1a'],
      overig: ['erf_vrijstelling_overig', '2']
    }
  };

  function erfschenkbelasting(C, inv) {
    var regel = (ERFSCHENK[inv.soort] || {})[inv.relatie];
    if (!regel) throw new Error('onbekende relatie: ' + inv.soort + '/' + inv.relatie);
    var bedrag = Math.max(0, Number(inv.bedrag) || 0);
    var vrijstelling = C[regel[0]];
    var groep = regel[1];
    var laagPct = C['erfschenk_tarief_groep' + groep + '_laag'];
    var hoogPct = C['erfschenk_tarief_groep' + groep + '_hoog'];
    var grens = C.erfschenk_schijfgrens;
    var belastbaar = Math.max(0, bedrag - vrijstelling);
    var laag = Math.min(belastbaar, grens) * laagPct;
    var hoog = Math.max(0, belastbaar - grens) * hoogPct;
    return {
      vrijstelling: vrijstelling, belastbaar: belastbaar, groep: groep, grens: grens,
      tariefLaag: laagPct, tariefHoog: hoogPct, laag: laag, hoog: hoog, belasting: laag + hoog
    };
  }

  /*
   * AFTREK SPECIFIEKE ZORGKOSTEN
   * invoer: { partner: hele jaar een fiscale partner, drempelinkomen (samen),
   *           aow: u of uw partner op 1 januari de AOW-leeftijd,
   *           behandeling: genees- en heelkundige hulp (huisarts, tandarts,
   *             fysiotherapie...), ziekenbezoek: reiskosten ziekenbezoek,
   *           verhoogbaar: medicijnen, hulpmiddelen, vervoer, dieet, extra
   *             gezinshulp, kleding en beddengoed }
   * Volgorde uit het Handboek (17.4): eerst de verhoging (40% of 113%) over
   * de verhoogbare kosten, als het drempelinkomen niet hoger is dan de grens;
   * dan behandeling en ziekenbezoek erbij; dan de drempel eraf.
   */
  function zorgkostenDrempel(C, partner, inkomen) {
    if (inkomen <= (partner ? C.zorgkosten_drempel_grens_partners : C.zorgkosten_drempel_grens_alleen)) {
      return partner ? C.zorgkosten_drempel_vast_partners : C.zorgkosten_drempel_vast_alleen;
    }
    if (inkomen <= C.zorgkosten_drempel_grens_hoog) return C.zorgkosten_drempel_pct * inkomen;
    return C.zorgkosten_drempel_bedrag_hoog + C.zorgkosten_drempel_pct_hoog * (inkomen - C.zorgkosten_drempel_grens_hoog);
  }

  function zorgkosten(C, inv) {
    var inkomen = Math.max(0, Number(inv.drempelinkomen) || 0);
    var verhoogbaar = Math.max(0, Number(inv.verhoogbaar) || 0);
    var behandeling = Math.max(0, Number(inv.behandeling) || 0);
    var ziekenbezoek = Math.max(0, Number(inv.ziekenbezoek) || 0);
    var verhogingPct = inkomen <= C.zorgkosten_verhoging_grens ? (inv.aow ? C.zorgkosten_verhoging_pct_aow : C.zorgkosten_verhoging_pct) : 0;
    var verhoging = verhoogbaar * verhogingPct;
    var totaal = verhoogbaar + verhoging + behandeling + ziekenbezoek;
    var drempel = zorgkostenDrempel(C, !!inv.partner, inkomen);
    return {
      verhoogbaar: verhoogbaar, verhogingPct: verhogingPct, verhoging: verhoging,
      behandeling: behandeling, ziekenbezoek: ziekenbezoek, totaal: totaal,
      drempel: drempel, aftrek: Math.max(0, totaal - drempel)
    };
  }

  /*
   * BOX 3 (forfaitair, vermogen op 1 januari)
   * invoer: { partner: het hele jaar een fiscale partner, bank: banktegoeden,
   *           overig: beleggingen en andere bezittingen, schulden: schulden in
   *           box 3 (niet de eigenwoningschuld), verdeling: deel van de
   *           grondslag bij de eerste partner (standaard de helft) }
   * Stappen van belastingdienst.nl, "Hoe is het box 3-inkomen op mijn
   * voorlopige aanslag 2026 berekend?". De tekst daar zegt "rond af op 3
   * decimalen", maar alle vijf rekenvoorbeelden kappen het percentage af op 2
   * decimalen en ronden de bedragen naar beneden af. Zo rekenen wij ook: dan
   * komen we op de euro uit op hun voorbeelden (check-rekenregels.js).
   */
  function omlaag(n) { return Math.floor(n + 1e-6); }

  function box3(C, inv) {
    var partner = !!inv.partner;
    var bank = Math.max(0, Number(inv.bank) || 0);
    var overig = Math.max(0, Number(inv.overig) || 0);
    var schulden = Math.max(0, Number(inv.schulden) || 0);
    var drempel = C.box3_schuldendrempel_alleenstaand * (partner ? 2 : 1);
    var aftrekbareSchulden = Math.max(0, schulden - drempel);
    // stap 1: het fictieve rendement
    var rendement = omlaag(bank * C.box3_forfait_spaargeld + overig * C.box3_forfait_beleggingen -
      aftrekbareSchulden * C.box3_forfait_schulden);
    // stap 2 en 3: de grondslag, en wat boven het heffingsvrij vermogen uitkomt
    var grondslag = bank + overig - aftrekbareSchulden;
    var heffingvrij = partner ? C.box3_heffingvrij_partners : C.box3_heffingvrij_alleenstaand;
    var boven = Math.max(0, grondslag - heffingvrij);
    // stap 4 tot 6, per persoon: aandeel in procenten, voordeel, belasting
    var delen = partner ? [Number(inv.verdeling === undefined ? 0.5 : inv.verdeling)] : [1];
    if (partner) delen.push(1 - delen[0]);
    var personen = delen.map(function (d) {
      if (rendement <= 0 || boven <= 0 || grondslag <= 0) return { grondslag: boven * d, pct: 0, voordeel: 0, belasting: 0 };
      var pct = Math.floor(boven * d / grondslag * 10000 + 1e-6) / 100;
      var voordeel = omlaag(rendement * pct / 100);
      return { grondslag: boven * d, pct: pct, voordeel: voordeel, belasting: omlaag(voordeel * C.box3_tarief) };
    });
    return {
      drempel: drempel, aftrekbareSchulden: aftrekbareSchulden, rendement: rendement,
      grondslag: grondslag, heffingvrij: heffingvrij, boven: boven, personen: personen,
      voordeel: personen.reduce(function (s, p) { return s + p.voordeel; }, 0),
      belasting: personen.reduce(function (s, p) { return s + p.belasting; }, 0)
    };
  }

  /*
   * KINDGEBONDEN BUDGET
   * invoer: { partner: toeslagpartner, inkomen: (gezamenlijk) toetsingsinkomen,
   *           jong: kinderen tot 12, k12: kinderen van 12 t/m 15,
   *           k16: kinderen van 16 en 17, vermogenTeHoog }
   * De vijf stappen uit "Berekening kindgebonden budget 2026" van Dienst
   * Toeslagen: het maximum uit de tabel (1 kind, 2 kinderen, plus een bedrag
   * vanaf het 3e kind), de verhoging voor kinderen van 12 en ouder, en 8,05% van
   * het inkomen boven de grens eraf. Per maand in hele euro's, naar beneden.
   */
  function kindgebondenBudget(C, inv) {
    var partner = !!inv.partner;
    var jong = Math.max(0, Math.floor(Number(inv.jong) || 0));
    var k12 = Math.max(0, Math.floor(Number(inv.k12) || 0));
    var k16 = Math.max(0, Math.floor(Number(inv.k16) || 0));
    var kinderen = jong + k12 + k16;
    var inkomen = Math.max(0, Number(inv.inkomen) || 0);
    var max = 0;
    if (kinderen === 1) max = partner ? C.kindgebonden_budget_1_kind_partner : C.kindgebonden_budget_1_kind_alleen;
    if (kinderen >= 2) {
      max = (partner ? C.kindgebonden_budget_2_kinderen_partner : C.kindgebonden_budget_2_kinderen_alleen) +
        (kinderen - 2) * C.kindgebonden_budget_vanaf_3e_kind;
    }
    var verhoging = k12 * C.kindgebonden_budget_verhoging_12_15 + k16 * C.kindgebonden_budget_verhoging_16_17;
    var grens = partner ? C.kindgebonden_budget_inkomensgrens_partners : C.kindgebonden_budget_inkomensgrens_alleen;
    var vermindering = Math.max(0, inkomen - grens) * C.kindgebonden_budget_afbouw;
    var jaar = Math.max(0, max + verhoging - vermindering);
    var reden = '';
    if (!kinderen) reden = 'kinderen';
    else if (inv.vermogenTeHoog) { reden = 'vermogen'; jaar = 0; }
    else if (!jaar) reden = 'inkomen';
    return {
      kinderen: kinderen, max: max, verhoging: verhoging, grens: grens, vermindering: vermindering,
      jaar: jaar, maand: heleEuroOmlaag(jaar / 12), reden: reden,
      // het inkomen waarboven er niets meer is
      nulpunt: kinderen ? grens + (max + verhoging) / C.kindgebonden_budget_afbouw : 0
    };
  }

  /*
   * KINDEROPVANGTOESLAG
   * invoer: { inkomen: (gezamenlijk) toetsingsinkomen per jaar,
   *           kinderen: [{ soort: 'dagopvang' | 'bso' | 'gastouder',
   *                        uren: opvanguren per maand volgens het contract,
   *                        uurprijs: wat de opvang per uur rekent }] }
   * De 7 stappen uit "Berekening kinderopvangtoeslag 2026" van Dienst
   * Toeslagen: de uurprijs tot het maximumuurtarief (fiscale-cijfers.json),
   * hoogstens 230 uur per maand per kind, het 1e kind is het kind met de meeste
   * uren (bij gelijke uren de hoogste kosten), en per kind het percentage uit de
   * tabel. Per maand in hele euro's, naar beneden afgerond.
   * Niet in deze rekenregel: het maximum aan uren als u of uw partner niet het
   * hele jaar werkt (230 x het aantal gewerkte maanden).
   *
   * DE TABELLEN
   * Bijlage I bij het Besluit kinderopvangtoeslag. 2027: Staatsblad 2026, 391
   * (vervangt de tabel uit Staatsblad 2026, 308). 2026: Staatscourant 2025,
   * 32215, gelijk aan de tabel in de brochure van 2026. Standaard telt
   * KOT_JAAR; met inv.jaar rekent u een eerder jaar na. Per rij: toetsingsinkomen tot en met, percentage 1e kind,
   * percentage 2e en volgende kind. Bij de jaarlijkse update aanvullen
   * (docs/jaarlijkse-update.md).
   */
  var KOT_TABELLEN = {
    2026: [
      [24149, 96.0, 96.0],
      [25756, 96.0, 96.0],
      [27363, 96.0, 96.0],
      [28973, 96.0, 96.0],
      [30579, 96.0, 96.0],
      [32189, 96.0, 96.0],
      [33795, 96.0, 96.0],
      [35400, 96.0, 96.0],
      [37129, 96.0, 96.0],
      [38855, 96.0, 96.0],
      [40586, 96.0, 96.0],
      [42313, 96.0, 96.0],
      [44046, 96.0, 96.0],
      [45776, 96.0, 96.0],
      [47546, 96.0, 96.0],
      [49318, 96.0, 96.0],
      [51092, 96.0, 96.0],
      [52864, 96.0, 96.0],
      [54641, 96.0, 96.0],
      [56412, 96.0, 96.0],
      [58184, 95.5, 95.6],
      [59957, 94.8, 95.6],
      [61895, 93.9, 95.6],
      [65695, 92.4, 95.6],
      [69492, 91.6, 95.2],
      [73292, 90.5, 94.6],
      [77094, 88.2, 94.2],
      [80891, 85.9, 93.9],
      [84693, 83.7, 93.2],
      [88491, 81.2, 92.7],
      [92291, 78.9, 92.2],
      [96091, 76.7, 91.5],
      [99889, 74.3, 90.9],
      [103694, 72.1, 90.5],
      [107492, 69.6, 90.2],
      [111290, 67.3, 89.5],
      [115090, 65.1, 89.1],
      [118963, 62.7, 88.6],
      [122857, 60.6, 87.9],
      [126747, 58.5, 87.4],
      [130638, 56.4, 87.0],
      [134527, 54.2, 86.7],
      [138420, 52.3, 86.0],
      [142312, 50.4, 85.4],
      [146205, 48.5, 85.0],
      [150092, 46.5, 84.4],
      [153982, 44.5, 84.0],
      [157877, 42.5, 83.3],
      [161766, 40.5, 82.7],
      [165657, 38.5, 81.7],
      [169547, 36.5, 81.4],
      [173440, 36.5, 80.6],
      [177335, 36.5, 79.7],
      [181223, 36.5, 79.1],
      [185114, 36.5, 78.2],
      [189002, 36.5, 77.7],
      [192896, 36.5, 76.9],
      [196789, 36.5, 76.2],
      [200681, 36.5, 75.5],
      [204571, 36.5, 74.5],
      [208458, 36.5, 74.0],
      [212353, 36.5, 73.3],
      [216242, 36.5, 72.5],
      [220134, 36.5, 71.8],
      [224026, 36.5, 71.2],
      [227915, 36.5, 70.4],
      [231807, 36.5, 69.6],
      [235697, 36.5, 69.1],
      [Infinity, 36.5, 68.2]
    ],
    2027: [
      [24987, 96.0, 96.0],
      [26650, 96.0, 96.0],
      [28312, 96.0, 96.0],
      [29978, 96.0, 96.0],
      [31640, 96.0, 96.0],
      [33306, 96.0, 96.0],
      [34968, 96.0, 96.0],
      [36628, 96.0, 96.0],
      [38417, 96.0, 96.0],
      [40203, 96.0, 96.0],
      [41994, 96.0, 96.0],
      [43781, 96.0, 96.0],
      [45574, 96.0, 96.0],
      [47364, 96.0, 96.0],
      [49196, 96.0, 96.0],
      [51029, 96.0, 96.0],
      [52865, 96.0, 96.0],
      [54698, 96.0, 96.0],
      [56537, 96.0, 96.0],
      [58369, 96.0, 96.0],
      [60203, 96.0, 96.0],
      [62038, 96.0, 96.0],
      [64043, 96.0, 96.0],
      [67975, 96.0, 96.0],
      [71903, 96.0, 96.0],
      [75835, 95.6, 96.0],
      [79769, 93.3, 95.7],
      [83698, 91.0, 95.4],
      [87632, 88.8, 94.7],
      [91562, 86.3, 94.2],
      [95493, 84.0, 93.7],
      [99425, 81.8, 93.0],
      [103355, 79.4, 92.4],
      [107292, 77.2, 92.0],
      [111222, 74.7, 91.7],
      [115152, 72.4, 91.0],
      [119084, 70.2, 90.6],
      [123091, 67.8, 90.1],
      [127120, 65.7, 89.4],
      [131145, 63.6, 88.9],
      [135171, 61.5, 88.5],
      [139195, 59.3, 88.2],
      [143223, 57.4, 87.5],
      [147250, 55.5, 86.9],
      [151278, 53.6, 86.5],
      [155300, 51.6, 85.9],
      [159325, 49.6, 85.5],
      [163355, 47.6, 84.8],
      [167379, 45.6, 84.2],
      [171405, 43.6, 83.2],
      [175430, 41.6, 82.9],
      [179458, 39.6, 82.1],
      [183489, 39.1, 81.2],
      [187511, 39.1, 80.6],
      [191537, 39.1, 79.7],
      [195560, 39.1, 79.2],
      [199589, 39.1, 78.4],
      [203618, 39.1, 77.7],
      [207645, 39.1, 77.0],
      [211670, 39.1, 76.0],
      [215691, 39.1, 75.5],
      [219722, 39.1, 74.8],
      [223746, 39.1, 74.0],
      [227773, 39.1, 73.3],
      [231800, 39.1, 72.7],
      [235824, 39.1, 71.9],
      [239851, 39.1, 71.1],
      [243876, 39.1, 70.6],
      [Infinity, 39.1, 69.7]
    ]
  };
  var KOT_JAAR = 2027;
  var KOT_TABEL = KOT_TABELLEN[KOT_JAAR];

  function kinderopvangPercentage(inkomen, volgend, jaar) {
    var T = KOT_TABELLEN[jaar || KOT_JAAR];
    for (var i = 0; i < T.length; i++) {
      if (inkomen <= T[i][0]) return T[i][volgend ? 2 : 1] / 100;
    }
    return T[T.length - 1][volgend ? 2 : 1] / 100;
  }

  function kinderopvangtoeslag(C, inv) {
    var inkomen = Math.max(0, Number(inv.inkomen) || 0);
    var maxPrijs = { dagopvang: C.kinderopvang_uurtarief_dagopvang, bso: C.kinderopvang_uurtarief_bso, gastouder: C.kinderopvang_uurtarief_gastouder };
    var kinderen = (inv.kinderen || []).map(function (k, i) {
      var max = maxPrijs[k.soort] || C.kinderopvang_uurtarief_dagopvang;
      var gevraagd = Math.max(0, Number(k.uurprijs) || 0);
      var uurprijs = Math.min(gevraagd, max);
      var urenOpgegeven = Math.max(0, Number(k.uren) || 0);
      var uren = Math.min(urenOpgegeven, 230);
      return { nr: i, soort: k.soort, uurprijs: uurprijs, maxUurprijs: max, boven_max: gevraagd > max,
               uren: uren, boven_230: urenOpgegeven > 230, kosten: uren * uurprijs };
    }).filter(function (k) { return k.kosten > 0; });
    // stap 3: het 1e kind heeft de meeste uren; bij gelijke uren de hoogste kosten
    var volgorde = kinderen.slice().sort(function (a, b) { return b.uren - a.uren || b.kosten - a.kosten || a.nr - b.nr; });
    volgorde.forEach(function (k, i) {
      k.eerste = i === 0;
      k.percentage = kinderopvangPercentage(inkomen, i > 0, inv.jaar);
      k.toeslag = k.kosten * k.percentage;
    });
    var maandExact = kinderen.reduce(function (s, k) { return s + k.toeslag; }, 0);
    return {
      inkomen: inkomen, kinderen: kinderen, maandExact: maandExact,
      maand: heleEuroOmlaag(maandExact), jaar: heleEuroOmlaag(maandExact) * 12,
      percentage1: kinderopvangPercentage(inkomen, false, inv.jaar), percentage2: kinderopvangPercentage(inkomen, true, inv.jaar),
      tabeljaar: inv.jaar || KOT_JAAR, reden: kinderen.length ? '' : 'kinderen'
    };
  }

  /*
   * BELASTING MET AOW EN PENSIOEN (het hele jaar de AOW-leeftijd)
   * invoer: { aow, pensioen, loon: bruto per jaar (loon voor de loonheffing),
   *           ingehouden: ingehouden loonheffing van alle jaaropgaven samen,
   *           alleenstaand: AOW voor alleenstaanden, voor1946: geboren vóór 1946 }
   * Tarief en kortingen uit de tabellen 2026 van de Belastingdienst voor wie
   * het hele jaar de AOW-leeftijd heeft. Alleen box 1; het verzamelinkomen is
   * hier dus het inkomen uit AOW, pensioen en loon.
   */
  function ouderenkorting(C, verzamelinkomen) {
    // zoals rekentool ouderenkorting: rechte lijn naar nul bij het nulpunt (2026: 15%)
    var max = C.ouderenkorting_max, grens = C.ouderenkorting_afbouwgrens, nul = C.ouderenkorting_nulpunt;
    if (verzamelinkomen <= grens) return max;
    return Math.max(0, max * (nul - verzamelinkomen) / (nul - grens));
  }

  function arbeidskortingAow(C, ai) {
    // de tabel zet hem vanaf €132.921 op nul; de formule komt daar op €1,81
    if (ai <= 0 || ai >= C.arbeidskorting_aow_nul_vanaf) return 0;
    if (ai <= C.arbeidskorting_grens1) return C.arbeidskorting_aow_pct1 * ai;
    if (ai <= C.arbeidskorting_grens2) return C.arbeidskorting_aow_bedrag2 + C.arbeidskorting_aow_pct2 * (ai - C.arbeidskorting_grens1);
    if (ai <= C.arbeidskorting_grens3) return C.arbeidskorting_aow_bedrag3 + C.arbeidskorting_aow_pct3 * (ai - C.arbeidskorting_grens2);
    return Math.max(0, C.arbeidskorting_aow_max - C.arbeidskorting_aow_afbouwpercentage * (ai - C.arbeidskorting_grens3));
  }

  function aowBelasting(C, inv) {
    var aow = Math.max(0, Number(inv.aow) || 0);
    var pensioen = Math.max(0, Number(inv.pensioen) || 0);
    var loon = Math.max(0, Number(inv.loon) || 0);
    var inkomen = aow + pensioen + loon;
    var g1 = inv.voor1946 ? C.box1_aow_schijf1_grens_voor_1946 : C.box1_schijf1_grens, g2 = C.box1_schijf2_grens;
    var heffing = Math.min(inkomen, g1) * C.box1_aow_schijf1_tarief +
      Math.max(0, Math.min(inkomen, g2) - g1) * C.box1_schijf2_tarief +
      Math.max(0, inkomen - g2) * C.box1_schijf3_tarief;
    var ahk = inkomen <= C.ahk_afbouwgrens ? C.ahk_aow_max
      : Math.max(0, C.ahk_aow_max - C.ahk_aow_afbouwpercentage * (inkomen - C.ahk_afbouwgrens));
    var ok = ouderenkorting(C, inkomen);
    var aok = inv.alleenstaand ? C.ouderenkorting_alleenstaande : 0;
    var ak = arbeidskortingAow(C, loon);
    var kortingen = Math.min(heffing, ahk + ok + aok + ak);
    var verschuldigd = heffing - kortingen;
    var ingehouden = Math.max(0, Number(inv.ingehouden) || 0);
    return {
      inkomen: inkomen, grens1: g1, heffing: heffing, ahk: ahk, ouderenkorting: ok, alleenstaand: aok, ak: ak,
      kortingen: kortingen, verschuldigd: verschuldigd, ingehouden: ingehouden, verschil: ingehouden - verschuldigd
    };
  }

  /*
   * GIFTENAFTREK
   * invoer: { inkomen: (gezamenlijk) drempelinkomen, gewoon: gewone giften,
   *           gewoonCultureel: daarvan aan een culturele ANBI, periodiek:
   *           periodieke giften, periodiekCultureel: daarvan cultureel }
   * Zoals de voorbeelden van belastingdienst.nl ("Voorbeelden berekening giften
   * aan een culturele ANBI"): de verhoging van 25% (samen hoogstens €1.250, eerst
   * over de periodieke giften) komt bij de giften én bij het maximum van 10%.
   * Periodieke giften: geen drempel en geen maximum van 10%.
   */
  function giftenaftrek(C, inv) {
    var inkomen = Math.max(0, Number(inv.inkomen) || 0);
    var gewoon = Math.max(0, Number(inv.gewoon) || 0);
    var periodiek = Math.max(0, Number(inv.periodiek) || 0);
    var gc = Math.min(gewoon, Math.max(0, Number(inv.gewoonCultureel) || 0));
    var pc = Math.min(periodiek, Math.max(0, Number(inv.periodiekCultureel) || 0));
    var vp = Math.min(C.giften_cultureel_max, pc * C.giften_cultureel_pct);
    var vg = Math.min(C.giften_cultureel_max - vp, gc * C.giften_cultureel_pct);
    var drempel = Math.max(C.giften_drempel_minimum, inkomen * C.giften_drempel_pct);
    var maximum = inkomen * C.giften_maximum_pct;
    var gewoonAftrek = gewoon ? Math.max(0, Math.min(gewoon + vg - drempel, maximum + vg)) : 0;
    var periodiekAftrek = Math.min(periodiek, C.giften_periodiek_max) + vp;
    return {
      drempel: drempel, maximum: maximum, verhogingGewoon: vg, verhogingPeriodiek: vp,
      gewoonAftrek: gewoonAftrek, periodiekAftrek: periodiekAftrek,
      boven: gewoon + vg - drempel > maximum + vg,
      aftrek: gewoonAftrek + periodiekAftrek
    };
  }

  return {
    giftenaftrek: giftenaftrek,
    aowBelasting: aowBelasting, ouderenkorting: ouderenkorting, arbeidskortingAow: arbeidskortingAow,
    kindgebondenBudget: kindgebondenBudget,
    kinderopvangtoeslag: kinderopvangtoeslag, kinderopvangPercentage: kinderopvangPercentage, KOT_TABEL: KOT_TABEL, KOT_TABELLEN: KOT_TABELLEN, metArchief: metArchief,
    box3: box3,
    zorgkosten: zorgkosten, zorgkostenDrempel: zorgkostenDrempel,
    erfschenkbelasting: erfschenkbelasting,
    getal: getal, cijfers: cijfers, heleEuroOmlaag: heleEuroOmlaag,
    zorgtoeslag: zorgtoeslag, huurtoeslag: huurtoeslag,
    box1: box1, algemeneHeffingskorting: algemeneHeffingskorting, arbeidskorting: arbeidskorting,
    belastingteruggave: belastingteruggave
  };
});
