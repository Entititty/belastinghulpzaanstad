# Changelog — SEO/Performance audit

Branch: `seo-performance-audit`. Wijzigingen n.a.v. `AUDIT.md`, per logische stap.
Ontwerp en merkstem blijven ongemoeid. Contentwijzigingen zijn voorstellen.

---

## 2026-07-23

### Onderzoek & rapport
- **AUDIT.md** geschreven (Fase 3): snelheid/CWV, technische SEO, on-page SEO, GEO.
- **Herprioritering** (jouw akkoord): expert-auteur → P1 (YMYL), consent → nieuw P1, priceRange-regel (verwijderen bij mismatch i.p.v. gelijktrekken).
- **§7 Overlap-analyse stadspagina's** toegevoegd: gemeten % unieke bodytekst per pagina (zaandam/assendelft 18%, krommenie 22%, zaandijk 25%; overige 40-49%). Doorway-risico. Per prioriteitspagina 3-5 lokale contentideeën voorgesteld. **Wacht op reactie** vóór contentwijziging.
- **§8 Consent/privacy** toegevoegd: trackers laden zonder toestemming, geen CMP, dode Privacybeleid-link, geen privacypagina. Oplossing voorgesteld. **Wacht op reactie** vóór implementatie.
- **§9 Auteur-voorstel** toegevoegd: `Person`-schema-structuur; tekst/gegevens komen van de eigenaar.

### Uitgevoerd deze ronde (branch `seo-performance-audit`)
Elke wijziging als aparte commit; na elke wijziging JSON-LD/HTML-sanitycheck gedraaid.

1. **Mojibake** — `â‚¬`→`€` (37×), `â€"`→`—` (8×), `Ã©Ã©`→`éé` (1×) in 9 stadspagina's; 36 JSON-LD-blokken geverifieerd valide.
2. **robots.txt** — ongeldige `Sitemap: …/llms.txt` verwijderd.
3. **datePublished** — toegevoegd aan 22 blog-Article-schema's; datum afgeleid uit eerste git-commit (aantoonbaar), afgetopt op dateModified; 132 JSON-LD-blokken valide.
4. **WebSite + Organization** — schema (met logo, publisher-ref) op homepage; 5 blokken valide.
5. **llms.txt** — 9 nieuwe artikelen + 2 rekentools + EN-sectie; zorgtoeslag-cijfer + huurtoeslag-2026 FAQ; 40 links geverifieerd.
6. **Interne links `/diensten/`** — van ~5 naar 11 linkers (5 contextuele links in aangifte-artikelen).
7. **Fonts self-hosten** — Google Fonts weg; 2 self-hosted variabele woff2 (149,8 KB) via @font-face in de al-geladen CSS + preload display-font. VOOR: 3 externe requests / 2 hosts. NA: 0 externe font-requests. Inline @font-face op 3 CSS-loze pagina's.
8. **Clarity** — ontbrekend tag-script toegevoegd op uitstel-belastingaangifte-2025.

## 2026-07-24

### §10 — Verouderde huurtoeslag-cijfers gecorrigeerd (na akkoord "fix de voorstellen")
`blog/huurtoeslag-grens/` + `blog/huurtoeslag-aanvragen/` gelijkgetrokken met de officiële 2026-cijfers uit de rekentool:
- maximale rekenhuur €900,07 → **€932,93**; huurgrens-tabel (23 jaar/€454,47/€808,06) → **21 jaar/€498,20 en 21+/€932,93**
- vermogensgrens €37.395/€74.790 → **€36.952/€73.904**
- "te dure woning = geen recht" → **2026-aftopregel** (huur boven €932,93 diskwalificeert niet meer, telt alleen niet mee)
- servicekosten: "meestal niet mee" → **vanaf 2026 niet meer mee**
- leeftijdsgrens jongeren 23 → **21 jaar**; meta-descriptions bijgewerkt; JSON-LD FAQ's mee gecorrigeerd
- Beide bestanden: JSON-LD geverifieerd valide; geen oude cijfers meer sitebreed.

### Beslissingen (jouw akkoord 2026-07-24)
§7 → nu doen met echte lokale feiten · §8 Pixel → verwijderen · §8 consent → bouwen mét Consent Mode v2 · §9 → organisatie blijft auteur (geen persoon).

### §8a — Meta Pixel verwijderd
Pixel-init + noscript + facebook dns-prefetches van alle 77 pagina's verwijderd (3 verschillende blok-formaten). fbq/connect.facebook.net/facebook.com/tr = 0. Footer-profiellink behouden. GA4 + Clarity blijven staan tot de consent-gate er is.

## 2026-07-25

### §8b — Consent-gate + Google Consent Mode v2 + privacypagina
Gegevens van eigenaar: geen KvK/bezoekadres (nieuw initiatief 2026), contact `info@belastinghulpzaanstad.nl`. Op de privacypagina staat "Belastinghulp Zaanstad" als verwerkingsverantwoordelijke, expliciet zonder KvK/adres; geen verzonnen bedrijfsdata.
- **`/js/consent.js`** (nieuw): zelf-gehoste, tweetalige (NL/EN) consent-banner. Zet Consent Mode v2 defaults op `denied` (analytics_storage, ad_storage, ad_user_data, ad_personalization, personalization_storage) vóór `gtag('config')`. GA4 laadt daardoor cookieloos tot toestemming.
- **Microsoft Clarity** wordt niet meer standaard geladen: de inline IIFE is van alle 78 pagina's verwijderd en de clarity dns-prefetch weg. Clarity wordt alleen geïnjecteerd ná 'Accepteren'.
- Keuze onthouden in `localStorage` (`bhz_consent_v1`); balk verschijnt niet meer na een keuze. `window.bhzResetConsent()` reset de keuze.
- **`consent.js`** ingehangen vóór de gtag-loader op alle 80 pagina's.
- **Privacypagina's** `/privacy/` (NL) + `/en/privacy/` (EN): verantwoordelijke, welke gegevens/grondslag, cookies (GA4 + Clarity), delen met derden, bewaartermijn, rechten (incl. AP-klacht), knop 'cookievoorkeur wijzigen'. Toegevoegd aan sitemap.xml.
- **Dode/verkeerd gerichte footer-link 'Privacybeleid'** (`href="#"` op index, `href="../"`/`"../../"` op 10 stad-/dienstpagina's) → `/privacy/` op alle 11 NL-pagina's.
- Sanity: 80 HTML-pagina's, 292 JSON-LD-blokken valide, exact 1 `<head>`/`<body>` + 1 consent.js per pagina; `node --check` op consent.js OK.

### §7 — 4 stadspagina's uniek gemaakt met geverifieerde lokale cijfers
De twee echt-lokale blokken per kern (LOCAL INTRO + "Belastingtips specifiek voor…") herschreven met onderscheidende, kloppende feiten. Bron cijfers: CBS/AlleCijfers.nl (inwoners 2026, gemiddelde WOZ-waarde 2025, % koop/huur).
- **Assendelft**: 22.000→**25.460** inw, €385.000→**€470.045** WOZ, 60%→**72%** koop. Invalshoek: hoogste huizenwaarde + meeste koopwoningen van Zaanstad; nieuwbouwwijk Saendelft (starters/jonge gezinnen); eigenwoningforfait + hypotheekrenteaftrek.
- **Krommenie**: 17.000→**17.237** inw, €305.000→**€386.390** WOZ, **53%** koop/47% huur. Invalshoek: Forbo-linoleumhistorie; oudere woningen → WOZ-bezwaar; huurders → toeslagen/kwijtschelding; senioren.
- **Zaandijk**: 8.500→**8.868** inw, €330.000→**€382.923** WOZ, **53%** koop. Invalshoek: historische Zaanse panden/Lagedijk/Zaanse Schans → WOZ/monumenten; Rooswijk; senioren. Niet-verifieerbare ANBI-claim (Doopsgezinde kerk) verwijderd.
- **Zaandam**: 75.000→**84.461** inw, €340.000→**€370.266** WOZ; distinctief **52% huurwoningen** → toeslagen/kwijtschelding. Onjuiste "€9.000 aftrek (bron: CBS)" en "€343.000" verwijderd.
- Stat-grids: de niet-verifieerbare velden 'Gem. woningprijs' + 'Gem. maandelijkse teruggave' vervangen door **'Gem. WOZ-waarde'** + **'% koop/huur'** (echte cijfers). Gedeelde dienst-/tarief-/FAQ-secties bewust ongemoeid (zelfde aanbod = terecht identiek). Sanity: JSON-LD valide, 1 head/body per pagina.

### §7-vervolg — overige 5 stadspagina's rechtgetrokken (na akkoord "ga zo door")
Zelfde CBS/AlleCijfers-behandeling toegepast op wormerveer, koog-aan-de-zaan, westzaan, wormerland, oostzaan (inwoners 2026, gem. WOZ 2025, % koop/huur):
- **Wormerveer**: 16.000→**12.735** inw, €280.000→**€338.000** WOZ, **51%** koop. Laagste WOZ van de Zaanse kernen; Wessanen-historie; 49% huurders → toeslagen.
- **Koog aan de Zaan**: 8.000→**11.306** inw, €310.000→**€388.878** WOZ, **61%** koop. Duyvis/Molenmuseum; verhuur bij Zaanse Schans.
- **Westzaan**: 8.000/4.500→**5.131** inw, €350.000→**€510.000** WOZ, **79%** koop (hoogste aandeel van de streek); stolpen/monumenten → WOZ.
- **Oostzaan**: 9.000→**9.778** inw, €375.000→**€522.000** WOZ (hoogste), **67%** koop. **Eigen gemeente** — WOZ/OZB/kwijtschelding via gemeente Oostzaan.
- **Wormerland**: 16.500→**16.328** inw, €340.000→**€441.000** WOZ, **63%** koop. **Eigen gemeente**; kernen gecorrigeerd (Neck → Wijdewormer/Oostknollendam); verzonnen per-kern woningwaardes (€352k/€418k/€310k) verwijderd.
- **Feitfixes**: onjuiste "auto-reiskostenaftrek >10 km" (bestaat niet voor werknemers) en achterhaalde "zonnepaneel-btw teruggave" vervangen door kloppende WOZ/toeslag-content. Niet te verifiëren claims ("30% is 65-plusser", "veel ZZP'ers", specifieke ouderenkorting €2.035) geschrapt.
- Alle 9 stadspagina's dragen nu **'Gem. WOZ-waarde' + '% koopwoningen'** i.p.v. de oude niet-verifieerbare velden. Sanity: JSON-LD valide, 1 head/body per pagina.

### Nog te doen / aandachtspunt
- **§9 — organisatie blijft auteur**: geen actie (Organization-schema is al verrijkt in Fix 4).
- **Herverificatie stadspagina-overlap** (audit §7 mat 18-25% uniek vóór deze ronde) kan opnieuw gedraaid worden om het effect te kwantificeren — optioneel.

## 2026-07-26 — SEO/GEO/CTR-ronde (branch `seo-geo-ctr-round2`)

Uitgevoerd n.a.v. de P0–P2-opdracht. STAP 0-inventarisatie eerst gedraaid; al aanwezige zaken overgeslagen.

**Al aanwezig (overgeslagen):** Taak 2 (FAQPage home) ✅ · Taak 3 (BreadcrumbList + zichtbaar kruimelpad) ✅ · Taak 7 grotendeels (1 `<h1>`/pagina, 0 content-afbeeldingen dus geen alt/lazy/WebP nodig, kern-titles/descriptions 9/9 uniek) ✅.

**Uitgevoerd:**
- **Taak 6** — `meta name="keywords"` van 77 paginas verwijderd.
- **Taak 9** — `## Contact`-blok (telefoon/WhatsApp, e-mail, website, Facebook, privacy) toegevoegd aan llms.txt.
- **Taak 1** — canoniek `LocalBusiness`+`AccountingService`-blok (`@id #business`, areaServed, serviceType, priceRange €49–€109, sameAs, openingHours, geen storefront-adres) op alle 80→84 paginas; oude losse `#localbusiness`-blokken (9 kernen) verwijderd om dubbele entiteiten te voorkomen.
- **Taak 4** — `mainEntityOfPage` toegevoegd aan 36 Article-schema's; nu 52/52 compleet (headline, author=Organization, publisher, datePublished, dateModified, mainEntityOfPage).
- **Taak 5** — 4 indexeerbare servicepagina's: `/diensten/voorlopige-teruggave/`, `/box-3-bezwaar/`, `/correctie-late-aangifte/`, `/erfbelasting-schenking/`. Eigen title/description/H1, `Service`-schema, kruimelpad + `BreadcrumbList`, FAQ (zichtbaar + `FAQPage`), `#business`-blok. In sitemap; intern gelinkt vanaf home-footer + onderlinge kruislinks.
- **Taak 8** — na jouw keuze: **organisatie blijft auteur**, geen persoonsnaam/Beconnummer (niets verzonnen). Geen wijziging.
- **Taak 10** — (a) zichtbare "Laatst bijgewerkt"/"Last updated" op alle 52 artikelen gekoppeld aan `dateModified` (met `<time>`); (b) "Direct antwoord"/"Quick answer"-TL;DR met harde cijfers bovenaan alle 52 artikelen (NL+EN), elk gebaseerd op de eigen cijfers van dat artikel.

**Sanity:** eindstand 84 HTML-paginas, 383 JSON-LD-blokken, 0 ongeldig, 1 `<head>`/`<body>` + 1 `<h1>` per pagina, sitemap 83 URLs.

**Buiten code (jouw actie):** Google Business Profile aanmaken (grootste lokale klikbron); reviews pas verzamelen en dán `Review`/`AggregateRating` toevoegen.

## 2026-07-27 — Ronde 2: template-consistentie + CTR + content (branch `ronde-2-templates`)

STAP 0-inventarisatie eerst gedraaid en teruggekoppeld. Al kloppende zaken overgeslagen
(keywords al weg, datePublished al aanwezig, privacy-link al gefixt, Facebook-pixel bestaat
niet — alleen `sameAs`-link, Clarity via consent.js-injectie i.p.v. hardcoded).

**P0 — consistentie**
- **Taak 1** — één canonieke footer (root-relatief) op alle 83 paginas (NL + EN elk identiek). Diensten-kolom overal `/diensten/*` (was op over-ons+blogs verouderde `#`-ankers); dubbele "Voorlopige teruggave"-link weg; 9 kernen overal; privacy overal.
- **Taak 3** — canonieke nav + nieuwe **Diensten-dropdown** (CSS-only, hover desktop / inline mobiel) op alle 83 paginas; dode lokale `#tarieven/#werkwijze/#faq`-ankers op dienstenpaginas gefixt naar `/#...`; logo-href genormaliseerd. Visueel geverifieerd (headless Edge).
- **Taak 2** — 43 blog-body-CTA's omgelegd: 12 naar `/diensten/*` (seniorenpakket→aangifte, eerste-woning→voorlopige-teruggave, aangifte→aangifte, bezwaar→box-3), rest root-relatief (`/#contact`, `/#tarieven`); EN-blogs root-relatief.

**P1 — CTR & social**
- **Taak 4** — 9 merk-og:images (1200×630, eigen fonts/kleuren, geen foto's): NL+EN default + 5 diensten + 2 rekentools. `og:image`(+secure_url/type/width/height/alt) en `twitter:image` op alle 83 paginas; `twitter:card` overal `summary` → `summary_large_image`. 2 privacypaginas kregen alsnog een twitter:card.
- **Taak 5** — 9 kern-descriptions (meta+og+twitter) waren bijna identiek → per kern uniek herschreven met feitelijke lokale invalshoek. hreflang: 3 niet-wederkerige gevallen gefixt → 100% wederkerig (checker: 0 issues). keywords al weg.
- **Taak 6** — homepage uitstel-strip datumgestuurd: wisselt ná 1-9-2026 automatisch naar Beconregeling (tot 1-5-2027); standaardtekst blijft in HTML (crawler-veilig). Beide staten visueel geverifieerd. **CONTENT-VERVALDATA.md** toegevoegd (alle datumgebonden content + controlemomenten).

**P2 — restant**
- **Taak 8** — llms.txt: `## Diensten` (5 paginas), volledige tariefstructuur, 2 FAQ's (box 3, erfbelasting).
- **Taak 9** — kernartikelen tegen belastingdienst.nl geverifieerd en gecorrigeerd: **ouderenkorting** (€2.035→€2.067, €478→€540, grens €44.770→€46.002, nul €57.310→€59.783; NL+EN+llms), **hypotheekrenteaftrek** (box 1-tarief 36,93%(2023!)→37,56%(2026) + voorbeeld herrekend + wet-Hillen-grens €1,35M + wording), **zorgtoeslag** (grens €38.520/€48.224→€40.857/€51.142; NL+EN+llms). huurtoeslag was al correct. **OPEN (wacht op go):** stale 36,93% staat nog op 15 andere paginas (o.a. homepage-hero €289) — per context 35,75%/37,56% + hercalculatie; gedocumenteerd in CONTENT-VERVALDATA.md.
- **Taak 10** — geverifieerd, **geen wijziging nodig**: geen Facebook-pixel (premisse onjuist); GA4+Clarity laden consistent op alle 84 paginas via Consent Mode v2 (consent.js vóór gtag); NL+EN privacybeleid dekt beide correct incl. intrekken.
- **Taak 7 (E-E-A-T)** — **geblokkeerd**: wacht op eigenaar-gegevens (naam adviseur + achtergrond, Beconnummer, KvK-nummer). Niets verzonnen.

**Buiten code (jouw actie / open):** (1) naam/Becon/KvK aanleveren voor Taak 7; (2) go voor de 36,93%→2026-tarieven-sweep op 15 paginas (raakt zichtbaar homepage-cijfer €289); (3) stadspagina-overlap §7 en definitief og-beeld blijven jouw call.

---

## 2026-08-09 t/m 2026-08-15 — SEO/GEO-plan, fase 0 t/m 3 (branch `seo-geo-2026-08`)

Uitgevoerd n.a.v. het SEO/GEO-plan. Volgorde aangehouden: eerst meten, dan techniek,
dan content, dan CTR.

### Beveiliging
- `.gitignore` was een **map** in plaats van een bestand; de Search Console-sleutel
  stond erin. Omdat de webroot de repo-root is en de server `git reset --hard` doet,
  had een `git add .` die sleutel publiek gezet. Sleutel verplaatst naar
  `~/.secrets/`, echte `.gitignore` aangelegd, nginx weigert nu `/data/gsc/`,
  `/reports/`, `data/crawl.csv` en `data/baseline-*.md`.
- Meetgegevens blijven bewust buiten git: het zijn bedrijfsgegevens.

### Schema
- **Dubbele bedrijfsentiteit weg** (20 pagina's). Naast de canonieke `#business`-knoop
  stond een tweede `ProfessionalService` zonder `@id`, met een afwijkende prijs.
  Op 19 pagina's zat die alleen in JavaScript — onzichtbaar voor GPTBot,
  OAI-SearchBot, PerplexityBot en ClaudeBot, die geen JS uitvoeren.
- Adres en `Zaanstad` als `areaServed` samengevoegd in de canonieke knoop.
- `/en/` kreeg de ontbrekende `Organization` en `WebSite`.
- Schema-gaten t.o.v. plan §4.2: van 58 naar 5, en die 5 zijn terechte weglatingen.

### E-E-A-T
- Echte auteur op 52 artikelen: `Person`-schema, `meta author` en een zichtbare
  byline naar `/over-ons/#stan`. Auteurskaart met foto en LinkedIn op `/over-ons/`
  en `/en/about-us/`.

### Prijzen
- De losse tier "alleen voorlopige teruggave aanvragen" (€49) is vervallen; die
  dienst is nu €109, met partner €149. 34 vindplaatsen in NL en EN bijgewerkt.
- `priceRange` overal €59–€149; stond eerst op twee verschillende waarden.
- Prijsbadge van €59 uit `og-voorlopige-teruggave.png` gehaald (dienst kost €109).

### Interne links
- "Lees ook"-blok op 46 artikelen, drie inhoudelijk verwante links per stuk,
  gekozen op onderwerp én op hoe arm de doelpagina aan links was.
- De 10 dienstpagina's linkten naar géén enkel artikel; dat is nu wel zo.
- Pagina's met minder dan 5 interne in-links: van 21 naar 1.

### Content
- Nieuwe pillar `/diensten/toeslagen/` (1.172 woorden). Search Console wees dit aan:
  18 van de 26 beste content-kansen zijn huurtoeslag-zoekopdrachten. Alle bedragen
  komen uit `data/fiscale-cijfers.json`, dus de bestaande checker bewaakt ze.

### CTR
- 50 meta descriptions ingekort naar 140–155 tekens. Boven de 160: nu 0.

### Techniek
- Alle 18 plaatspagina's misten één `</div>` in de hero. Stond al zo in git.
- Sitemap opgesplitst in diensten, kennisbank, lokaal en overig, met index.
- IndexNow ingericht (sleutelbestand + `scripts/indexnow.js`).

### Meten
- `scripts/gsc-export.js` en `scripts/gsc-report.js` (Node, geen npm-pakketten).
- **Let op bij het lezen van de cijfers:** vraag je de dimensie `query` op, dan laat
  Search Console zeldzame zoekopdrachten weg. Je ziet dan maar ~56% van de
  vertoningen en ~14% van de klikken. De KPI's komen daarom uit `data/gsc/totals.csv`,
  opgehaald zonder query-dimensie.
- Nulmeting in `data/baseline-2026-08.md`: 105 klikken, 30.511 vertoningen,
  CTR 0,34%, positie 30,5 over 2026-05-10 t/m 2026-08-07.

### Nieuwe scripts
`crawl-audit.js`, `gsc-export.js`, `gsc-report.js`, `build-sitemap.js`, `indexnow.js`.

---

## 2026-10-20 — Feiten en vertrouwen (branch `feiten-en-vertrouwen-2026-10`)

Doel: feiten corrigeren, meer vertrouwen, meer aanvragen (bellen, WhatsApp,
terugbelformulier). Ontwerp, telefoonnummer, WhatsApp-links en het honeypot-veld
zijn gebleven. Niets verzonnen: onbekende gegevens staan als placeholder in
`data/bedrijf.json`; `node scripts/bouw.js` waarschuwt zolang ze leeg zijn.
Niet gepusht. Bronnen geraadpleegd op 20-10-2026.

### Fase 1 — Feitelijke correcties
| Wat | Waarom | Bron |
|---|---|---|
| Box 3: "bezwaar" wordt "Hulp bij uw Opgaaf werkelijk rendement"; zelf doen kan gratis; no cure no pay, tarief uit `FEE_BOX3` (nog leeg) | De site zei dat de Hoge Raad over 2021–2024 had geoordeeld en dat een (pro forma) bezwaar nodig was. Over 2021–2024 kan iedereen het werkelijk rendement opgeven, ook zonder bezwaar; de uitspraak van 25 juni 2026 gaat over 2017–2020 | belastingdienst.nl: Massaal bezwaar Plus, formulier Opgaaf werkelijk rendement, eisen bezwaar |
| Overdrachtsbelasting: 2% blijft; starters 18–35 jaar 0% tot €555.000 (was €525.000) | "In 2026 verlaagd voor kopers onder 35" klopte niet | belastingdienst.nl startersvrijstelling; SRA, januari 2026 |
| Rekenvoorbeeld met twee scenario's over saldo €11.390: €4.072 (35,75%) en €4.278 (37,56%), €339–€357 per maand; "€100 tot €400 per maand" wordt "afhankelijk van hypotheek en inkomen" | Het voorbeeld rekende met 37,56% en noemde dat de eerste schijf. De opdracht noemde 35,70%; de Belastingdienst hanteert 35,75% | belastingdienst.nl: tarieven voorlopige aanslag 2026, afbouw tarief aftrekposten |
| Stellige claims voorzichtiger: "veel mensen betalen te veel", "duizenden euro's", gemiddelde teruggaves (€800–€1.200, €1.600), "wij zien regelmatig…", "hundreds of euros per month" (EN-homepage) | Geen bron; de Belastingdienst publiceert geen gemiddelde teruggave. De €1.600 lijkt het oude gemiddelde van de middelingsregeling (afgeschaft per 2023). Een bedrijf uit 2026 kan geen eigen resultaten claimen | — (weggehaald) |
| Blogs op 2026-bedragen: ouderenkorting nulpunt €59.782 (was €59.783); huurtoeslagparameters; 1,28% is het fictieve rendement op spaargeld, niet de werkelijke rente; giften bij €45.000 tegen 37,56% (€169/€338) | Rekenfouten en verkeerde labels | belastingdienst.nl; volkshuisvestingnederland.nl (huurtoeslagparameters) |
| Engelse plaatspagina's: rekenblokken herbouwd (het forfait werd van het voordeel afgetrokken), statistieken gelijk aan NL (inwoners 2026, WOZ 2025, % koop/huur), inwonertallen in de tekst (Westzaan 5.131, niet 8.000), "Avg. monthly refund" weg | Onverifieerbare velden, eerder alleen op de NL-pagina's vervangen | CBS/AlleCijfers.nl (zie de ronde van juli hierboven) |
| Monumentenaftrek (Zaandijk, Koog aan de Zaan) weg | Per 1 januari 2019 afgeschaft, vervangen door een subsidie | belastingdienst.nl: aftrek onderhoudskosten monumentenpanden |
| Verlopen teksten: EN-banner "extension until 1 September 2026", EN-blogkaart "deadline 1 May 2026, €59", seizoensbanner "voorlopige teruggave vanaf €49" | Data verstreken; €49 is de prijs voor eerste baan | — |
| `llms.txt` gelijk met de site; Beconregeling weg | De site noemt geen Beconregeling en een Beconnummer is niet bevestigd | — |
| Verzuimboete €469 (max. €6.709) ongewijzigd, nu met "pas na herinnering en aanmaning" | Klopte al | `data/fiscale-cijfers.json` |

### Fase 2 — Eén bron voor prijzen en diensten
- `data/bedrijf.json` + `scripts/config-sync.js`: 309 prijsplekken (`data-prijs`), cfg-blokken
  en de JSON-LD (Offers, priceRange, LocalBusiness) komen uit één bestand. Gevonden:
  AggregateOffer correctie €69–€69 (moet €69–€99) en aangifte laten doen €59–€149 (moet €59–€89).
- Homepage: drie ingangen (senioren, koopwoning, correctie en box 3) plus "Meer diensten".
- Over ons in de ik-vorm (Stan van der Hoeven); de diensten zijn de zeven dienstpagina's.
  WOZ-bezwaar en kwijtschelding weg (geen pagina, geen prijs: open vraag).
- €20-korting: "nieuwe klanten in 2026, met of zonder review" (hing aan reviews).

### Fase 3 — Vertrouwen en aanvragen
- Footer uit de config: naam, vestigingsplaats, e-mail; KvK, btw/KOR en BAV zodra bekend.
- Blok "Waarom betalen als er gratis hulp is?" (BelastingTelefoon, balie, bibliotheek/IDO,
  wijkteam, ouderenbonden). Bron: rijksoverheid.nl en belastingdienst.nl (bellen).
- Correctiepagina: in 2026 kan 2021 nog worden teruggevraagd (5 jaar). Bron:
  belastingdienst.nl, "te laat voor bezwaar". Een exacte einddatum pas na bevestiging.
- `/beoordeling/` (noindex) en `docs/reviewverzoek.md`: reviewverzoek zonder selectie of
  tegenprestatie; de Google-knop verschijnt pas met `GOOGLE_REVIEW_URL`.
- Heroknoppen op dienst- en plaatspagina's: WhatsApp en bellen.

### Fase 4 — Techniek
- Eén LocalBusiness-blok uit de config op 98 pagina's (werkgebied 9 plaatsen,
  ma–vr 18–21, za–zo 9–21). FAQ-schema's op 36 pagina's gelijk met de zichtbare vragen;
  daarbij verdwenen onjuiste schema-antwoorden (Wlz/Wmo/tandarts aftrekbaar, 140%-norm).
- Nieuwe scripts: `check-jsonld.js`, `check-rekenvoorbeelden.js`, `bouw.js`.
- Canonicals en hreflang: 0 problemen. Plaatspagina's: eigen intro per plaats
  (ter controle door de eigenaar).

### Fase 5 — Toegankelijkheid
- 18px basis ook op mobiel; koppen op telefoons op hun oude maat.
- De kop paste niet op 375px: de menuknop viel buiten beeld. Nu logo op twee regels en
  een menuknop van 48×48, ook bij A++ en op 320px.
- Tikdoelen 48px (menu, NL/EN, footer, FAQ, formulier, belknoppen, A/A+/A++, cookieknoppen);
  het open menu heeft een dichte achtergrond en scrollt.
- Footerkoppen h2 (koppenvolgorde); rekendisclaimer 4,24:1 → 6,4:1; witte focusrand op
  donkere vlakken; links in lopende tekst onderstreept.
- 85 tabellen schuifbaar op telefoons (vielen buiten beeld); 36 grids krimpen op 320px.
- Engelse labels voor de contactbalk en de tekstgrootteknop.

### Lighthouse mobiel (lokaal, Edge headless)
| pagina | prestaties voor → na | toegankelijkheid | best practices | CLS |
|---|---|---|---|---|
| / | 56 → 84 | 99 → 100 | 100 → 96* | 0 → 0 |
| /tarieven/ | 95 → 97 | 98 → 100 | 100 → 96* | 0,004 → 0,062 |
| /over-ons/ | 97 → 97 | 98 → 100 | 100 → 96* | 0 → 0 |
| /senioren/ | 90 → 94 | 99 → 100 | 100 → 96* | 0,149 → 0,002 |
| /contact/ | 97 → 97 | 98 → 100 | 100 → 96* | 0,004 → 0,002 |
| /diensten/box-3-bezwaar/ | 97 → 90 | 98 → 100 | 100 → 96* | 0,003 → 0,001 |
| /diensten/voorlopige-teruggave/ | 96 → 89 | 95 → 100 | 100 → 96* | 0,003 → 0 |
| /diensten/correctie-late-aangifte/ | 97 → 97 | 98 → 100 | 100 → 96* | 0 → 0 |
| /zaandam/ | 97 → 90 | 98 → 100 | 100 → 96* | 0 → 0 |
| /blog/hypotheekrenteaftrek-berekenen/ | 97 → 97 | 98 → 100 | 100 → 96* | 0,005 → 0,001 |
| /en/ | 90 → 88 | 98 → 100 | 100 → 96* | 0 → 0 |

SEO 100 voor en na. \* Best practices: gtag.js van googletagmanager.com laadde tijdens
de na-meting niet (certificaatfout in het netwerk van de meetmachine); een herhaalde
meting van de oude stand op hetzelfde moment gaf ook 96. Prestaties schommelen tussen
runs: bij herhaalde metingen van beide versies kwam de LCP willekeurig op ~9,3 s door
hetzelfde mislukte verzoek. Een verschil in prestaties is met deze metingen niet aan te
tonen. De CLS op /tarieven/ komt door het wisselen van lettertype (Nunito Sans) bij de
grotere tekst en blijft onder de grens van 0,1.

### Open vragen (placeholders in `data/bedrijf.json`)
KVK_NUMMER, BTW_ID of KOR, BAV/BAV_EN, FEE_BOX3 (met minimum, maximum, grondslag en
betaalmoment), VAT_NOTE, GOOGLE_REVIEW_URL, ACHTERGROND_STAN en
EINDDATUM_CORRECTIE_2021. Verder: de €20-korting na 2026, WOZ-bezwaar en kwijtschelding
(nog genoemd op plaatspagina's en in blogs), een Beconnummer, en de mededelingen over
de KvK-inschrijving op `/privacy/` en in de algemene voorwaarden.

---

## 2026-10-21 — Antwoorden eigenaar, FAQ en rekentools (zelfde branch)

### Antwoorden van de eigenaar verwerkt
| Wat | Waarom | Bron |
|---|---|---|
| Box 3: 15% van de box 3-belasting die u terugkrijgt of minder betaalt, maximaal €500 voor alle jaren samen, geen minimum; u betaalt pas na de beslissing, bij een teruggave pas als het geld op uw rekening staat | Eigenaar: "doe wat het beste is". Geen minimum, zodat niemand meer betaalt dan hij terugkrijgt; een maximum voor grote teruggaves | `data/bedrijf.json` (FEE_BOX3, FEE_BOX3_MAX, FEE_BOX3_GRONDSLAG en een nieuwe Engelse grondslag) |
| Btw: "Alle prijzen zijn inclusief btw. Er komen geen kosten bij." op /tarieven/ | Eigenaar: inclusief | `VAT_NOTE`; KOR blijft open tot de KvK-inschrijving |
| Achtergrond Stan (NL in de ik-vorm, EN in de derde persoon): begonnen met aangiften inkomstenbelasting via zijn werk, plezier in uitzoeken en in het contact met mensen | Eigenaar vroeg om een algemene tekst; geen opleiding of jaren ervaring genoemd | `ACHTERGROND_STAN`, nieuw `ACHTERGROND_STAN_EN` |
| Correctie 2021: uiterste datum 31 december 2026; het verzoek moet dan binnen zijn | Een verzoek om ambtshalve vermindering moet binnen vijf jaar na het einde van het belastingjaar zijn ontvangen; de verzendtheorie geldt niet | belastingdienst.nl (te laat voor bezwaar); taxlive.nl (gemitigeerde verzendtheorie geldt niet bij ambtshalve vermindering) |
| WOZ-bezwaar en kwijtschelding geen dienst meer: weg uit de dienstenlijst (LocalBusiness op 98 pagina's), meta-descriptions van 9 plaatspagina's, "wij dienen kosteloos bezwaar in" (8 plaatspagina's), de CTA's van de WOZ- en kwijtscheldingsblogs (NL en EN), de toeslagen-FAQ en het privacybeleid | Eigenaar: geen dienst, geen mogelijkheid meer. De blogs blijven als uitleg om het zelf te doen | — |
| Startkorting blijft tot 31-12-2026 | Eigenaar | De build waarschuwt na die datum |
| KvK, btw-id, Becon, reviews | Nog niet; blijft leeg, niets op de site | — |

### FAQ
- 44 juiste vragen die eerder alleen in het schema stonden, zichtbaar teruggezet op 22 pagina's
  (o.a. AOW én pensioen bijbetalen, periodieke gift, aflossingsvrije hypotheek, huurtoeslag met
  tijdelijk contract, ouderenkorting terugvragen). Bijgewerkt waar nodig: huurtoeslag over 2026
  kan tot 1 september 2027, tarief hypotheekrente 35,75% of maximaal 37,56%.
- Niet teruggezet, omdat ze fout of onbewezen waren: aftrekbare zorgkosten "eigen bijdragen
  Wlz/Wmo, tandarts, brillen", de 140%-doelurennorm, "boete blijft vaak achterwege",
  kinderopvangtoeslag €225 bij €55.000, gemiddelde teruggave €1.600, kwijtschelding-vermogensgrens.
- Het FAQ-schema volgt nu op alle 86 pagina's de zichtbare antwoorden (op 16 pagina's week het
  antwoord af; faq-audit vergeleek alleen de vragen). faq-sync zet geen spatie meer voor leestekens
  na een prijs in een span ("€89 ." werd "€89.").
- Fouten in zichtbare antwoorden en checklists hersteld: "eigen bijdragen" en tandarts als aftrekbare
  zorgkosten (pensioenblog en seniorenchecklist, NL en EN); "uitstel aanvragen tot 1 september"
  (aanvragen moet vóór 1 mei); belastingrente "6,5% in 2026" op twee Engelse blogs (is 5%);
  AOW-tarief "19% tot ca. €40.500" (is 17,85% tot €38.883, NL en EN); "veel senioren in Zaanstad
  kiezen hiervoor"; accountantsprijzen "€150–€300" zonder bron.
- Het box 3-tarief staat via een cfg-blok in het FAQ-antwoord "Wat kost het mij?" (NL en EN) en in de
  tarieventabel; config-sync werkt dan ook het FAQ-schema bij.
- Bron belastingrente: `data/fiscale-cijfers.json` (5% vanaf 1 januari 2026); de Engelse
  schrijfwijzen van 6,5% staan nu in "verouderd", zodat de check ze tegenhoudt.

### Rekentools (fase 6)
- Nieuw: `/rekentools/` (overzicht), `/rekentools/voorlopige-teruggave/` en `/rekentools/ouderenkorting/`.
  De huurtoeslagtool is de bestaande op `/blog/huurtoeslag-berekenen/`.
- `js/rekenhulp.js` rekent met `data/fiscale-cijfers.json` (nieuwe sleutel `box1_schijf1_grens`
  €38.883), dus de tools volgen de jaarlijkse update vanzelf. Getest: €339–€357 per maand bij
  €340.000 tegen 3,7% (gelijk aan het rekenvoorbeeld), ouderenkorting €2.067 / €1.467 bij
  €50.000 / €0 bij €60.000, plus €540 alleenstaand.
- Leadformulier "Gratis laten narekenen" onder elke tool, ook onder de twee bestaande rekentools op
  de blogs: naam, telefoon, e-mail (niet verplicht), toestemming. De invoer en de uitkomst gaan
  automatisch mee in een verborgen veld, zodat Stan bij het terugbellen weet waar het over gaat.
  De uitkomst zelf is zonder formulier te zien: een tool die pas na het invullen van gegevens iets
  laat zien, botst met "vrije toestemming" uit de AVG en kost vertrouwen.
- Privacybeleid (NL en EN): de berekening gebeurt op het eigen apparaat; pas bij versturen gaan
  gegevens en uitkomst via Formspree naar ons.
- Vindbaar via de footer (alle NL-pagina's), "Meer diensten" op de homepage, /senioren/, de
  dienstpagina voorlopige teruggave, de ouderenkortingblog en `llms.txt`.
- Formulierstijl staat nu in de gedeelde stylesheet; een open FAQ-antwoord was afgekapt op 300 px.

### Lighthouse mobiel, nieuwe pagina's
Toegankelijkheid 100 en SEO 100 op `/rekentools/`, beide tools, `/blog/huurtoeslag-berekenen/`
(oranje disclaimerlink gerepareerd: contrast 4,48:1) en `/blog/hypotheekrenteaftrek-berekenen/`.
Prestaties schommelden op deze meetmachine (ook ongewijzigde pagina's zakten); met en zonder de
nieuwe scripts was de blokkeertijd gelijk.

---

## 2026-10-21 (2) — Over ons en technische SEO

### Over ons
- Achtergrond van Stan: acht jaar aangiften inkomstenbelasting, meer dan honderd gedaan (bron: de
  eigenaar). Op /over-ons/, /en/about-us/, de homepage, in het Person-schema en in `llms.txt`.
- Beroepsaansprakelijkheidsverzekering weg (placeholders, waarschuwing, footer, TODO's), op verzoek.
- Engelse belofte "niet tevreden, geen factuur" vervangen door de afspraak uit de algemene voorwaarden.

### Technische SEO
| Wat | Waarom |
|---|---|
| `image` (ImageObject, de og-afbeelding) in het Article-schema van alle 50 artikelen | Google raadt een afbeelding aan voor artikelen in de zoekresultaten; die ontbrak overal |
| `Offer` op de Engelse box 3- en erfbelastingpagina, gelijk aan de Nederlandse | Schema-gat uit crawl-audit |
| Meta descriptions van 11 pagina's aangevuld (9 plaatspagina's, tips, zorgkosten) | Onder 120 tekens; plaatspagina's noemen nu ook de voorlopige teruggave. De zorgkosten-description noemt geen losse posten meer |
| Links naar de rekentools vanaf 9 plaatspagina's (bij het rekenvoorbeeld) en 4 blogs | De tools hadden 2 en 3 interne links; nu geen enkele pagina meer onder de 5 |
| Rekentools-overzicht aangevuld met uitleg | Dunne pagina (254 woorden) |
| Eigen 404-pagina (`/404/index.html`, noindex) en `error_page 404` in het nginx-server-blok | nginx toonde een kale foutpagina; bezoekers en verloren links komen nu op een pagina met navigatie, telefoon en WhatsApp. Server-blok handmatig uitrollen, zie DEPLOY.md §4b |
| Ook het tekstlettertype (Nunito Sans, 31 KB) vooraf laden | Het wisselen van lettertype gaf op /tarieven/ een verschuiving van 0,062; nu 0 |

Gecontroleerd en in orde: canonical en og:url op elke indexeerbare pagina, og-afbeeldingen bestaan,
hreflang met x-default, robots.txt met sitemap, sitemap zonder noindex-pagina's, 301's voor de drie
samengevoegde pagina's in nginx, één h1 per pagina, titles en descriptions binnen de grenzen,
alt-tekst en afmetingen bij alle afbeeldingen, geen http-bronnen, html lang klopt.

Lighthouse: toegankelijkheid, best practices (met gtag geblokkeerd) en SEO 100 op de gemeten pagina's.
De prestatiescore is op deze meetmachine onbetrouwbaar: de werkelijk gemeten LCP is 0,2-0,7 s, maar de
simulatie geeft willekeurig een vaste 9,3 s, ook bij de oude versie van de site. Na de uitrol geeft
PageSpeed Insights de echte cijfers.

---

## 2026-10-22 — Meer klikken uit Google (branch `ctr-snippets-2026-10`)

Aanleiding: de site wordt veel vertoond maar weinig aangeklikt. Uit Search Console bleek dat het
meeste verkeer op pagina 2 tot 4 staat, waar bijna niemand klikt, en dat een deel van de vertoningen
over diensten gaat die wij niet leveren (taxatie, bewindvoering, schuldhulp). De cijfers zelf staan
lokaal in `docs/ctr-analyse-2026-10.md`, niet in git.

### Zoekopdrachten waar we al op pagina 1 stonden zonder klikken
| Pagina | Wat er veranderd is |
|---|---|
| `/blog/kwijtschelding-gemeentelijke-belasting/` | Titel en kop op "gemeentelijke belastingen Zaanstad"; blok "Zoekt u de gemeente zelf?" met Mijn Zaanstad en 14 075 |
| `/blog/zorgtoeslag-aanvragen/` | Titel, kop en een eigen sectie over 18 worden (ingangsdatum, eerst de verzekering, één keer aanvragen), plus FAQ |
| `/blog/belastingaangifte-voor-1-april/` | Naar het seizoen 2026 (aangifte van 1 maart tot 1 mei 2027); de snippet noemde nog de deadline van mei 2026 |
| Homepage | Titel en omschrijving op "belastinghulp Zaandam"; FAQ "Zijn jullie de Belastingdienst?" met de BelastingTelefoon |
| `/blog/belastingteruggave/` | FAQ "Waarom krijg ik geen belasting terug?" |
| `/blog/zorgtoeslag-grens/` | Titel op "maximaal inkomen zorgtoeslag"; FAQ "Hoe zet ik mijn zorgtoeslag stop?" (route volgens belastingdienst.nl) |
| `/en/blog/elderly-tax-credit/` | "single elderly person's tax credit" in titel en omschrijving |

### Titels en omschrijvingen
Ongeveer 75 pagina's kregen een nieuwe titel en/of omschrijving: zoekwoord vooraan, een concrete
belofte (bedrag, rekentool, "wat mag wel en niet"), geen " | Belastinghulp Zaanstad" achter
blogtitels (Google toont de sitenaam al boven het resultaat). og:title en og:description lopen mee,
dus delen via WhatsApp toont dezelfde tekst. De titels van de negen Nederlandse plaatspagina's zijn
bewust niet aangeraakt: daar loopt de meting van 30 augustus (beslismoment 1 juni 2027).

### Feiten rechtgezet
- **Verzonnen gemiddelden weg**, Nederlands en Engels: "senioren laten gemiddeld €350–€700 liggen",
  "gepensioneerden krijgen gemiddeld €400–€1.200 terug", "de gemiddelde huurder loopt €3.000–€5.000
  mis", "€300–€1.500 extra", "average €800–€1,200", "seniors leave €600 on the table", "correctie duurt
  gemiddeld 8–12 weken", "tot €1.500 extra" in og-titels.
- **Kwijtschelding Zaanstad** volgens zaanstad.nl: alleen afvalstoffen- en rioolheffing, inkomen op
  bijstandsniveau, auto tot €3.350, aanvragen binnen 3 maanden na de aanslag, waterschap apart bij het
  HHNK. Weg: de inkomens- en spaargrenzen zonder bron, "OZB voor huurders" (huurders betalen geen OZB),
  de belofte "wij helpen u kosteloos met de aanvraag" (geen dienst meer).
- **Huurtoeslag**: de tabel "maximum toetsingsinkomen ± €31.750 …" stond in geen enkele bron; de
  toeslag bouwt af en het nulpunt hangt af van huur en huishouden. Terugwerkende kracht nu over 2026
  (tot 1 september 2027). Dubbele FAQ vervangen door "met terugwerkende kracht". EN: "income limit
  €32,975" weg.
- **Zorgtoeslag**: "met terugwerkende kracht tot 3 jaar terug" was fout; het is tot 1 september van het
  jaar erna.
- **Giften**: omschrijving noemde een drempel van €67; het is 1% van het drempelinkomen, minimaal €60
  (zoals het artikel al zei).
- **Einddatum 2026**: "nog maar enkele weken" weg (aangifte kan pas vanaf 1 maart 2027), "donderdag
  1 mei 2027" was fout (zaterdag; weekdag weggelaten), F-formulier volgt gewoon 1 mei (de "8 maanden"
  is de termijn van de erfbelasting), C-formulierregel weg (niet te bevestigen).
- **Aangiftegids**: deadline naar de aangifte over 2026.

### Samengevoegd (vangnetpagina + 301 in beide nginx-configs)
- `/blog/uitstel-belastingaangifte-2025/` → `/blog/uitstel-belastingaangifte-aanvragen/`
- `/en/blog/tax-return-deadline-2025/` en `/en/blog/tax-return-extension-2025/` → `/en/blog/late-tax-return/`

Alle interne links omgezet, hreflang van de NL-deadlinepagina naar de EN-2025-pagina verwijderd. De
301's werken pas na het uitrollen van het server-blok (DEPLOY.md §4b); tot die tijd stuurt de
meta-refresh bezoekers en Google door.

### Overig
- u-vorm in elf artikelkoppen en alles wat ze overneemt ("Lees ook", kaarten, kruimelpad, schema). Het
  citaat van de Belastingdienst op /diensten/eerste-baan/ blijft letterlijk.
- `favicon.png`: 2048×2048 en 1,4 MB, met veel witruimte en het watermerk van de AI-generator; nu het
  beeldmerk bijgesneden op 192×192, 8 KB. Het origineel staat niet meer in de repo; bewaar het zelf als
  u het nodig heeft (drukwerk, Google-bedrijfsprofiel).
- robots-meta (max-image-preview:large) ook op de drie rekentoolpagina's; WebSite-schema met de
  homepage-URL inclusief slash, gelijk aan de canonical.
- `.gitattributes`: alles LF, ook op Windows. Na de merge op Windows had de werkmap gemengde
  regeleindes, waardoor `bouw.js --check` op elke pagina faalde.

---

## 2026-10-23 — SEO en CTR volgens de takenlijst van de eigenaar (branch `seo-verbeteringen`)

Dertien taken, elk in een eigen commit. Uitgangspunt: het bedrijf heeft nog geen klanten en nog geen
KvK-nummer; /tarieven/ (dus `data/bedrijf.json`) is de bron voor alle prijzen.

### Inhoud
- **Geen klantclaims**: label "Populairst" en "Most popular"/"Most chosen" weg (de kaart blijft
  uitgelicht), "Gemiddelde doorlooptijd" → "1 week, doorgaans geregeld", "Veel klanten komen jaarlijks
  terug" weg, "helpen wij met name senioren"/"we mainly help"/"we see many seniors" neutraal, "Vragen
  die wij vaak krijgen" → "Vragen en antwoorden", "op bezoek bij een klant" → "op een afspraak",
  "Most searched in Zaanstad" en een gemiddelde teruggave zonder bron weg. De vergelijking met een
  genoemde concurrent op de aangiftepagina is ook weg.
- **Box 3-dienstpagina** op "werkelijk rendement opgeven", met "bezwaar" als tweede zoekterm (title
  "Box 3 bezwaar of werkelijk rendement? Gratis check"). Procedure nagekeken op belastingdienst.nl.
- **Hoofdzoekwoord**: homepage op "Belastinghulp Zaanstad" (was "Zaandam en Zaanstad"); H2 op de
  aangiftepagina "in Zaanstad". Zaandam hoort bij /zaandam/.
- **Deadline-artikelen samengevoegd** op `/blog/einddatum-belastingaangifte-2026/` (title
  "Belastingaangifte 2026: deadline 1 mei 2027 (+ uitstel)"); `/blog/belastingaangifte-voor-1-april/`
  is een vangnet met een 301 in beide nginx-configs. Rechtgezet: bericht vóór 1 juli is een belofte
  van de Belastingdienst, geen garantie; de boete volgt na herinnering en aanmaning; belastingrente
  5% (2026) vanaf 1 juli als u na 1 mei aangifte doet en moet bijbetalen.
- **Ouderenkorting**: title "Ouderenkorting 2026: €2.067 + €540 alleenstaand | rekentool".
- **Senioren**: H1 "Belastingaangifte voor senioren, bij u thuis", de oude H1 als subkop; de twee
  prijsvragen in het FAQ samengevoegd.
- **Plaatspagina's** (9): omschrijving met "incl. btw" en "ook ’s avonds en in het weekend".
- **Bij de controle gevonden**: "maandelijks €100–€400 extra netto" op /blog/hypotheekrenteaftrek/ (geen
  basis; hangt af van hypotheek en inkomen) en "wij regelen uitstel tot 1 mei van het jaar erna" op het
  te laat-artikel (becon-uitstel vraagt een beconnummer en PKI-certificaat; er is nog geen KvK). Beide
  neutraal gemaakt, ook in het Engels.

### Techniek
- **Blogoverzicht**: dubbele kaart weg; `scripts/blog-kaarten-sync.js` zet kaarttitels op /blog/ en
  /en/blog/ én de artikellinks in llms.txt gelijk aan de paginatitel (draait mee in `bouw.js`).
- **Sitemap**: lastmod uit "Laatst bijgewerkt" op de pagina, anders de laatste commit; XML-controle
  na het bouwen. Live gecontroleerd: alle sitemaps geven 200 met text/xml.
- **JSON-LD**: bedrijfsblok ProfessionalService + AccountingService, adres zonder straat en regio,
  sameAs met LinkedIn; provider op dienstpagina's verwijst naar het bedrijfsblok; tweede Offer voor
  het box 3-tarief; Engelse auteur dezelfde Person als de Nederlandse. `check-jsonld.js` eist nu
  BreadcrumbList, bedrijfsblok, Person-auteur, Service met Offer, geen Review/AggregateRating, en
  alleen bestaande schema.org-typen.
- **Hreflang** klopte; de taalknop niet (8 Engelse artikelen wezen met "NL" naar zichzelf, 6
  dienstpagina's met "EN" naar /en/). `check-hreflang.js` controleert nu ook x-default en de knop.
- **KvK**: footer in de vorm "KvK: … · btw: …", alleen als ingevuld; identifier en vatID in de
  JSON-LD. Getest met tijdelijke nummers.
- **btw-vangnet**: config-sync faalt op "incl. btw" in de tekst zodra KOR true wordt.
- **llms.txt** bij; de Engelse pagina's verwezen naar `/en/llms.txt` (bestaat niet), nu `/llms.txt`.
- Nieuw: `scripts/meta-audit.js` (title, meta en H1 per pagina, met markeringen).

---

## 2026-10-23 (2) — Pagina's vereenvoudigd, twee knoppen (branch `eenvoud-conversie`)

Taak 14. Doel: rustiger pagina's en één duidelijke actie, voor meer aanvragen.

| Pagina | Secties | Woorden |
|---|---|---|
| Homepage | 11 → 7 | 1.911 → 851 |
| /diensten/belastingaangifte-laten-doen/ | 10 → 9 | 1.279 → 1.055 |
| 9 plaatspagina's | 11-12 → 5 | 1.403-1.664 → 1.136-1.325 |

- **Knoppen**: overal "Bel of app" (één knop met twee helften: bellen en WhatsApp, elk één tik)
  en "Bel mij terug". Ook in het menu, zwevend op grote schermen en in de mobiele balk. Andere
  knoppen zijn tekstlinks. `scripts/check-knoppen.js` (in `bouw.js`) bewaakt dat.
- **Homepage**: H1 en title "Belastingaangifte laten doen, bij u thuis in Zaanstad"; zes
  dienstentegels met prijs; Stan + vertrouwensstrip; gratis hulp in drie regels (de volledige
  lijst staat op /senioren/#gratis-hulp); het rekenvoorbeeld staat op /diensten/voorlopige-teruggave/.
- **Aangiftepagina**: 12 kenmerkblokken → 4; invalshoek "aangifte inkomstenbelasting", zodat
  hij niet met de homepage concurreert.
- **Plaatspagina's**: alle lokale inhoud in één blok onder de hero, algemene blokken compact
  onderaan. Met een script nagekeken: elk lokaal getal en elke eigennaam staat er nog. De
  €20-regel staat nu in een cfg-blok en verdwijnt vanzelf als de actie afloopt.
- **Rechtgezet**: studiekosten (sinds 2022 niet aftrekbaar) en de klantclaim "De meeste
  mensen komen bij ons met…".

---

## 2026-10-24 — Lead engine, module 1: aanvragen vangen (branch `lead-engine`)

Plan: aanvragen vangen, opvolgen en meten, en buurten kiezen voor flyers, binnen de AVG en
de Telecommunicatiewet. Module 1 komt in twee uitrolstappen live; zie `server-setup/APP.md`.

**Release A** (`6b01daf`, `8927f0f`, `607542b`). De formulieren gaan dan nog naar Formspree.
- **Klikmeting**: per klik ook de knop (menu, hero, balk, zwevend, slotblok, tekst), de
  broncategorie en de campagne- of partnercode. Nieuwe gebeurtenissen: binnenkomst via een
  flyer of partner, en rekentoolgebruik. De herkomst blijft per tabblad in sessionStorage,
  zonder ID. Bij een flyer of partner komt "(via flyer …)" achter de WhatsApp-tekst.
- **De app** (`app/`): Node 24 met de ingebouwde SQLite, zonder npm-pakketten, op de eigen
  VPS achter nginx.
  - `/api/aanvraag`: telefooncontrole, honeypot, tijdval, limieten en Origin-controle.
    Opgeslagen met toestemmingstekst en versie, herkomst en de berekening van een rekentool.
  - Melding per aanvraag via een mailwachtrij.
  - Herinneringslijst met dubbele opt-in, afmelden met één klik, en een jaarlijkse ronde die
    pas na goedkeuring uitgaat.
  - Bewaartermijnen worden 's nachts toegepast.
  - Mail via Brevo: SMTP op poort 2525, omdat DigitalOcean 25, 465 en 587 blokkeert, en als
    vangnet de Brevo-API.
- **Server**: `app-installeren.sh`, de systemd-unit, `nginx-app.conf` en het server-blok
  (`/api/`, `/beheer/`, `/app/` dicht), `APP.md`. Twijfelgevallen (te snel, veel links)
  worden bewaard met [Controleer] en niet weggegooid.

**Release B** (`d8c3763` en het privacybeleid). Pas uitrollen als APP.md §5 klopt.
- **Formulieren**: de 8 formulieren gaan naar de eigen app, met één opbouw. Velden: dienst,
  voorkeurstijd, en optioneel e-mail en opmerking. De toestemmingstekst noemt de
  bewaartermijn. `check-formulieren.js` (in `bouw.js`) bewaakt dat de tekst op de pagina
  gelijk is aan wat de app opslaat.
- **Rekentools**: "Zullen wij dit precies voor u uitrekenen? Laat uw nummer achter."
- **Nieuwe pagina's**:
  - /bedankt/: wat gebeurt er nu, met een .vcf om het nummer op te slaan;
  - /herinnering/, met een blok op drie pagina's en één regel op de homepage.
- **Mobiele balk**: de onderkant van elke pagina viel 20px achter de balk. Hersteld.
- **Privacybeleid (NL en EN)**:
  - nieuw: formulierdata, herkomst en sessionStorage, de herinneringslijst, de tellingen
    zonder cookies, het serverlogboek, doorverwijzers, en de verwerkers DigitalOcean, Brevo
    en Porkbun;
  - bewaartermijnen per soort gegeven;
  - Formspree eruit.

### Module 2: opvolging in /beheer (gaat mee met release B)
- **Inloggen**: naam, wachtwoord (scrypt) en een 6-cijferige code uit een authenticator-app
  (TOTP volgens RFC 6238, getest met de officiële testvectoren). Een code werkt maar één
  keer. Sessiecookie `__Host-` (Secure, HttpOnly, SameSite=Strict), CSRF-token en
  Origin-controle bij elke POST, CSP zonder inline scripts. Na 5 foute pogingen per adres
  15 minuten dicht; bij 20 in een uur dicht voor iedereen, met een mail.
  `app/beheer-gebruiker.js` maakt de gebruiker aan, met een QR-code in de terminal.
- **Lijst en detail**, gemaakt voor de telefoon:
  - filters op status, dienst, bron en periode, en zoeken op naam, nummer of e-mail;
  - grote knoppen voor bellen en WhatsApp;
  - status met één tik (met een notitie in de geschiedenis), notities, omzet;
  - rekentoolgegevens, herkomst en toestemming.
- **Handmatig toevoegen** voor wie belde of appte. Grondslag: zelf contact opgenomen.
- **Export** als CSV (puntkomma, BOM, beveiligd tegen formules) en als echte .xlsx (eigen
  zip-schrijver, in Excel geopend en gecontroleerd).
- **Privacy**: zoeken op nummer of e-mail, alles exporteren (JSON/CSV) of alles
  verwijderen. Het logboek noemt aantallen, nooit namen.
- **Herinnering**: voorbeeld van de mail en de tekst goedkeuren.
- **Status**: de mail, de wachtrij, de back-ups en het logboek, plus een proefmail.
- **Elke dag**:
  - het dagoverzicht (doordeweeks 17:30, in het weekend 08:30), ook bij 0 open;
  - een back-up (VACUUM INTO, 14 dagen);
  - de klikmeting inlezen (herhaalbaar).
- **Push** via Pushover of Telegram is ingebouwd maar staat uit, en gaat zonder
  persoonsgegevens.
- **QR-encoder** (`app/lib/qr.js`):
  - de test leest elke code terug en controleert Reed-Solomon;
  - module voor module gelijk aan qrcode-generator 1.4.4 (40 van de 40).

### Module 3: rapportage in /beheer/overzicht (gaat mee met release B)
- **Periodekeuze** bovenaan, voor de hele pagina: 4, 13 of 52 weken, dit jaar of alles.
- **Kerncijfers**: aanvragen, klanten, conversie, omzet en klikken op bellen of WhatsApp,
  met het verschil met de even lange periode ervoor.
- **Aanvragen per week**: tot 26 weken per week, daarna per maand.
- **Klikken op bellen en WhatsApp**: twee lijnen, met een legenda en een label aan het
  eind.
- **Tabellen met staafjes** per bron, dienst, rekentool en partner. Steeds aanvragen,
  klanten, conversie en omzet. Bij de rekentools ook "gebruikt" tegenover "aanvragen".
- **Klikken per knop**.
- **Flyers per buurt**: scans, klikken, aanvragen, klanten, omzet.
- **Klikken nu inlezen** met een knop, naast het nachtelijke inlezen.
- **Grafieken** als SVG van de server, volgens de dataviz-skill:
  - dunne kolommen met een afgeronde kop, lijnen van 2px, haarlijnen;
  - een tooltip bij aanwijzen, aantikken of Tab, en een tabel bij elke grafiek;
  - het palet gecontroleerd met de validator: alle controles PASS op wit;
  - elke grafiek smal en breed gerenderd, zodat de tekst leesbaar blijft;
  - geen inline scripts of stijlen, dus de CSP blijft streng.

### Module 4: buurtscore voor flyers en lokale ads (lokaal script, niet op de server)
- **`node scripts/buurtscore.js`** rangschikt de 97 buurten van Zaanstad (GM0479), Oostzaan
  (GM0431) en Wormerland (GM0880) per doelgroep. Er komen geen persoonsgegevens aan te pas.
- **Bronnen**:
  - CBS "Kerncijfers wijken en buurten" via OData (2025 = 86165NED). Het tabelnummer komt
    uit de catalogus en de kolommen uit DataProperties.
  - Is een cijfer leeg, dan neemt het script het jaar ervoor, en anders twee jaar ervoor.
    In 2025 komen inkomen, vermogen en armoede uit 2024, voor 80 tot 85 buurten.
  - De buurtgrenzen komen van PDOK; is de kaart van het jaar er nog niet, dan die van het
    jaar ervoor.
  - Ook getest met `--jaar 2026`. Het CBS splitst daar 65+ in 65-80 en 80+; het script telt
    die op. PDOK gebruikt daar andere veldnamen, en het script kan met beide werken.
- **Score 0-100** per doelgroep: een gewogen percentielrang. Het is een indicatie, geen
  voorspelling.
  - **Senioren**: % en aantal 65+.
  - **Woningbezitters**: % koop, % 25-45, nieuwbouw, bouwjaar < 10 jaar.
  - **Toeslagen**: % huur, corporatie, laagste 40% inkomens, armoede.
  - **Box 3**: mediaan vermogen, hoogste 20% inkomens, % 65+.
  - Buurten met minder dan 50 huishoudens vallen af (`--min-huishoudens`).
- **Uitvoer** in `intern/buurtscore/<jaar>/` (gitignored, bedrijfsgegevens):
  - `buurtscore.csv` en `buurtscore.xlsx`, met een blad per doelgroep, alle buurten en de
    uitleg;
  - `kaart.html`, een SVG-kaart per doelgroep met de top 10 genummerd;
  - `top10.html`, printbaar, met per buurt de huishoudens, de geschatte doelgroep, de
    flyerkosten (`--prijs 0,12`) en de QR-code;
  - 329 QR-codes als SVG.
- **QR-adres** per buurt en doelgroep:
  `<landingspagina>?utm_source=flyer&utm_medium=print&utm_campaign=<buurt>&utm_content=<doelgroep>`.
  Het overzicht in /beheer toont dan per buurt de scans, klikken, aanvragen en omzet. Alle
  329 codes zijn teruggelezen en gelijk aan het adres in de CSV.
- **Cache** in `intern/buurtscore/cache/`. Herhalen gaat zonder netwerk; `--vernieuw`
  haalt alles opnieuw op.
- **Controles**: de scripts die pagina's doorlopen, slaan `intern/` voortaan over. Het zijn
  lokale rapporten die nginx niet serveert.

### Module 5: partners in /beheer/partners (gaat mee met release B of later)
- **Alleen zakelijke relaties**:
  - een rechtsvorm is verplicht, uit een lijst (BV, eenmanszaak, stichting, ...);
  - "particulier" wordt geweigerd, ook in een import;
  - bij een eenmanszaak of zzp'er staat de regel erbij: geen ongevraagde mail, sms,
    WhatsApp of belacties;
  - geen scraping;
  - de app stuurt partners nooit iets.
- **Toevoegen** met de hand, of als CSV uit Excel:
  - puntkomma, komma of tab, en zowel UTF-8 als Windows-1252;
  - u ziet eerst een controle met de fout per regel, daarna gaan alleen de goede
    regels erin;
  - dubbele namen en codes worden herkend.
- **Per partner**:
  - een code voor `?ref=`, gemaakt van de naam (`Jansen Makelaardij B.V.` wordt
    `jansen-makelaardij`);
  - een link naar de pagina die bij het soort partner past: makelaar en
    hypotheekadviseur naar voorlopige teruggave, notaris en uitvaart naar
    erfbelasting, ouderenbond naar senioren;
  - een QR-code als SVG;
  - een **kaart als PDF (A5)** om af te geven, met "Doorverwezen door ...", een regel
    uit de beschrijving van de pagina (zonder prijzen), de QR-code, de link en het
    telefoonnummer. Op de kaart staan alleen onze eigen gegevens.
- **Cijfers per partner**, berekend uit de aanvragen en de klikmeting:
  - doorverwijzingen, klanten en omzet;
  - bezoeken via de link, en daarna bellen of WhatsApp.
  - Aanvragen die binnenkwamen voordat de partner bestond, worden gekoppeld zodra de
    code er is.
- **Privacy**:
  - Gestopt wist de contactpersoon, het nummer, het e-mailadres en de notities
    (privacybeleid: "zolang wij samenwerken"). De naam en de cijfers blijven.
  - /beheer/persoon vindt ook contactpersonen van partners, neemt ze mee in de
    export en wist ze bij "Alles verwijderen".
  - Het logboek noemt nummers, geen namen.
- **PDF** met een eigen kleine schrijver (`app/lib/pdf.js`):
  - Helvetica in WinAnsi, dus é, ’ en € werken;
  - de QR-code als vectorvlakken;
  - de test leest de code module voor module terug uit de PDF;
  - in pdf.js gerenderd en bekeken.

### Extra controle vóór de uitrol (2026-10-25)

Alle code van de lead engine opnieuw nagelopen, en de onderdelen die de tests niet
afdekten apart beproefd:
- **QR-codes**: 508 codes (versie 1 t/m 32, alle niveaus en maskers, ook echte partner-
  en flyerlinks) teruggelezen met een onafhankelijke scanner (jsQR): allemaal goed.
- **Mail**: STARTTLS (de route via Brevo op 2525), directe TLS, AUTH PLAIN en LOGIN, een
  verkeerd certificaat (geweigerd) en een trage server, tegen een lokale testserver.
- **In een echte browser** (Edge): flyerbezoek, terugbelformulier, rekentool,
  herinneringslijst (aanmelden, bevestigen, afmelden), zonder JavaScript, en /beheer op
  telefoonbreedte: 44 controles, geen fouten in de console.

Hersteld:
- **Kapotte cookie**: een cookie van een ander script met een losse `%` gaf een fout (500)
  op heel /beheer, ook op het inlogscherm. Zo'n cookie wordt nu overgeslagen.
- **Privacy, één persoon**: zoeken op telefoonnummer liet een inschrijving op de
  herinneringslijst onder het e-mailadres uit dezelfde aanvraag niet zien, en "Alles
  verwijderen" liet die staan. De pagina wijst daar nu op, met een knop om ook op dat
  adres te zoeken. Niet vanzelf meegenomen: een gedeeld adres of nummer kan van een
  huisgenoot zijn.
- **Mailwachtrij**: mails die nooit weg konden (mail niet ingesteld) bleven met namen en
  nummers staan. Ze gaan nu na 9 dagen weg, net als mislukte mails.
- **Back-ups**: precies 14 kopieën in plaats van 15, zodat "na uiterlijk 14 dagen ook uit
  de back-ups weg" klopt.
- **Klikmeting, 90 dagen**: het opruimen hing af van een cron die nooit kon draaien (er
  stond geen Node op de server). `app-installeren.sh` zet hem nu neer, als `www-data`.
- **/beheer/herinnering**: de terugbellink in het voorbeeld van de mail maakte de pagina
  op een telefoon breder dan het scherm.

### Brevo: geen volgen per persoon (2026-10-25)

In de melding van een proefaanvraag ging "Open in beheer" via `sendibt2.com`. Brevo zet
in elke mail een volgpixel en leidt links via een eigen klikteller, ook bij SMTP. Voor
mails aan Stan maakt dat niet uit; voor de bevestiging en de herinnering aan mensen op
de lijst wel: zij gaven toestemming voor die mail, niet om gevolgd te worden.
- **De mail gaat via de API van Brevo** (`MAIL_VIA=brevo-api`), met per ontvanger
  `contactPixelTrackingConsent: false`. Brevo telt opens en kliks dan alleen anoniem,
  in totalen (Brevo-changelog, 20 juli 2026). Daarvoor moet in Brevo de toestemming
  per contact aanstaan; APP.md stap 4e.
- **Alleen IPv4** naar `api.brevo.com`, zodat het adres bij Authorized IPs blijft
  kloppen.
- **Privacybeleid** (NL en EN): Brevo telt anoniem, alleen in totalen.
- `testmail.js` noemt bij een 401 via de API ook de IP-lijst van Brevo.

### Brevo telt anoniem (2026-10-26)

Brevo-support bevestigde dat het volgen in transactionele mail niet helemaal uit kan,
maar wel anoniem: alleen totalen, niet per persoon. De instelling staat onder Settings >
Automations > Transactional emails > Tracking ("Anonymous email tracking"); als extra
slot kan Settings > Contacts > Per-contact pixel tracking consent, met "unknown consent"
op No. Anoniem tellen valt onder de uitzondering van artikel 11.7a, derde lid, onder b,
van de Telecommunicatiewet (geen of geringe gevolgen voor de privacy), dus zonder
toestemming. Het privacybeleid zegt al dat Brevo anoniem telt (`6fcac8d`). APP.md
stap 4e heeft nu de exacte menupaden. De branches `privacy-correctie`, `mailjet` en
`privacy-mailjet` zijn daardoor niet nodig; `mailjet` blijft als terugvaloptie.

---

## 2026-10-26 — Snelheid en opruimen (branch `snelheid`)

Wat een bezoeker bij het eerste bezoek binnenhaalt aan HTML, CSS en lettertypen
(over de lijn, dus na gzip): homepage 171,0 → 123,4 KB, een blogartikel 173,7 →
126,8 KB. Ruim een kwart minder, zonder dat er iets aan de pagina's verandert.

- **Lettertypen 153 → 107 KB.** Eruit: de gewichten 200-399 van de serif (de site
  vraagt nooit minder dan 400) en bij beide de breuk- en tabelcijfers, die de CSS
  nergens aanzet. De letters en hun breedtes zijn precies gelijk; kerning, fi/fl en
  de IJ via HarfBuzz ook. Kleiner kon (97 KB, door ook 700-900 en optische grootte
  onder 18 weg te halen), maar dan rekent fontTools de rest om en rondt af: in een
  vergelijking van alle pagina's brak daardoor op 2 van de 210 pagina-breedtes een
  regel anders af. Daarom niet. Omdat "Source" een Reserved Font Name van Adobe is,
  heet de aangepaste serif **BHZ Serif**, ook in de CSS. `fonts/OFL.txt` (licentie),
  `scripts/fonts-maken.py` (hoe, en hoe opnieuw). Nieuwe bestandsnamen, want nginx
  laat lettertypen een jaar cachen.
- **`belasting.css` is de enige bron.** Elke CSS-wijziging ging tot nu toe met de
  hand in twee bestanden. `scripts/minify-css.js` maakt het `.min.css`-bestand nu
  uit de bron (alleen commentaar en witruimte eruit), in `bouw.js` vóór
  `hash-css.js`; `--check` faalt als ze uit elkaar lopen.
- **61 ongebruikte CSS-regels weg** uit de stylesheet: de reviewcarrousel (er
  staan geen reviews op de site), oude knoppen (`.btn-primary`, `.btn-secondary`,
  `.btn-orange`, `.btn-white`, `.btn-outline-white`, `.tarief-btn`), `.nav-cta`,
  `.cta-phone`, `.mid-cta-phone`/`-wa`, `.wa-label` en twee animaties. Stylesheet
  9,1 → 8,1 KB na gzip. Voorwaarde: de class of het element komt in geen enkele
  pagina en in geen enkel script voor.
- **Inline CSS van de homepages** teruggebracht tot wat die pagina zelf gebruikt:
  NL 41 → 30 KB, EN 42 → 33 KB (onder meer de CSS van eerder verwijderde secties:
  teruggave, doelgroepen, tarieven). De CSS blijft leesbaar.
- **Dood script weg**: de "Testimonials slider" op 5 pagina's (EN-homepage,
  Krommenie en Zaandam in NL en EN) zocht naar een carrousel die niet meer bestaat.
- **Minder beweging**: wie in het systeem "beweging beperken" aanzet, krijgt geen
  inschuivende hero, kaarten of knipperende stip meer (`prefers-reduced-motion`).
- **nginx** (met de hand, `server-setup/nginx-bijwerken.sh`, DEPLOY.md §4d):
  HTTP/2 aan (de server sprak alleen HTTP/1.1), `charset utf-8` voor llms.txt en
  andere tekstbestanden, en `/.git/` en de `.md`-werkdocumenten dicht. Tot nu toe
  waren `/.git/config` en het uitrollogboek `/.git/logs/HEAD` op te vragen.
- **Opgeruimd**: `server-setup/nginx-server-block-snippet.conf` (een oude config met
  een andere webroot; wie hem had toegepast, had de site platgelegd), README.md
  van UTF-16 naar UTF-8.
- **Bewust niet gedaan**: Google Analytics laadt nog op elke pagina vóór de
  toestemming (Consent Mode v2, keuze van juli); dat is aan de eigenaar.
  `js/seizoen.js` en `data/seizoen.json` laadt geen pagina, maar ze blijven voor de
  beslissing over de seizoensstrip in januari. De samengevoegde blogpagina's
  blijven als vangnet (nginx stuurt ze door). JavaScript niet geminificeerd: gzip
  doet daar het meeste al. De sitemap niet opnieuw gebouwd: er is inhoudelijk
  niets veranderd.

## 2026-10-27 — Controle en vindbaarheid in AI-antwoorden (branch `controle-ai-2026-10`)

Nagekeken: de live site na de snelheidsronde, toegankelijkheid (axe-core 4.10,
WCAG 2.2 AA plus best practices, alle 106 pagina's op 390 en 1280 px), alle 122
externe links, wat AI-crawlers te zien krijgen, en de posities in Bing en Google.

- **AI-crawlers**: GPTBot, OAI-SearchBot, ChatGPT-User, PerplexityBot, ClaudeBot,
  Claude-SearchBot, Bingbot, Googlebot en Applebot krijgen elke pagina volledig
  (200, alle tekst en JSON-LD in de HTML). Hier hoefde niets aan.
- **Bing** (bron van Copilot en een bron van ChatGPT): bij de lokale zoekvragen
  staat de site meestal bovenaan; de nulmeting staat in `docs/ai-zichtbaarheid.md`.
  Bing toonde bij een deel van de pagina's nog oude titels.
- **IndexNow vanzelf**: `auto-deploy.sh` meldt na elke uitrol de gewijzigde
  pagina's (`indexnow.js --sinds`). Die stap stond in DEPLOY.md, maar ging met de
  hand. `--sinds` meldt nu alleen pagina's uit de sitemap, plus verwijderde.
- **AI-herkomst klopte niet**: ChatGPT zet `utm_source=chatgpt.com` achter zijn
  links, en een utm-code ging vóór de verwijzende site. Zo'n bezoek of aanvraag
  telde dus als "campagne". Nu als AI, in `js/tellingen.js` en `app/lib/bron.js`
  tegelijk (de test legt ze naast elkaar, 7 gevallen erbij). Ook erbij: Grok,
  Mistral, DeepSeek, Meta AI en Microsoft 365 Copilot. In /beheer kan "AI (ChatGPT
  e.d.)" nu ook als antwoord op "Hoe kent deze persoon ons?".
- **Toegankelijkheid**, uit de axe-scan:
  - kruimelpad als `<nav aria-label="Kruimelpad">` (92 pagina's), scheidingstekens
    met `aria-hidden`, de huidige pagina met `aria-current`;
  - de zwevende belknop als `<aside aria-label="Contact">` (85 pagina's) en de
    tekstgrootteknoppen (A, A+, A++) als `<aside>` met een naam, zodat ze in een
    paginagebied staan;
  - brede tabellen (77, op 48 pagina's) die op een smal scherm opzij schuiven,
    krijgen een tabstop en een naam, maar alleen als ze echt niet passen
    (`js/toegankelijkheid.js`);
  - de links in de vertrouwensblokken op de homepage zijn onderstreept: ze
    verschilden alleen in kleur van de tekst eromheen (contrast 1,13:1).
  - Na deze ronde meldt axe niets meer op de 99 gewone pagina's, op 390 en 1280 px.
    De 7 doorstuurpagina's sturen meteen door; daar meet axe de pagina waar ze
    naartoe wijzen.
- **Kapotte link**: twee zorgtoeslagblogs wezen naar een pagina van Dienst
  Toeslagen die niet meer bestaat (404). Nu naar de proefberekening, zoals de
  rest van de site. Eén verhuisde link van Rijksoverheid bijgewerkt.
- `js/toegankelijkheid.js` en `js/tellingen.js` met `?v=20261027`: de browser
  bewaart scripts een week.
- **Gemeten, niet veranderd**: op een trage mobiele verbinding is de LCP 0,8–2,6 s
  en de CLS 0. Google Analytics (`gtag.js`) is 176 KB van de 320 KB die een eerste
  bezoek binnenhaalt; zie de aparte branch `ga-na-toestemming`.
- Het plan voor zichtbaarheid in AI-antwoorden (eenmalige stappen, maandelijkse
  meting, vragenlijst, nulmeting) staat in `docs/ai-zichtbaarheid.md`. Lokaal,
  net als de andere analyses, want er staan zoekcijfers in.

## 2026-10-27 (2) — Google Analytics pas na "Accepteren" (branch `ga-na-toestemming`)

Aparte branch, bovenop `controle-ai-2026-10`: de eigenaar beslist of dit live gaat.

- Google Analytics laadde op elke pagina vóór de keuze in de cookiebalk
  (Consent Mode v2 op "denied", keuze van juli 2026). gtag.js stuurt dan al
  meetsignalen zonder cookies naar Google, terwijl de cookiebalk en het
  privacybeleid zeggen "alleen met uw toestemming". En gtag.js is 176 KB over de
  lijn: meer dan de rest van een eerste bezoek samen (±145 KB).
- Nu laadt `consent.js` Google Analytics, net als Clarity, pas na "Accepteren",
  of meteen bij een volgend bezoek als dat al eerder gebeurde. Het tagblok is uit
  104 pagina's weg. Zonder toestemming gaat er niets naar Google of Microsoft: de
  pagina's laden verder niets van buiten.
- Na "Accepteren" alleen `analytics_storage` aan; de advertentiesignalen blijven
  uit. De toestemming is voor statistieken.
- Wat GA4 mist: niets wat in de rapporten stond. Google gebruikt de signalen zonder
  toestemming alleen om bezoekers bij te schatten, en pas vanaf 1.000 gebruikers
  per dag met toestemming. De eigen tellingen (klikken, formulieren, herkomst)
  tellen iedereen, zonder cookies.
- Privacybeleid NL en EN aangepast; laatst bijgewerkt 27 oktober 2026.
  `consent.js` met `?v=20261027`.
- Getest in Edge, met alles naar buiten geblokkeerd: zonder keuze gaat er niets
  weg; na Accepteren gtag.js en Clarity, met de toestemming vóór de config; een
  volgende pagina laadt ze meteen; na Weigeren gaat er niets weg.

## 2026-10-29 — Content-Signal in robots.txt (branch `robots-content-signal`)

- `robots.txt` zegt nu ook met een Content-Signal-regel (contentsignals.org) dat de
  site mag dienen voor zoeken, als bron voor AI-antwoorden en voor training:
  `search=yes, ai-input=yes, ai-train=yes`. Het is een voorkeur, geen regel die een
  crawler moet volgen. Het voorbeeld van de test (isitagentready.com) zette
  `ai-input=no`; dat vraagt AI-diensten juist om de site niet als bron te gebruiken.
- Alle crawlers staan in één groep. Een crawler met een eigen groep leest alleen die
  groep, dus anders kreeg alleen `*` het signaal. De toegang is per crawler precies
  gelijk (`Allow: /`), nagelopen volgens RFC 9309. Erbij gezet: Claude-SearchBot,
  Claude-User en Perplexity-User; die mochten via `*` al.
- De andere punten van die test niet gedaan: ze zijn voor sites met een openbare API
  of logins voor software (API-catalogus, OAuth, MCP, auth.md, DNS-AID en dergelijke),
  of leveren niets op (Markdown voor agents). WebMCP is een proef in Chrome; later
  opnieuw bekijken. De afweging staat in `docs/ai-zichtbaarheid.md`.

## 2026-10-30 — Rekentools fase 1: zorgtoeslag en huurtoeslag (branch `rekentools-fase-1`)

Aanleiding: ±5.400 vertoningen in Google sinds mei op rekenvragen ("hoeveel huurtoeslag
krijg ik", "zorgtoeslag 2026 tabel"), met 4 klikken, op plek 30 tot 60. De pagina's
waren niet het beste antwoord: de huurtoeslagtool rekende met een zelfbedachte
benadering, en voor de zorgtoeslag was er geen tool.

- **`js/rekenregels.js`**: de formules van Dienst Toeslagen ("Berekening zorgtoeslag
  2026" en "Berekening huurtoeslag 2026", plus de Wet op de huurtoeslag waar de brochure
  kort is). Eén bestand voor de browser, de tabellen en de controle.
- **`scripts/check-rekenregels.js`** (in bouw.js): rekent de officiële rekenvoorbeelden
  uit beide brochures na (Wouter €129, Marit en Rik €103, Sem €295, Demi en Sophie €492,
  Marina €307) plus ruim 8.600 eigenschappen (nooit negatief, meer inkomen nooit meer
  toeslag). Faalt na de jaarwisseling tot de nieuwe voorbeelden erin staan.
- **`scripts/rekentabellen.js`** (in bouw.js): zet vaste tabellen en bedragen in de HTML,
  tussen `<!-- tabel:... -->` en `<!-- r:... -->`, uitgerekend met dezelfde code. AI-diensten
  en zoekmachines lezen geen JavaScript; deze tabellen wel. `--check` faalt als een
  tabel afwijkt.
- **Nieuw: `/rekentools/zorgtoeslag/`**, met tabellen per inkomen (alleen en met
  toeslagpartner), voorwaarden, "net 18 of student" en vragen.
- **`/blog/huurtoeslag-berekenen/` opnieuw gebouwd** op hetzelfde adres: de 7 stappen uit
  de brochure, met huishouden, leeftijd onder 21, inkomen van medebewoners en vermogen;
  tabellen voor 1, 2 en 3+ personen en jongeren; "tot welk inkomen" in de uitkomst. De
  oude tekst "hoe hoger uw inkomen, hoe hoger uw eigen bijdrage" klopt sinds 2026 niet
  meer (de basishuur is vast; er komt een inkomenscorrectie af).
- **`/blog/huurtoeslag-grens/`**: tabel "tot welk inkomen krijgt u huurtoeslag" per huur
  en huishouden; voorwaarden aangevuld (getekend huurcontract, eigen douche of bad sinds
  1 maart 2024).
- **Rechtgezet**:
  - "tot €522 per maand" was een bedrag uit 2025 (AUDIT.md r.267). Het maximum in
    2026 is €523 alleen, €525 met 2 en €537 met 3 of meer personen. Aangepast op
    `/blog/huurtoeslag-aanvragen/`, `/en/blog/rent-benefit/` en `/en/`.
  - Het Engelse rekenvoorbeeld (€680 huur, €22.000 inkomen) noemde "± €450" met een
    eigen bijdrage van "± €230". Volgens de formule is het €413, met een basishuur van
    €202,52.
  - "Dienst Toeslagen publiceert geen vast maximumbedrag" (zorgtoeslag, NL en EN): de
    brochure noemt €1.550 per jaar, €129 per maand.
  - "Uw kale huur mag niet hoger zijn dan €932,93" (`/diensten/toeslagen/`) en "must
    not exceed" (EN): sinds 2026 mag dat wel; alleen het deel daarboven telt niet.
  - "Ik ben 19 en huur een kamer: dat kan" (`/diensten/eerste-baan/`, EN): alleen
    voor een zelfstandige woonruimte.
  - Zorgtoeslag "vanaf uw achttiende": vanaf de eerste dag van de maand na de 18e
    verjaardag.
- `data/fiscale-cijfers.json`: 16 nieuwe waarden met bron (de brochures), 9 bestaande
  opnieuw nagelezen. `data/aanvraag.json`: rekentool "zorgtoeslag", zodat de berekening
  bij een aanvraag in /beheer komt (de app herstart zichzelf na de uitrol).
- `js/rekenhulp.js`: velden die alleen zichtbaar zijn als ze ertoe doen (`data-rh-als`);
  verborgen velden gaan niet mee naar het formulier.
- Opmaak: tabeltitel boven het schuifkader (een `<caption>` werd op de telefoon
  afgekapt); de eerste kolom blijft staan bij opzij schuiven; `.tabel-scroll` is
  gepositioneerd, anders maakte de tekst "geen" voor schermlezers de pagina op een
  telefoon 1.464 px breed.
- Getest in Edge: de officiële voorbeelden geven in de rekentool dezelfde bedragen, het
  formulier krijgt de berekening mee, geen consolefouten; axe zonder meldingen op 390 en
  1280 px; geen pagina breder dan het scherm.

### Rekentool belastingteruggave (zelfde branch)

- **Nieuw: `/rekentools/belastingteruggave/`**: loon en ingehouden loonheffing van de
  jaaropgave erin, en de rekentool rekent de inkomstenbelasting 2026 uit met de tarieven
  van box 1 en de tabellen algemene heffingskorting en arbeidskorting van de
  Belastingdienst. Uitkomst: wat u terugkrijgt of moet bijbetalen, met de uitleg waarom
  (deel van het jaar gewerkt, geen loonheffingskorting, twee werkgevers). Voor wie alleen
  loon heeft en de AOW-leeftijd nog niet bereikt. Het aanvraagformulier gaat naar de
  dienst Eerste baan (€49).
- Tabel "inkomstenbelasting bij alleen loon" van €5.000 tot €75.000. Bedragen eerst
  afgerond en dan afgetrokken, zodat elke rij op de euro klopt. Tot €11.359 loon betaalt
  u in 2026 geen inkomstenbelasting (op de site: ongeveer €11.300).
- 12 nieuwe waarden in `fiscale-cijfers.json` (schijfgrens 2, afbouw algemene
  heffingskorting, alle schijven van de arbeidskorting), met de tabellen als bron.
  `check-rekenregels.js` toetst de randen van die tabellen: op elke schijfgrens geven twee
  formules op minder dan €1 na hetzelfde.
- Links vanaf `/blog/belastingteruggave/`, `/diensten/eerste-baan/`, het overzicht van de
  rekentools en `llms.txt`.

### Rekentools erfbelasting en schenkbelasting (zelfde branch)

- **Nieuw: `/rekentools/erfbelasting/` en `/rekentools/schenkbelasting/`**. Eén rekenregel
  voor beide (`erfschenkbelasting` in `js/rekenregels.js`): bedrag min de vrijstelling, en
  daarover het lage tarief tot €158.669 en het hoge daarboven. Vrijstellingen en tarieven
  2026 van de Belastingdienst; de minimale partnervrijstelling van €213.915 bij een
  nabestaandenpensioen uit de Toelichting Erfbelasting 2026. Per keuze een melding met de
  voorwaarden (samenwonend partner, kind met een beperking, ouders samen, opa en oma
  samen, eenmalig verhoogd, dure studie).
- Tabellen per bedrag en erfgenaam of ontvanger, en losse bedragen ("een kind dat
  €100.000 erft, betaalt €7.377") tussen markeringen.
- 16 nieuwe waarden in `fiscale-cijfers.json`. De Belastingdienst geeft hier geen
  rekenvoorbeeld; `check-rekenregels.js` rekent negen met de hand uitgerekende gevallen na,
  en dat de belasting nooit daalt bij een hoger bedrag en nooit hoger is dan het bedrag.
- Aanvragen via deze tools gaan naar de dienst Erfbelasting (op offerte). Links vanaf
  `/diensten/erfbelasting-schenking/`, het overzicht en `llms.txt`.

### Rekentool zorgkosten, en de zorgkostenregels op de blogs rechtgezet (zelfde branch)

- **Nieuw: `/rekentools/zorgkosten/`**. Rekenregel `zorgkosten` in `js/rekenregels.js`, in
  de volgorde van het Handboek 2026: eerst de verhoging (40%, of 113% als u of uw partner
  op 1 januari de AOW-leeftijd had, alleen bij een drempelinkomen tot €41.123, en alleen
  over medicijnen, hulpmiddelen, vervoer, dieet en kleding; niet over behandelingen en
  ziekenbezoek), dan de drempel eraf (€166/€332 vast, 1,65%, boven €51.411 €848 + 5,75%).
  Tabellen: de drempel per inkomen, en een rekenvoorbeeld (NL en EN).
- 15 nieuwe waarden in `fiscale-cijfers.json`, met de oude bedragen als "verouderd":
  drempel (€136, €8.070, €40.345, €666), grens verhoging (€35.375, €46.440), €0,23 per km
  (2026: €0,25), kleding en beddengoed (€300/€750; 2026: €330/€825), en €925 vervoer.
- **`/blog/zorgkosten-aftrekken/` en `/en/blog/healthcare-costs-deduction/`**: drempeltabel
  van een oud jaar vervangen; de "vermenigvuldigingsfactor 2,13 / 1,40 voor 65+" bestond
  niet (het is een verhoging van 113% of 40%, met één grens); rolstoel, krukken en bril
  stonden als aftrekbaar, de tandartscontrole als niet aftrekbaar; ziekenbezoek "minstens 1
  keer per week" vervangen door de echte voorwaarden. FAQ en JSON-LD mee.
- Tip 2 en tip 8 in `/blog/belastingaangifte-tips/` en `/en/blog/tax-return-tips/` op
  dezelfde manier. In zes andere artikelen stonden een bril, lenzen, woningaanpassingen of
  de eigen bijdrage Wlz/Wmo als aftrekbaar; rechtgezet.
- Aanvragen via deze tool gaan naar de dienst Belastingaangifte. Links vanaf het blog, het
  overzicht, `/senioren/` en `llms.txt`. In `aanvraag.json` ook de dienst per pagina voor
  de nieuwe rekentools.

### Rekentool box 3 (zelfde branch)

- **Nieuw: `/rekentools/box-3/`**. Rekenregel `box3` in `js/rekenregels.js`, met de zes
  stappen van belastingdienst.nl ("Hoe is het box 3-inkomen op mijn voorlopige aanslag
  2026 berekend?"): fictief rendement (1,28% / 6,00% / 2,70% over schulden boven €3.800
  per persoon), min het heffingsvrij vermogen, het aandeel in procenten, 36%. Met een
  fiscale partner per partner de helft.
- De tekst van de Belastingdienst zegt "rond af op 3 decimalen", maar alle vijf
  rekenvoorbeelden kappen af op 2 decimalen en ronden de bedragen naar beneden af. De
  rekentool doet het zoals de voorbeelden, en komt op alle vijf op de euro uit (ook de
  tussenstappen); `check-rekenregels.js` controleert ze.
- Tabellen: box 3-belasting per vermogen, alleen spaargeld of alleen beleggingen, zonder
  en met fiscale partner. Wie belasting betaalt, krijgt een melding over het werkelijk
  rendement; de aanvraag gaat naar de dienst Box 3.
- Links vanaf het overzicht, de drie box 3-artikelen, `/diensten/box-3-bezwaar/`, de
  Engelse box 3-blog en `llms.txt`.

### Rekentool kindgebonden budget (zelfde branch)

- **Nieuw: `/rekentools/kindgebonden-budget/`**. Rekenregel `kindgebondenBudget` in
  `js/rekenregels.js`, met de vijf stappen uit "Berekening kindgebonden budget 2026" van
  Dienst Toeslagen: het maximum uit de tabel (1 kind €2.580 met partner / €5.996
  alleenstaand, 2 kinderen €5.160 / €8.576, vanaf het 3e kind €2.580), €724 of €964 extra
  voor kinderen van 12-15 en 16-17, en 7,6% van het inkomen boven €29.736 (alleenstaand)
  of €39.141 (partners) eraf. Per maand naar beneden afgerond.
- Rekenvoorbeeld 1 en 3 van de brochure komen op de cent uit (€392 en €497 per maand).
  Voorbeeld 2 in de brochure van 2026 noemt nog de uitkomst van 2025 (€510); met de
  bedragen van 2026 is het €533. Staat in `check-rekenregels.js`.
- 11 nieuwe waarden in `fiscale-cijfers.json`, met de bedragen van 2025 als "verouderd".
- Het blog `/blog/kindgebonden-budget/` noemde "rond de €2.500"; nu de echte bedragen en
  een tabel. Links vanaf het overzicht, `/diensten/toeslagen/` en `llms.txt`.

### Rekentool hypotheekrenteaftrek op de gedeelde cijfers (zelfde branch)

- `/blog/hypotheekrenteaftrek-berekenen/` rekende met drie vaste getallen in een eigen
  script (35,75%, 37,56%, 0,35%), die elk jaar met de hand bij moesten. De velden zijn nu
  gekoppeld aan dezelfde berekening als `/rekentools/voorlopige-teruggave/`, met de cijfers
  uit `fiscale-cijfers.json`. Zelfde opmaak en uitkomst; het gebruik telt nu ook mee in de
  tellingen, en er is een melding als de rente niet hoger is dan het eigenwoningforfait.

### Rekentool belasting op AOW en pensioen (zelfde branch)

- **Nieuw: `/rekentools/aow-pensioen/`**. Rekenregel `aowBelasting` in `js/rekenregels.js`
  voor wie het hele jaar de AOW-leeftijd heeft: 17,85% tot €38.883 (vóór 1946 geboren:
  €41.123), algemene heffingskorting €1.556 met 3,195% afbouw, ouderenkorting, alleenstaande
  ouderenkorting en de arbeidskorting voor AOW'ers, min de ingehouden loonheffing van SVB,
  pensioenfonds en werkgever: terugkrijgen of bijbetalen. Bij bijbetalen een melding over
  de loonheffingskorting en de voorlopige aanslag.
- 12 nieuwe waarden in `fiscale-cijfers.json` uit de tabellen 2026 "het hele jaar de
  AOW-leeftijd". De arbeidskorting is volgens de tabel vanaf €132.921 nul; de formule komt
  daar op €1,81, dus die grens staat er apart in.
- Geen rekenvoorbeeld van de Belastingdienst; `check-rekenregels.js` controleert de randen
  van de tabellen en met de hand uitgerekende gevallen.
- **`/blog/aow-en-belasting/` en `/en/blog/aow-and-tax/`**: de algemene heffingskorting
  stond als €3.115; met de AOW-leeftijd is die €1.556. De alleenstaande ouderenkorting
  hangt af van AOW voor alleenstaanden, niet van "geen fiscale partner". De vuistregel
  "AOW circa €1.400 per maand, €0 tot €50 inhouding" had geen bron; nu: belastingvrij tot
  ongeveer €23.300 (alleenstaand), uitgerekend.
- Links vanaf het overzicht, `/senioren/`, de rekentool ouderenkorting, drie
  seniorenartikelen en `llms.txt`.

### Rekentool giftenaftrek (zelfde branch)

- **Nieuw: `/rekentools/giftenaftrek/`**. Rekenregel `giftenaftrek` in `js/rekenregels.js`:
  gewone giften boven de drempel (1% van het drempelinkomen, minimaal €60) en tot 10% van
  het drempelinkomen; periodieke giften zonder drempel en maximum; 25% extra voor een
  culturele ANBI, samen hoogstens €1.250 (eerst over de periodieke giften), opgeteld bij
  de giften én bij het maximum.
- De drie rekenvoorbeelden van belastingdienst.nl ("Voorbeelden berekening giften aan een
  culturele ANBI": €3.550, €7.250, €7.250) en het voorbeeld op `/blog/giften-aftrekken/`
  komen precies uit; `check-rekenregels.js` controleert ze.
- 6 nieuwe waarden in `fiscale-cijfers.json`. Links vanaf het blog (NL en EN), het
  overzicht en `llms.txt`.

## 2026-11-25 — consent.js met defer (branch `snelheid-consent-defer`)

- **`/js/consent.js` houdt de pagina niet meer op.** Het stond op alle 122 pagina's
  zonder `defer` in de `<head>`: de browser wachtte met de opbouw tot het script binnen
  was. Nu met `defer` (en `?v=20261125`), ook in de doorstuurpagina's van
  `scripts/config-sync.js`. Niets op de site roept `gtag` of `dataLayer` aan voordat de
  pagina gelezen is, en de cookiebalk kwam al pas bij `DOMContentLoaded`; die verschijnt
  dus op hetzelfde moment. Uiterlijk, teksten en SEO-gegevens zijn niet veranderd.

## 2026-11-26 — SEO-gaten uit Search Console, fase 1: techniek (branch `seo-content-gaps`)

- **Doorverwijsketen weg.** `/blog/belastingaangifte-voor-1-april/` stuurde via
  `/blog/einddatum-belastingaangifte-2026/` door; nu direct naar
  `/blog/einddatum-belastingaangifte/`. `-2025` en `-2026` stonden in git al direct
  goed, maar **de live server draaide nog de oude config** (gemeten op 26-11-2026:
  `-2025` gaf 301 naar `-2026`, en `-2026` gaf 200 met een meta-refresh). Dit werkt
  pas na `server-setup/nginx-bijwerken.sh` (DEPLOY.md §4d).
- **Twee 404's uit Search Console** krijgen een 301: `/en/blog/giften-aftrek/` naar
  `/en/blog/donations-deduction/`, `/en/blog/ouderenkorting-2026/` naar
  `/en/blog/elderly-tax-credit/`. Geen interne link wees ernaar.
- **Nederlands op Engelse pagina's** vertaald (zichtbaar en in de BreadcrumbList):
  healthcare-benefit ("precies", "Hulp nodig met …"), late-tax-return ("Tax return
  te laat", "te late"), tax-return-tips ("meer belastingteruggave"),
  pension-tax-return ("Pensioen"), healthcare-costs-deduction ("aftrekken of the
  belasting"). Alle `/en/`-pagina's nagelopen. Bewust gelaten: `knowsAbout` in het
  bedrijfsblok (één entiteit voor beide talen, uit `data/bedrijf.json`), de
  formuliernaam *Model opgaaf gegevens voor de loonheffingen* en Nederlandse termen
  tussen haakjes.

## 2026-11-26 — SEO-gaten uit Search Console, fase 2: zoekwoorden op bestaande pagina's (branch `seo-content-gaps`)

Elke zoekterm staat op een natuurlijke plek (meta, intro of H2, en één FAQ-vraag), niet herhaald.

- **Huurtoeslag (vroeger huursubsidie)** op `/blog/huurtoeslag-aanvragen/`, `-berekenen/` en
  `-grens/`: in de meta description, de intro en een FAQ "Is huursubsidie hetzelfde als
  huurtoeslag?". Bron voor de oude naam: Staatsblad 2005, 692 ("Huursubsidiewet" wordt
  "Wet op de huurtoeslag").
- **Nieuwe H2 "Huurtoeslag in de vrije sector"** op `/blog/huurtoeslag-aanvragen/`: geen
  maximale huurgrens meer sinds 2026 (in 2025 €900,07), van wie u huurt maakt niet uit, er
  wordt gerekend met hoogstens €932,93. Rekenvoorbeeld (€1.150 huur, €26.000 inkomen) via
  `<!-- r:huurtoeslag-vrije-sector-1150 -->` in `scripts/rekentabellen.js`. De FAQ over een
  particuliere verhuurder zei nog dat de huur "onder de maximale huurgrens" moest liggen.
- **`/en/blog/rent-benefit/`**: "rent allowance" is de hoofdterm (H1, tekst, kruimelpad);
  "housing allowance" en "housing benefit" in de intro en een FAQ.
- **`/en/blog/healthcare-benefit/`**: H1 "Healthcare allowance (zorgtoeslag) 2026: …",
  "healthcare allowance" in de tekst.
- **`/en/blog/healthcare-costs-deduction/`**: "medical expenses" in title, H1 en intro; FAQ
  "Can I deduct my health insurance premium?" (nee: premie en eigen risico zijn niet
  aftrekbaar, overzicht zorgkosten 2026 van de Belastingdienst).
- **Nieuwe H2 "Zorgtoeslag met terugwerkende kracht aanvragen"** op
  `/blog/zorgtoeslag-aanvragen/`, met rekenvoorbeeld (€32.000, `zorgtoeslag-32k-*`).
- **Nieuwe H2 "Zorgtoeslag met een toeslagpartner"** op `/blog/zorgtoeslag-grens/`: wie
  toeslagpartner is (met de twee situaties die na 2026 vervallen), grenzen samen, rekenvoorbeeld
  (`zorgtoeslag-partners-45k-maand`, `zorgtoeslag-30k-maand`). De H3 in "Wanneer vervalt"
  verwijst er nu naar.
- **Nieuwe H2 "WOZ-waarde opvragen in Zaanstad"** op `/blog/woz-bezwaar-zaanstad/`:
  aanslag, digitale belastingbalie, wozwaardeloket.nl, taxatieverslag (eigenaar of huurder).
- **Nieuwe H2 "Hoe ver terug kunt u belasting terugvragen?"** op `/blog/belastingteruggave/`:
  de 5-jaarstermijn met de jaren uit `data/datums.json`, drie routes, link naar
  `/diensten/correctie-late-aangifte/`.
- **Nieuwe H2 over de IACK** op `/blog/heffingskortingen/`, met voorwaarden en rekenvoorbeeld.
  Vier nieuwe waarden in `fiscale-cijfers.json` (`iack_drempel`, `iack_pct`, `iack_aow_pct`,
  `iack_aow_max`). In het overzicht stond de IACK als "werkende alleenstaande ouders"; ook de
  minstverdienende partner krijgt hem.

**Gecorrigeerd, want in strijd met de bron:**
- **Aanvraagtermijn toeslagen.** De site zei "tot 1 september van het jaar erna" en "voor 2025
  is de termijn voorbij". Dienst Toeslagen (gecontroleerd 26-11-2026): zorgtoeslag, huurtoeslag
  en kindgebonden budget over 2025 kunnen nog tot en met 31 december 2026, over 2026 tot en met
  31 december 2027; met uitstel voor de aangifte tot het einde daarvan. Op de pagina's van deze
  fase aangepast, met `data-jaar="vorig_jaar"`/`"jaar"` zodat het jaartal vanzelf meeloopt.
  `/en/blog/healthcare-benefit/` zei zelfs "up to 3 years back".
- **WOZ-termijn Zaanstad.** "Beschikking begin januari, deadline medio februari" klopt niet
  voor Zaanstad: de aanslag 2025 kwam in de laatste week van februari (nieuwsbericht
  zaanstad.nl), de termijn liep dus tot in april.
- **Zelfde correctie van de aanvraagtermijn op de overige pagina's** (aparte commit):
  `/rekentools/zorgtoeslag/`, `/diensten/toeslagen/`, `/diensten/eerste-baan/`,
  `/en/services/first-job/`. De bron staat in `data/datums.json` (`_bronnen.toeslag_aanvragen`);
  de bron bij `correctie` wees naar een adres dat een foutpagina gaf en is vervangen.

## 2026-11-26 — SEO-gaten uit Search Console, fase 3: nieuwe pagina's (branch `seo-content-gaps`)

1. **`/en/blog/tax-return-deadline/`** en **`/en/blog/tax-return-extension/`**: Engelse versies
   van `/blog/einddatum-belastingaangifte/` en `/blog/uitstel-belastingaangifte-aanvragen/`, met
   hreflang-paren en de taalknop in beide richtingen. Adressen zonder jaartal; de jaartallen komen
   uit `data/datums.json` (`data-jaar`, en `tpl` voor title en description). Met een eigen stuk over
   aangifte en uitstel vanuit het buitenland (buitenlands belastingplichtigen). De 301's van
   `-2025` wijzen nu hierheen in plaats van naar `late-tax-return` (ook de vangnetbestanden).
   Bronnen: "Uitstel aanvragen voor de belastingaangifte", "Uitstel aanvragen belastingaangifte
   buitenland", "Belastingrente betalen bij inkomstenbelasting" (belastingdienst.nl, 26-11-2026).
   *Let op:* `/blog/uitstel-belastingaangifte-aanvragen/` zegt dat uitstel voor de aangifte "los
   staat van" toeslagen; volgens Dienst Toeslagen kunt u met uitstel ook toeslag aanvragen tot het
   einde daarvan. Niet aangepast (Nederlandse pagina buiten deze opdracht), wel gemeld.
2. **`/blog/gemeentelijke-belastingen-zaanstad/`**: OZB, afvalstoffenheffing en rioolheffing 2026
   (tarieven uit de drie verordeningen Zaanstad 2026, nu ook in `fiscale-cijfers.json`),
   rekenvoorbeeld eigenaar/huurder, wanneer de aanslag komt, betalen in termijnen (incasso,
   betalingsregeling), bezwaar, kwijtschelding, en bovenaan een duidelijke link "Inloggen bij Mijn
   Zaanstad" en de digitale belastingbalie voor wie de gemeente zoekt. Links van en naar het
   kwijtscheldingsartikel (titel en adres ongewijzigd), het WOZ-artikel, het blok "OZB, WOZ en
   kwijtschelding in Zaandam" op `/zaandam/`, het blogoverzicht en `llms.txt`.
   *Gecorrigeerd:* `/zaandam/` noemde de OZB bij kwijtschelding; in Zaanstad kan kwijtschelding
   alleen voor afvalstoffenheffing en rioolheffing (zaanstad.nl, en ons eigen kwijtscheldingsartikel).
3. **`/blog/huurtoeslag-student/`**: huurtoeslag als student of jongere: vanaf 18, kamer of
   studio (zelfstandige woning, uitzondering voor kamers aangewezen vóór 1 juli 1997), samen een
   woning huren, studiefinanciering telt niet mee, drie rekenvoorbeelden via `rekentabellen.js`
   (`huurtoeslag-student-*`), link naar de rekentool. *Let op:* de lagere huurgrens (€498,20)
   geldt sinds 2026 tot 21 jaar, niet meer tot 23; de pagina legt dat uit voor wie op "onder 23"
   zoekt. Links vanaf huurtoeslag-berekenen, -aanvragen, -grens, het blogoverzicht en `llms.txt`.
4. **`/blog/loonheffing-berekenen/`**: wat loonheffing is (loonbelasting + premie
   volksverzekeringen, voorheffing), hoe het wordt berekend (tarieven en loonheffingskorting 2026),
   **de rekentool van `/rekentools/belastingteruggave/` ingebouwd** (zelfde `rekenhulp.js` en
   `rekenregels.js`, geen nieuwe code) plus de bestaande tabel `inkomstenbelasting-loon`, te veel
   ingehouden loonheffing terugvragen met rekenvoorbeeld (`ib-loon-*` in `rekentabellen.js`), en de
   H2 "Loonheffingskorting bij AOW en pensioen" (SVB online, pensioenfonds via het Model opgaaf; waarom
   senioren bijbetalen; voorlopige aanslag). Bronnen: Belastingdienst, "Wat zijn loonheffingen",
   "Loonheffingskorting met AOW en pensioen", "Loonheffingskorting toepassen of stoppen"
   (26-11-2026). svb.nl weigert geautomatiseerde aanvragen; de SVB-route staat ook op de
   Belastingdienst-pagina. Links vanaf aow-en-belasting, pensioen-belastingaangifte,
   belastingteruggave, `/diensten/eerste-baan/`, het blogoverzicht en `llms.txt`.
   `nieuwe_pagina`-sjabloon: de og-afbeelding is nu altijd de standaardafbeelding.
5. **`/rekentools/kinderopvangtoeslag/`**: rekentool zoals de andere (`rekenhulp.js` +
   `rekenregels.js`), tot 3 kinderen, met de 7 stappen uit de "Berekening kinderopvangtoeslag
   2026" van Dienst Toeslagen. **De percentagetabel 2026** (69 rijen) is gecontroleerd: de tabel op
   rijksoverheid.nl en bijlage I in Staatscourant 2025, 32215 zijn rij voor rij gelijk, en gelijk
   aan de brochure; hij staat als `KOT_TABEL` in `rekenregels.js`. De **vier rekenvoorbeelden** uit
   de brochure staan in `check-rekenregels.js` en kloppen op de cent. Maximumuurtarieven uit
   `fiscale-cijfers.json`, hoogstens 230 uur per maand per kind (belastingdienst.nl). Tabel voor
   wie geen JavaScript heeft via `rekentabellen.js` (`kinderopvangtoeslag-percentages`).
   `data/aanvraag.json` kent de rekentool nu (anders stuurt het formulier hem niet mee); **de app
   leest dat bestand bij het starten: na de uitrol `sudo systemctl restart belastinghulp-app`**.
   Op de hub (twaalf → dertien rekentools), in `llms.txt` en in `docs/jaarlijkse-update.md`.
   *Gecorrigeerd:* `/blog/kinderopvangtoeslag/` en `/en/blog/childcare-benefit/` hadden een
   "indicatieve" tabel die niet klopte (bij €25.000–€40.000 "85–94%", minimum "33%", en in het
   rekenvoorbeeld 75% bij €55.000). In 2026 is het 96% tot €56.412 en minimaal 36,5%; het voorbeeld
   is nu 130 uur dagopvang à €10 bij €55.000: €1.248 per maand.
6. **`/blog/zorgtoeslag-arbeidsmigranten/`** en **`/en/blog/healthcare-allowance-labour-migrants/`**
   (hreflang-paar): voorwaarden (Nederlandse basisverzekering, rechtmatig verblijf, inschrijving en
   BSN), verzekering via de werkgever of het uitzendbureau (inhouden mag met polis en volmacht; 2026
   hoogstens €2.098,80 per jaar op het minimumloon, rijksoverheid.nl), partner in het buitenland
   (helft van de toeslag zonder Nederlandse verzekering, inkomen telt mee, allebei een BSN), stoppen
   bij vertrek, en een rekenvoorbeeld via `rekentabellen.js`. Geen Poolse versie: de site heeft geen
   Pools. Links vanaf zorgtoeslag-aanvragen, zorgtoeslag-grens, `/rekentools/zorgtoeslag/`,
   `/en/blog/healthcare-benefit/`, beide blogoverzichten en `llms.txt`. De voorwaarde "Nederlandse
   nationaliteit of een geldige verblijfsvergunning" op zorgtoeslag-aanvragen en de rekentool is
   preciezer gemaakt (EU-burgers hebben een geldige verblijfsstatus nodig, geen vergunning).
7. **`/blog/aow-2026/`**: AOW-bedragen 2026 (per 1 januari en per 1 juli, alleenstaand en
   samenwonend, met vakantie-uitkering), vakantiegeld (meestal in mei, rijksoverheid.nl), en wat er
   netto overblijft (alleen AOW: geen inkomstenbelasting, wel 4,85% bijdrage Zvw; met pensioen naar
   loonheffing-berekenen en de rekentool AOW en pensioen). Met "Laatst bijgewerkt". De bedragen komen
   uit de documenten "Uitkeringsbedragen per 1 januari 2026" en "per 1 juli 2026" van SZW
   (open.overheid.nl), staan nu in `fiscale-cijfers.json` (`aow_*_2026`, `zvw_bijdrage_uitkering`)
   en de afgeleide bedragen komen uit `rekentabellen.js`. **`TODO: verify`: de betaaldata** staan
   alleen op svb.nl, en die site was vanuit deze omgeving niet bereikbaar; de pagina zegt dat
   zichtbaar. Links vanaf aow-en-belasting, de rekentool AOW en pensioen, `/senioren/`, het
   blogoverzicht en `llms.txt`.
8. **`/blog/alleenstaande-ouderkorting/`**: afgeschaft per 1 januari 2015 (Wet hervorming
   kindregelingen, Kamerstuk 33716 nr. 3), in de plaats de alleenstaande-ouderkop in het
   kindgebonden budget (2026, 1 kind: €5.996 tegenover €2.580, verschil €3.416) en voor werkende
   ouders de IACK; rekenvoorbeeld via `rekentabellen.js` (`alo-*`). Bovenaan een verwijzing voor
   senioren naar `/blog/ouderenkorting/` (de alleenstaande ouderenkorting is iets anders). Links vanaf
   kindgebonden-budget, ouderenkorting, heffingskortingen, het blogoverzicht en `llms.txt`.

Sitemap: `node scripts/build-sitemap.js` na het committen; de nieuwe adressen staan in
`sitemap-kennisbank.xml` (blog) en `sitemap-overig.xml` (rekentool).
