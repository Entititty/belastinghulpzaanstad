# Jaarlijkse update van de fiscale cijfers

Bedoeld voor januari. Je hoeft geen scripts te kennen om dit uit te voeren; volg
de stappen. Reken op één tot twee uur.

Alles draait om twee bestanden:

- `data/fiscale-cijfers.json` — de enige plek waar de waarden mét bron staan
- `scripts/set-fiscale-cijfers.js` — vervangt een waarde overal in de HTML

De site heeft geen build: wat in git staat, staat op de server. De bedragen
staan dus echt in de pagina's, ruim 600 keer. Daarom vervangt het script tekst;
handmatig zoeken en vervangen is hier niet te doen.


## Welk jaar staat waar (sinds 31 december 2026)

Rond de jaarwisseling gelden twee jaren tegelijk. Daarom staan ze apart in `data/fiscale-cijfers.json`:

| Onderdeel | Jaar in 2027 | Waar |
| --- | --- | --- |
| Toeslagen (zorg, huur, kinderen, opvang) | 2027 | `cijfers`, met `toeslagjaar` |
| Voorlopige teruggave en maandbedragen hypotheekrente | 2027 | `cijfers`, sleutels `va_*` |
| Erf- en schenkbelasting | 2027 en 2026, keuze in de rekentool | `cijfers` en `archief` |
| Alles over de aangifte 2026 (box 1, box 3, kortingen, zorgkosten, giften, AOW) | 2026 | `cijfers` |

De waarden van een vorig toeslagjaar staan in `archief["2026"]`; `check-rekenregels.js` rekent daarmee
de officiële voorbeelden van 2026 na. De kinderopvangtabel per jaar staat in `js/rekenregels.js` (`KOT_TABELLEN`).

**Nog te doen in 2027:** de brochures "Berekening zorgtoeslag/huurtoeslag/kindgebonden budget/kinderopvangtoeslag 2027"
van Dienst Toeslagen waren op 31 december 2026 nog niet verschenen. Zet hun rekenvoorbeelden in
`check-rekenregels.js` zodra ze er zijn. Kijk ook naar de rente bij een betalingsregeling voor toeslagen (nu 4,3%, sinds
1 januari 2026) en de belastingrente.

**Na 1 mei 2027:** de `cijfers` over de aangifte gaan pas naar 2027 als het seizoen over 2026 voorbij is.

---

## Voorbereiding

```bash
cd "/pad/naar/Website belasting"
git checkout main && git pull
git checkout -b cijfers-2027
node scripts/check-fiscale-cijfers.js     # moet groen zijn vóór je begint
```

Staat er een waarschuwing "langer dan 12 maanden niet gecontroleerd"? Dan is dit
precies het moment.

---

## Volgorde

Werk van breed naar smal. De eerste bron dekt elf waarden in één keer; daarna
wordt het losse werk.

### Stap 1. Tarieven, heffingskortingen en box 3 (11 + 12 waarden)

Bron: [voorlopige aanslag 2027: gebruikte tarieven en heffingskortingen](https://www.belastingdienst.nl/wps/wcm/connect/nl/voorlopige-aanslag/content/voorlopige-aanslag-tarieven-en-heffingskortingen)

Deze pagina noemt in één tabel: het tarief van de eerste, tweede en derde schijf,
de algemene heffingskorting, de arbeidskorting, de IACK, de ouderenkorting, de
alleenstaande ouderenkorting, het heffingsvrij vermogen alleen en met partner, en
het box 3-tarief.

| Sleutel | Waarde 2026 | Vermeldingen op de site |
| --- | --- | ---: |
| `box1_schijf1_tarief` | 35,75% | 14 |
| `box1_schijf2_tarief` | 37,56% | 64 |
| `box1_schijf3_tarief` | 49,50% | 10 |
| `algemene_heffingskorting_max` | €3.115 | 20 |
| `arbeidskorting_max` | €5.685 | 10 |
| `iack_max` | €3.032 | 2 |
| `ouderenkorting_max` | €2.067 | 52 |
| `ouderenkorting_alleenstaande` | €540 | 30 |
| `box3_heffingvrij_alleenstaand` | €59.357 | 39 |
| `box3_heffingvrij_partners` | €118.714 | 32 |
| `box3_tarief` | 36% | 15 |

Per waarde:

```bash
node scripts/set-fiscale-cijfers.js --zet ouderenkorting_max "€2.150" \
  --bron-url "https://www.belastingdienst.nl/wps/wcm/connect/nl/voorlopige-aanslag/content/voorlopige-aanslag-tarieven-en-heffingskortingen"
```

Dat toont eerst wat er zou gebeuren, regel voor regel. Klopt het? Zelfde commando
met `--schrijf` erachter.

**Let op bij `box1_schijf2_tarief` en `max_aftrektarief_eigen_woning`.** Die zijn
in 2026 allebei 37,56%, maar het zijn twee verschillende dingen: het tarief van
de tweede schijf en het maximale tarief waartegen je aftrekposten mag aftrekken.
Ze kunnen uit elkaar lopen. Controleer ze apart, en zet ze apart.

**Voor de rekentool belastingteruggave** (12 waarden, sinds oktober 2026) ook:
`box1_schijf2_grens`, en uit de tabellen
[algemene heffingskorting](https://www.belastingdienst.nl/wps/wcm/connect/bldcontentnl/belastingdienst/prive/inkomstenbelasting/heffingskortingen_boxen_tarieven/heffingskortingen/algemene_heffingskorting/tabel-algemene-heffingskorting-2026)
en [arbeidskorting](https://www.belastingdienst.nl/wps/wcm/connect/bldcontentnl/belastingdienst/prive/inkomstenbelasting/heffingskortingen_boxen_tarieven/heffingskortingen/arbeidskorting/tabel-arbeidskorting-2026)
(vervang 2026 in de link door het nieuwe jaar): `ahk_afbouwgrens`,
`ahk_afbouwpercentage` en de `arbeidskorting_*`-waarden: drie schijfgrenzen, drie
percentages, de startbedragen van schijf 2 en 3 en het afbouwpercentage.
`check-rekenregels.js` controleert dat de schijven van de arbeidskorting op elkaar
aansluiten; staat er één cijfer verkeerd, dan faalt hij. `ahk_afbouwgrens` is in
2026 even hoog als `zorgtoeslag_drempelinkomen` (€29.736); zet ze apart.

### Stap 1b. Tarief en kortingen met de AOW-leeftijd (12 waarden, sinds oktober 2026)

Bron: de pagina's [voorlopige aanslag: tarieven en heffingskortingen](https://www.belastingdienst.nl/wps/wcm/connect/nl/voorlopige-aanslag/content/voorlopige-aanslag-tarieven-en-heffingskortingen),
en de tabellen algemene heffingskorting en arbeidskorting van het nieuwe jaar, onder
"het hele jaar de AOW-leeftijd". De sleutels: `box1_aow_schijf1_tarief`,
`box1_aow_schijf1_grens_voor_1946`, `ahk_aow_*` en `arbeidskorting_aow_*` (de grenzen van
de arbeidskorting delen ze met stap 1). De rekentool `/rekentools/aow-pensioen/` en de
tabel daar rekenen vanzelf mee; `check-rekenregels.js` heeft de randen van 2026 erin.

### Stap 2. Aftrektarief (1 waarde, 64 vermeldingen samen met stap 1)

Bron: [tariefsaanpassing aftrekposten bij een hoog inkomen](https://www.belastingdienst.nl/wps/wcm/connect/nl/aftrek-en-kortingen/content/afbouw-tarief-aftrekposten-bij-hoog-inkomen)

`max_aftrektarief_eigen_woning`. Geldt voor alle aftrekposten, niet alleen de
eigen woning: persoonsgebonden aftrek, kosten eigen woning,
ondernemersfaciliteiten. De naam van de sleutel is historisch.

### Stap 3. Eigenwoningforfait (1 waarde, 48 vermeldingen)

Bron: [hoe werkt het eigenwoningforfait](https://www.belastingdienst.nl/wps/wcm/connect/nl/koopwoning/content/hoe-werkt-eigenwoningforfait)

`eigenwoningforfait_pct`. Wijzigt dit percentage, dan kloppen ook alle
**rekenvoorbeelden** op de negen plaatspagina's en de homepage niet meer. Zie
"Rekenvoorbeelden" onderaan.

### Stap 4. Box 3-forfaits (4 waarden)

Bron: [berekening box 3-inkomen](https://www.belastingdienst.nl/wps/wcm/connect/nl/box-3/content/berekening-box-3-inkomen-2026) — pas het jaartal in de URL aan.

`box3_forfait_spaargeld`, `box3_forfait_beleggingen`, `box3_forfait_schulden`,
`box3_schuldendrempel_alleenstaand`.

**Dit is de enige stap die twee keer moet.** De percentages voor banktegoeden en
schulden zijn in januari nog voorlopig; ze worden pas begin van het volgende jaar
definitief vastgesteld. Zet in januari de voorlopige waarde, en zet een
herinnering voor februari van het jaar daarna om ze definitief te maken.

De rekentool `/rekentools/box-3/` rekent met deze waarden en met
`box3_heffingvrij_*` en `box3_tarief`. `check-rekenregels.js` rekent de vijf
voorbeelden van dezelfde Belastingdienst-pagina na, op de euro; zet daar de
voorbeelden van het nieuwe jaar in. De afronding (percentage afgekapt op 2
decimalen, bedragen naar beneden) komt uit die voorbeelden; kijk of de nieuwe
voorbeelden nog zo rekenen.

### Stap 5. Toeslagen (37 waarden)

| Wat | Bron |
| --- | --- |
| Zorgtoeslag: inkomens- en vermogensgrenzen (4) | [kan ik zorgtoeslag krijgen](https://www.belastingdienst.nl/wps/wcm/connect/nl/zorgtoeslag/content/kan-ik-zorgtoeslag-krijgen) |
| Kindgebonden budget: vermogensgrenzen (2) | [kan ik kindgebonden budget krijgen](https://www.belastingdienst.nl/wps/wcm/connect/nl/kindgebonden-budget/content/kan-ik-kindgebonden-budget-krijgen) |
| Zorgtoeslag: standaardpremie, drempelinkomen, de drie percentages en het maximum (7) | de brochure **Berekening zorgtoeslag 2027** van Dienst Toeslagen ([overzicht](https://www.belastingdienst.nl/wps/wcm/connect/bldcontentnl/themaoverstijgend/brochures_en_publicaties/berekening-zorgtoeslag)) |
| Huurtoeslag: rekenhuur, huurgrens jongeren, basishuren, kwaliteitskortingsgrens, aftoppingsgrenzen, ijkpunten, afbouwpercentages, de vergoedingen 65% en 40%, vrijstelling kinderen (15) | de brochure **Berekening huurtoeslag 2027** ([overzicht](https://www.belastingdienst.nl/wps/wcm/connect/bldcontentnl/themaoverstijgend/brochures_en_publicaties/berekening-huurtoeslag)) |
| Kindgebonden budget: de maxima voor 1 en 2 kinderen (alleen en met partner), vanaf het 3e kind, de verhogingen 12-15 en 16-17, de inkomensgrenzen en het afbouwpercentage (10) | de brochure **Berekening kindgebonden budget 2027** ([overzicht](https://www.belastingdienst.nl/wps/wcm/connect/bldcontentnl/themaoverstijgend/brochures_en_publicaties/berekening-kindgebonden-budget)). Let op: de cijfers in de tabel van die PDF zijn niet als tekst te kopiëren; neem ze over uit de rekenvoorbeelden of lees ze van het scherm |
| Huurtoeslag: vermogensgrenzen (2) | [maximaal vermogen huurtoeslag](https://www.belastingdienst.nl/wps/wcm/connect/nl/huurtoeslag/content/maximaal-vermogen-huurtoeslag) |
| Kinderopvang: drie uurtarieven (3) | [maximumuurprijs kinderopvangtoeslag](https://www.belastingdienst.nl/wps/wcm/connect/bldcontentnl/belastingdienst/prive/toeslagen/kinderopvangtoeslag/hoeveel-kinderopvangtoeslag-kan-ik-krijgen/maximaal-uurtarief-voor-de-kinderopvang) |

De vermogensgrens van de huurtoeslag is een **eigen** grens; die is niet gelijk
aan het heffingsvrij vermogen in box 3. Dat is in 2026 fout gegaan.

Let op: `huurtoeslag_kwaliteitskortingsgrens` en `huurtoeslag_jongerengrens` zijn
in 2026 allebei €498,20. Verandert er maar één, zet die dan met de hand in
`fiscale-cijfers.json` en kijk welke vermeldingen in de HTML bij welke horen;
`set-fiscale-cijfers.js` ziet het verschil niet.

De toeslagrekentools volgen deze waarden vanzelf. Daarna, in deze volgorde:

1. Zet de rekenvoorbeelden uit de nieuwe brochures in `scripts/check-rekenregels.js`
   en zet `VOORBEELDJAAR` op het nieuwe jaar. Tot dan faalt `bouw.js` met opzet.
2. Is de formule zelf veranderd (zoals de basishuur in 2026), pas dan
   `js/rekenregels.js` aan tot de voorbeelden weer kloppen.
3. `node scripts/bouw.js`: `rekentabellen.js` rekent alle tabellen en de bedragen
   tussen `<!-- r:... -->` opnieuw uit.
4. Met de hand, want daar kan geen markering in: de meta-omschrijvingen met een
   bedrag (`/rekentools/zorgtoeslag/`, `/blog/huurtoeslag-aanvragen/`, de titel van
   `/en/blog/rent-benefit/` en de kaart op `/en/`), en `llms.txt`. Zoek op het oude
   maximum (in 2026: €129, €246, €523, €525, €537).
5. **De tabel kinderopvangtoeslag** staat niet in `fiscale-cijfers.json` maar in
   `js/rekenregels.js` (`KOT_TABEL`, met `KOT_TABEL_JAAR`): 69 rijen met de
   inkomensgrens en de percentages voor het 1e en het volgende kind. Neem de nieuwe
   tabel over uit de "Berekening kinderopvangtoeslag" van Dienst Toeslagen of uit
   bijlage I van het Besluit kinderopvangtoeslag (Staatscourant), en zet de vier
   rekenvoorbeelden uit die brochure in `check-rekenregels.js`. Pas daarna met de hand
   de samenvattende tabellen op `/blog/kinderopvangtoeslag/` en
   `/en/blog/childcare-benefit/` aan (96% tot €56.412 in 2026), de meta-omschrijving
   van `/rekentools/kinderopvangtoeslag/` en `llms.txt`.

### Stap 5b. Erfbelasting en schenkbelasting (16 waarden, sinds oktober 2026)

Bron: de pagina's [vrijstelling erfbelasting](https://www.belastingdienst.nl/wps/wcm/connect/nl/erfbelasting/content/vrijstelling-erfbelasting),
[tarieven erfbelasting](https://www.belastingdienst.nl/wps/wcm/connect/nl/erfbelasting/content/tarieven-erfbelasting),
[schenken aan uw kind](https://www.belastingdienst.nl/wps/wcm/connect/nl/schenken/content/hoeveel-mag-ik-mijn-kind-belastingvrij-schenken),
en voor `erf_vrijstelling_partner_minimaal` de nieuwe Toelichting Erfbelasting (zoek op
"minimale vrijstelling"). De sleutels beginnen met `erf_`, `schenk_` en `erfschenk_`.
De tarieven (10%, 18%, 30%, 20%, 36%, 40%) veranderen zelden, de bedragen elk jaar.
`check-rekenregels.js` rekent negen gevallen na met de bedragen van 2026 erin; zet daar
de nieuwe bedragen in, dan faalt hij niet meer.

### Stap 5c. Zorgkosten (15 waarden, sinds oktober 2026)

Bron: [drempelbedrag](https://www.belastingdienst.nl/wps/wcm/connect/bldcontentnl/belastingdienst/prive/relatie_familie_en_gezondheid/gezondheid/aftrek_zorgkosten/hoe_berekent_u_uw_aftrek/drempelbedrag_berekenen/drempelbedrag-2026)
(in de url staat het jaar), [verhoging](https://www.belastingdienst.nl/wps/wcm/connect/bldcontentnl/belastingdienst/prive/relatie_familie_en_gezondheid/gezondheid/aftrek_zorgkosten/hoe_berekent_u_uw_aftrek/verhoging_specifieke_zorgkosten),
en het overzicht zorgkosten voor [vervoer](https://www.belastingdienst.nl/wps/wcm/connect/bldcontentnl/belastingdienst/prive/relatie_familie_en_gezondheid/gezondheid/aftrek_zorgkosten/overzicht_zorgkosten/vervoer)
en [extra kleding en beddengoed](https://www.belastingdienst.nl/wps/wcm/connect/bldcontentnl/belastingdienst/prive/relatie_familie_en_gezondheid/gezondheid/aftrek_zorgkosten/overzicht_zorgkosten/extra_kleding_en_beddengoed).
De sleutels beginnen met `zorgkosten_`. De percentages (1,65%, 5,75%, 40%, 113%)
veranderen zelden; de grensbedragen, het kilometerbedrag en de vaste bedragen wel.
`check-rekenregels.js` rekent het voorbeeld uit het Handboek en de drempels van 2026
na; zet daar de nieuwe bedragen in. De tabellen en de voorbeeldbedragen op het blog en de
rekentool rekenen daarna vanzelf mee (`rekentabellen.js`).

### Stap 5d. Giftenaftrek (6 waarden, sinds oktober 2026)

Bron: [hoeveel aftrek krijgt u?](https://www.belastingdienst.nl/wps/wcm/connect/bldcontentnl/belastingdienst/prive/inkomstenbelasting/aftrekposten/persoonsgebonden-aftrek/giften_aan_goede_doelen/hoeveel_aftrek_krijg_u/hoeveel_aftrek)
en [voorbeelden culturele ANBI](https://www.belastingdienst.nl/wps/wcm/connect/bldcontentnl/belastingdienst/prive/inkomstenbelasting/aftrekposten/persoonsgebonden-aftrek/giften_aan_goede_doelen/hoeveel_aftrek_krijg_u/voorbeelden_berekening_giften).
De sleutels beginnen met `giften_`. De percentages en de €60 veranderen zelden; het
maximum voor periodieke giften (€1.500.000) en de €1.250 kunnen wel veranderen. De
voorbeelden in `check-rekenregels.js` horen bij 2026; kijk of de Belastingdienst nieuwe heeft.

### Stap 6. Boete en rente (3 waarden)

| Sleutel | Bron |
| --- | --- |
| `verzuimboete_eerste`, `verzuimboete_maximum` | [belastingdienst.nl, Boete](https://www.belastingdienst.nl/wps/wcm/connect/bldcontentnl/standaard_functies/prive/contact/rechten_en_plichten_bij_de_belastingdienst/boete) |
| `belastingrente_ib` | [overzicht percentages belastingrente](https://www.belastingdienst.nl/wps/wcm/connect/bldcontentnl/standaard_functies/prive/contact/rechten_en_plichten_bij_de_belastingdienst/belastingrente/overzicht_percentages_belastingrente) |

De eerste verzuimboete is 7% van het wettelijk maximum van artikel 67a AWR
(§ 21 lid 2 van het [Besluit Bestuurlijke Boeten Belastingdienst](https://wetten.overheid.nl/BWBR0038145/)).
Wijzigt het maximum, dan wijzigt de boete mee. Controleer of 7% × maximum nog
uitkomt op het bedrag dat de Belastingdienst noemt; loopt dat uiteen, dan is er
iets veranderd in de regeling en moet je verder kijken dan dit lijstje.

### Stap 7. Startkorting (1 waarde, 90 vermeldingen)

`startkorting_eerste_klanten` is geen fiscaal cijfer maar een eigen actie. Het
bedrag en de einddatum staan ook in `data/bedrijf.json` onder `startkorting`
(`geldig_tot`: 31 december 2026). Loopt de actie af, gebruik dan niet dit script
maar zet `actief` op `false` en verwijder de teksten; een korting van €0 is geen
korting. De lijst met pagina's staat in `CONTENT-VERVALDATA.md`, §2a.

---

## Na afloop, altijd

```bash
node scripts/bouw.js                    # alle controles, ook check-fiscale-cijfers en check-rekenvoorbeelden
node scripts/build-sitemap.js           # na het committen
```

`check-fiscale-cijfers.js` doet drie dingen: het weigert een waarde zonder bron
of datum, het waarschuwt bij waarden ouder dan twaalf maanden, en het vergelijkt
elk bedrag in JSON-LD met de zichtbare tekst op dezelfde pagina. Die laatste
controle is er omdat schema en tekst eerder uit elkaar zijn gelopen.

Loop daarna met het oog langs:

- de homepage, één plaatspagina en `/tarieven/`
- `llms.txt`: die noemt bedragen die niet uit het script komen
- `docs/beweringen-controle.md`: uitspraken **over** bedragen ("gelijk aan",
  "meer dan") worden door geen enkel script bewaakt

---

## Rekenvoorbeelden: het script raakt ze niet aan, maar rekent ze wel na

Op de homepage, de negen plaatspagina's (NL en EN) en
`/diensten/voorlopige-teruggave/` staat een rekenvoorbeeld eigen woning. Sinds
oktober 2026 met twee scenario's, omdat het voordeel van het inkomen afhangt:

```
hypotheekrente − eigenwoningforfait = aftrekbaar saldo
saldo × tarief schijf 1 (2026: 35,75%)       = jaarvoordeel bij een inkomen tot de schijfgrens
saldo × maximaal aftrektarief (2026: 37,56%) = jaarvoordeel in de tweede schijf
jaarvoordeel ÷ 12 = maandbedrag, op de pagina als bandbreedte (bijv. €339–€357)
```

`set-fiscale-cijfers.js` vervangt alleen de tarieven zelf, niet de uitkomsten.
Wijzigt een tarief of het forfaitpercentage, dan kloppen saldo, jaarvoordeel en
maandbedrag niet meer, terwijl er geen enkel "verouderd" bedrag in de HTML staat.
Dat vangt `scripts/check-rekenvoorbeelden.js` (onderdeel van `bouw.js`): het
rekent elk blok na met de tarieven uit `data/fiscale-cijfers.json`
(`box1_schijf1_tarief` en `max_aftrektarief_eigen_woning`) en noemt per pagina
wat niet klopt. Aanpassen gaat met de hand. De invoer per pagina:

| Pagina | Rente | Forfait |
| --- | ---: | ---: |
| homepage, `/wormerland/`, `/diensten/voorlopige-teruggave/` | €12.580 | €1.190 |
| `/koog-aan-de-zaan/` | €11.470 | €1.085 |
| `/wormerveer/` | €10.360 | €980 |
| `/assendelft/` | €14.245 | €1.348 |
| `/zaandijk/` | €12.210 | €1.155 |
| `/westzaan/` | €12.950 | €1.225 |
| `/krommenie/` | €11.285 | €1.068 |
| `/oostzaan/` | €13.875 | €1.313 |

`/zaandam/` gebruikt dezelfde bedragen als de homepage. De Engelse
tegenhangers (`/en/` en de negen `/en/<plaats>/`-pagina's) gebruiken dezelfde
bedragen per plaats, met een komma als duizendscheiding.

Let ook op lopende tekst die een maandbedrag noemt ("this comes to around €339
to €357 per month"): het script kijkt naar de rekenblokken, niet naar zinnen
elders op de pagina. Zoek na een update op het oude maandbedrag.

---

## Rekentools

`/rekentools/voorlopige-teruggave/`, `/rekentools/ouderenkorting/`, `/rekentools/zorgtoeslag/`,
`/blog/huurtoeslag-berekenen/`, `/rekentools/belastingteruggave/`, `/rekentools/erfbelasting/`,
`/rekentools/schenkbelasting/`, `/rekentools/zorgkosten/`, `/rekentools/box-3/`,
`/rekentools/kindgebonden-budget/`, `/rekentools/aow-pensioen/`, `/rekentools/giftenaftrek/` en
`/blog/hypotheekrenteaftrek-berekenen/` halen hun cijfers bij het laden uit
`data/fiscale-cijfers.json`. Na `set-fiscale-cijfers.js` rekenen ze dus vanzelf met de
nieuwe cijfers. De formules staan in `js/rekenregels.js` (zie stap 4, 5, 5b en 5c).

De rekentool op `blog/hypotheekrenteaftrek-berekenen/` had tot oktober 2026 zijn eigen
cijfers in een script onderaan de pagina; hij gebruikt nu dezelfde berekening als
`/rekentools/voorlopige-teruggave/` (`data-rekenhulp="voorlopige-teruggave"`).

Controleer daarna met de hand of de uitkomst bij de standaardinvoer klopt met het
rekenvoorbeeld op de site.

---

## Als een waarde verdwijnt of nieuw is

Een nieuwe waarde zet je met de hand in `data/fiscale-cijfers.json`:

```json
"nieuwe_sleutel": {
  "waarde": "€1.234",
  "geverifieerd": true,
  "bron": "korte omschrijving van wat de bron letterlijk zegt",
  "bron_url": "https://www.belastingdienst.nl/...",
  "gecontroleerd_op": "2027-01-15",
  "verouderd": []
}
```

Is de waarde kort (drie tekens of minder, zoals "36%" of "€20"), zet er dan een
`"context"` bij: een lijst woorden waarvan er één op dezelfde regel moet staan.
Zonder die lijst weigert het script te vervangen, en terecht: "36%" staat ook in
zinnen die niets met box 3 te maken hebben.
