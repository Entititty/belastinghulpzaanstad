# Ontwerpsysteem belastinghulpzaanstad.nl

Vastgesteld in december 2026. Dezelfde regels gelden voor belastinghulpzaanstad.nl, functioneelbeheer247.nl en dasbord.nl; kleur en lettertype verschillen per site.
Uitgangspunt: iemand moet zonder nadenken zien wat iets is en wat het doet.

Bron: `belasting.css` (tokens bovenaan, vormregels onder "ONTWERPSYSTEEM"). De homepages gebruiken ditzelfde bestand.

## Vijf regels

1. **Vorm vertelt wat je kunt doen.** Een vlakke kaart is om te lezen. Een kaart met schaduw is in zijn geheel een link. Een diepe schaduw betekent dat iets boven de pagina zweeft (menu, cookiemelding).
2. **Een gekleurde balk links is een melding.** Nergens anders een gekleurde rand. Kleur zonder betekenis laat bezoekers zoeken naar een verschil dat er niet is.
3. **Eén linkerlijn.** Menu, kruimelpad, paginakop en leestekst beginnen op dezelfde plek. Alleen een blok met een gecentreerde kop is gecentreerd.
4. **Wat bij elkaar hoort, staat dicht bij elkaar.** Binnen een blok kleine stappen, tussen blokken grote. Een link of zin onder een kaart krijgt altijd ruimte.
5. **Weg wat niets toevoegt.** Geen label boven een kop die hetzelfde zegt, geen sier-emoji, geen hoofdletters als opmaak.

## Ruimte

| Token | px | Waarvoor |
|---|---|---|
| `--r-1` | 4 | tekst bij tekst |
| `--r-2` | 8 | pictogram bij tekst, knoppen naast elkaar |
| `--r-3` | 12 | binnen een veld |
| `--r-4` | 16 | alinea's, compacte vakken |
| `--r-5` | 24 | in een kaart en tussen kaarten |
| `--r-6` | 32 | kop naar inhoud |
| `--r-7` | 48 | tussen blokken op een telefoon |
| `--r-8` | 72 | tussen blokken op een groot scherm |
| `--r-9` | 96 | zelden |

Gebruik geen losse pixelwaarden.

## Tekst

Zeven maten: 16, 18, 20, 24, 32, 40 en 48 px. Niets is kleiner dan 16 px.
`--fs-s` 16, `--fs-m` 18 (gewone tekst), `--fs-l` 20, `--fs-xl` 24, `--fs-2xl` 32, `--fs-3xl` 40, `--fs-4xl` 48. De basis is 18 px; op een telefoon gaan de grote koppen een stap omlaag. De knoppen A+ en A++ vergroten alles mee (20 en 23 px).
Regelafstand: 1.25 voor koppen, 1.5 voor korte tekst, 1.7 voor leestekst.

## Randen en hoeken

| Onderdeel | Hoek | Rand |
|---|---|---|
| Kaart | `--radius` (12 px) | `--rand` |
| Veld, melding | `--radius-s` (8 px) | veld `--rand-veld` (contrast minstens 3:1); melding alleen links 4 px |
| Knop | `--radius-pill` | 2 px in de knopkleur |

## Pictogrammen

Eén set lijnpictogrammen onderaan in `belasting.css`. Ze nemen de kleur en grootte van de tekst over: `<i class="ic ic--tel" aria-hidden="true"></i>`.
Beschikbaar: `tel`, `app`, `mail`, `dag`, `klok`, `pen`, `ok`, `nee`, `let-op`, `pijl`, `omlaag`, `verder`, `plus`, `min`.
Er staat altijd tekst naast. Een pijl in een tabel, zoals "AFAS → HubSpot", is inhoud en blijft een teken.

## Vóór een wijziging

- Past het in een bestaand onderdeel? Maak dan geen nieuw.
- Controleer op 360 en 1280 px: niets breder dan het scherm, niets over een knop heen.
- Draai `node scripts/bouw.js`; die moet eindigen op 0 fout.
