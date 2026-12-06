# SEO — belastinghulpzaanstad.nl

Werkdocument voor het SEO-traject (gestart december 2026). Een volgende sessie begint hier.
Dit bestand staat in de repo maar is niet online: nginx blokkeert `.md`.

## Doel en timing

Meer relevante bezoekers uit Google en meer aanvragen (terugbellen, WhatsApp, telefoon, formulier).
De aangifte over 2026 opent op **1 maart 2027**; nieuwe en bijgewerkte content moet uiterlijk
**half januari 2027** live staan.

## Opzet van de site (fase 0)

- Statische HTML, de repo-root is de webroot. Geen framework, geen CMS. Inhoud staat in de HTML;
  gedeelde gegevens (bedrijf, prijzen, fiscale cijfers, datums) in `data/*.json`.
- Bouwen en controleren: `node scripts/bouw.js` (moet eindigen met "0 fout").
- Uitrol: push naar `main` op GitHub; een cron-job op de server haalt hem elk uur op (`server-setup/auto-deploy.sh`).
  nginx-wijzigingen activeert de eigenaar met `server-setup/nginx-bijwerken.sh`.
- Formulieren gaan naar een eigen app op de server (`/api/`), niet naar Google.

## Data ophalen (fase 1)

Twee scripts, alleen Node 18+ (geen pakketten):

```bash
node scripts/seo-data.js            # Search Console, URL Inspection, GA4, PageSpeed -> seo-data/<datum>/
node scripts/seo-data.js gsc psi    # alleen deze onderdelen
node scripts/seo-analyse.js         # -> seo-data/nulmeting-belastinghulpzaanstad-<datum>.md
```

`seo-data/` en `.env.seo` staan in `.gitignore`. Draai dit op je eigen computer, niet op de server.
Instellingen staan in `.env.seo` (voorbeeld: `.env.seo.voorbeeld`).

### Eenmalig: toegang regelen (± 20 minuten)

1. **Project:** ga naar <https://console.cloud.google.com/>, maak een project (bijvoorbeeld `seo-stan`).
2. **API's aanzetten** (APIs & Services → Library): *Google Search Console API*, *Google Analytics Data API*
   en *PageSpeed Insights API*.
3. **Serviceaccount:** IAM & Admin → Service Accounts → Create service account (naam bijvoorbeeld `seo-lezer`,
   geen rollen nodig). Open het → Keys → Add key → JSON. Sla het bestand op als
   `C:\Users\StanPC\.secrets\google-seo.json` (of `~/.secrets/google-seo.json`). **Nooit in een repo.**
4. **PageSpeed-sleutel** (zonder sleutel is het gratis quotum 0): APIs & Services → Credentials →
   Create credentials → API key. Beperk hem tot de *PageSpeed Insights API*. Zet hem als `PSI_API_KEY` in `.env.seo`.
5. **Search Console:** voor **beide** properties → Instellingen → Gebruikers en rechten → Gebruiker toevoegen →
   het e-mailadres van het serviceaccount (eindigt op `iam.gserviceaccount.com`), recht **Beperkt**.
6. **GA4:** voor **beide** properties → Beheer → Toegangsbeheer voor property → + → hetzelfde e-mailadres,
   rol **Kijker**.
7. **Doorgeven / invullen in `.env.seo`** (per repo):
   - `GSC_SITE`: de naam van de property zoals linksboven in Search Console (`sc-domain:belastinghulpzaanstad.nl`
     of `https://belastinghulpzaanstad.nl/`);
   - `GA4_PROPERTY_ID`: Beheer → Property-instellingen → Property-ID (alleen cijfers, níet `G-KCQDYVY2M6`);
   - `GOOGLE_KEY_FILE` en `PSI_API_KEY`.

Daarna: `node scripts/seo-data.js` en `node scripts/seo-analyse.js`. Het quotum van URL Inspection is
2.000 per dag; deze site heeft ±120 URL's, dus één run is genoeg.

## Conversies meten

- **Eigen telling** (`js/tellingen.js`): WhatsApp, telefoon, mail, formulier, afhaken, rekentool; zonder cookies,
  voor iedereen. Rapport op de server: `scripts/tellingen-rapport.js`. Dit blijft de betrouwbaarste bron.
- **GA4** (`G-KCQDYVY2M6`, alleen na "Accepteren"): sinds 6 december 2026 dezelfde momenten als event:
  `generate_lead` (formulier), `whatsapp_klik`, `telefoon_klik`, `mail_klik`, `herinnering_aanmelding`, `rekentool_gebruikt`.
  Tot 6 december stuurde functioneelbeheer247.nl ook naar dit ID; oudere GA4-cijfers bevatten daardoor AFAS-pagina's.
- **Zelf doen in GA4:** Beheer → Gebeurtenissen → `generate_lead`, `whatsapp_klik` en `telefoon_klik` als key event
  markeren zodra ze een keer binnen zijn.

## Schrijfregels voor content

- Nederlands op B1-niveau; aanspreekvorm **u**. Korte zinnen, eerst het antwoord.
- Elk fiscaal bedrag, percentage en elke datum gecontroleerd op belastingdienst.nl, rijksoverheid.nl of
  toeslagen.nl, met bron en belastingjaar. Cijfers staan in `data/fiscale-cijfers.json` met bron-URL en datum.
  Niet te controleren: markeren met **[CONTROLEREN]** in het concept, nooit live.
- Elk artikel: H1, intro met direct antwoord, tussenkoppen, FAQ (3–5 echte vragen), links naar de dienst en
  2–3 verwante artikelen, call-to-action, auteur (Stan van der Hoeven), datum gepubliceerd en bijgewerkt,
  title (≤ 60 tekens) en description (≤ 155), passende JSON-LD.
- Geen verzonnen klantverhalen, reviews of cijfers. Prijzen, diensten en beloftes alleen na akkoord.
- Jaarlijkse updates: zie `CONTENT-VERVALDATA.md`.

## Gemaakte keuzes

- `robots.txt` bevat `Content-Signal:` (contentsignals.org). Lighthouse noemt dit een onbekende regel; het is
  een bewuste keuze om AI-antwoorden toe te staan. Zoekmachines negeren onbekende regels.
- Tot hier: zie `CHANGELOG-AUDIT.md` voor alle eerdere SEO-werkzaamheden.
