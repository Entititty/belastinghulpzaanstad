# Voorstel nginx na de audit van 28-11-2026 (niet toegepast)

Deze wijzigingen staan **niet** in `server-setup/nginx-belastinghulpzaanstad.conf`.
Wil je ze, zeg het dan; dan zet ik ze in de config en draai jij daarna
`sudo bash server-setup/nginx-bijwerken.sh` (laat het verschil zien, vraagt om "j",
zet alles terug als `nginx -t` faalt).

## 1. Versie van nginx niet meer tonen (Low)

Nu stuurt de server `Server: nginx/1.24.0 (Ubuntu)`. functioneelbeheer247.nl doet dat al niet.

```nginx
server_tokens off;   # in het server-blok, bij de andere algemene regels
```

## 2. Permissions-Policy (Low)

Dezelfde regel als op functioneelbeheer247.nl, bij de andere `add_header`-regels (rond regel 54–57):

```nginx
add_header Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()" always;
```

## 3. /index.html en /review/ naar het juiste adres — TOEGEPAST in de config (30-11-2026)

Staat nu in `nginx-belastinghulpzaanstad.conf` (lokaal getest met `nginx -t` en alle 134 pagina's).
Actief na `sudo bash server-setup/nginx-bijwerken.sh`. `/index.html` gaat via een `if` op `$request_uri`,
niet als location, anders stuurt nginx ook `/` door (lus via `index index.html`).

## 4. Content-Security-Policy (Low, eerst alleen rapporteren)

De site laadt Google Analytics en Microsoft Clarity na toestemming, en formulieren gaan naar
`/api/`. Begin met `Content-Security-Policy-Report-Only`, zodat er niets kapotgaat, en kijk een
week in de browserconsole of er meldingen zijn. Pas daarna de echte header.

```nginx
add_header Content-Security-Policy-Report-Only "default-src 'self'; script-src 'self' 'unsafe-inline' https://www.googletagmanager.com https://www.clarity.ms https://*.clarity.ms; connect-src 'self' https://*.google-analytics.com https://*.analytics.google.com https://*.clarity.ms; img-src 'self' data: https://*.google-analytics.com https://*.clarity.ms; style-src 'self' 'unsafe-inline'; font-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'" always;
```

## 5. Certificaat (Info)

Het certificaat is geldig tot 30-12-2026. Controleer op de server dat verlengen vanzelf gaat:

```bash
sudo certbot renew --dry-run
systemctl list-timers | grep certbot
```

## Jouw input nodig (niet verzonnen)

1. De betaaldata van de AOW in 2026 en 2027 (svb.nl). `/blog/aow-2026/` verwijst nu alleen naar svb.nl.
2. KvK-nummer, btw-id of KOR (`data/bedrijf.json`), en de Google-reviewlink.
3. Zijn de algemene voorwaarden juridisch gecontroleerd? Dan kan de "Let op"-zin bovenaan weg.
