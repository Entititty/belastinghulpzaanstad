# Beveiliging van de server en de uitrol

Werkdocument (december 2026). Geldt voor beide sites op deze server: belastinghulpzaanstad.nl en
functioneelbeheer247.nl. Dit bestand staat in een openbare repo en is via nginx niet op te vragen (`.md`).
Er staan daarom alleen procedures in, geen bevindingen, IP-adressen of geheimen.

## 1. Uitrol zonder root

**Waarom.** De cron-job draaide `auto-deploy.sh` als root, en dat script staat zelf in de repo. Wie iets op
`main` zette, kon zo als root code op de server draaien. Nu draait de uitrol als de gebruiker `deploy`:

- een systeemgebruiker die niet kan inloggen en geen sudo heeft;
- eigenaar van de twee webroots en van `/var/log/uitrol`, en verder nergens;
- bij een privé-repo met een eigen deploy key (alleen lezen) in `/var/lib/deploy/.ssh/`.

Als root slaat `auto-deploy.sh` IndexNow sindsdien over (in het logboek: "indexnow overgeslagen").

**Omzetten (eenmalig).**

1. Wacht tot de uitrol met de nieuwe `auto-deploy.sh` op de server staat, voor **beide** sites. Dat zie je zo:
   `grep -c UITROL /var/www/*/html/server-setup/auto-deploy.sh` geeft bij allebei 1 (of meer).
2. Draai `sudo bash /var/www/belastinghulpzaanstad.nl/html/server-setup/uitrol-zonder-root.sh`.
   Het script toont eerst wat het vindt en vraagt dan om een "j".
3. Bij functioneelbeheer247.nl (privé) toont het een nieuwe sleutel. Zet die in GitHub bij de repo:
   Settings → Deploy keys → Add deploy key, met **Allow write access uit**. Druk daarna op Enter.
4. Het script draait een proefuitrol als `deploy` en verhuist de cron-regels pas daarna.
5. Controleer na een kwartier: `sudo tail -n 5 /var/log/uitrol/*.log`.
6. Werkt de uitrol van functioneelbeheer247.nl met de nieuwe sleutel, verwijder dan de oude deploy key
   ("VPS") in GitHub en de bijbehorende sleutel in `/root/.ssh/`.

**Terugdraaien.** Het script toont aan het eind de commando's: de crontab van root terugzetten uit de
back-up in `/root/uitrol-backup-<tijd>/`, de crontab van `deploy` weghalen en de eigenaar van de webroots
terugzetten.

**Daarna.**

- `git` als root in een webroot weigert ("dubious ownership"). Dat is de bedoeling. Gebruik
  `sudo -u deploy git -C /var/www/<site>/html log -3 --oneline`. Zet **geen** `safe.directory` voor root.
- Met de hand uitrollen: `sudo -u deploy /var/www/<site>/html/server-setup/auto-deploy.sh`.

## 2. Scripts uit de repo met sudo draaien

`nginx-bijwerken.sh`, `app-installeren.sh`, `nginx-installeren.sh` en `uitrol-zonder-root.sh` draaien als
root, en ze staan in de webroot. Dat is bewust: u start ze zelf, nooit een cron-job. Kijk vóór elke keer
`sudo bash ...` wel even of de laatste uitrol van u is:

```bash
sudo -u deploy git -C /var/www/belastinghulpzaanstad.nl/html log -3 --format='%h %an %cs %s'
sudo -u deploy git -C /var/www/belastinghulpzaanstad.nl/html status --short   # hoort leeg te zijn
```

## 3. Security headers en Content-Security-Policy

De headers staan in `nginx-belastinghulpzaanstad.conf` (en `nginx-functioneelbeheer247.conf`). Sinds
december 2026 ook: `server_tokens off`, `Permissions-Policy`, `Cross-Origin-Opener-Policy` en een
**Content-Security-Policy in Report-Only**. Die blokkeert nog niets; de browser meldt overtredingen alleen in
de console.

**Afdwingen, na 2–4 weken.**

1. Open een paar pagina's met F12 → Console, vóór en na "Accepteren" (homepage, contact, een rekentool,
   een blogartikel, de Engelse homepage). Staat er geen melding met "Content Security Policy", ga dan door.
2. Vervang in de config `Content-Security-Policy-Report-Only` door `Content-Security-Policy`.
3. Push, wacht op de uitrol, en draai `sudo bash .../server-setup/nginx-bijwerken.sh`
   (functioneelbeheer247.nl: `nginx-installeren.sh`).

**Een nieuwe dienst van buiten** (een kaart, video, chat, Cloudflare Turnstile) moet in de CSP erbij, anders
blokkeert de browser hem zodra de CSP afdwingt. Turnstile: `https://challenges.cloudflare.com` bij
`script-src` en `frame-src`.

Bij belastinghulpzaanstad.nl staat `'unsafe-inline'` erin, omdat de pagina's inline scripts en
`onclick`-attributen hebben. Strenger kan pas als die naar `js/` verhuizen. Het beheer (`/beheer/`) stuurt al
een eigen, strenge CSP mee vanuit de app.

## 4. Meetpunt /t

`/t` heeft een limiet van 30 verzoeken per minuut per IP-adres (met een buffer van 30) en accepteert een
querystring tot 600 tekens. Wat daarboven zit krijgt 429 en komt niet in de telling. Zie
`nginx-tellingen.conf`.

## 5. security.txt

`/.well-known/security.txt` (RFC 9116) staat in beide repo's. Het veld `Expires` moet elk jaar vooruit,
vóór 2027-12-01 (staat ook in `CONTENT-VERVALDATA.md`, punt 9).

## 6. Buiten de server

Dit regelt u zelf, niet via de repo:

- **GitHub:** 2FA op het account. Bij deze openbare repo: secret scanning en push protection aan
  (Settings → Code security), en een branch-regel voor `main` tegen force-push en verwijderen.
- **DNS (Porkbun), beide domeinen:** CAA `0 issue "letsencrypt.org"`; DMARC na een paar weken rapporten van
  `p=none` naar `p=quarantine`.
- **Google Cloud:** API-sleutels beperken tot de API die ze nodig hebben; serviceaccounts in Search Console
  op het recht "Beperkt".
