# De app: aanvragen, herinneringslijst en beheer

Sinds november 2026 komen de formulieren van de site niet meer bij Formspree
binnen, maar bij een klein programma op de eigen server. Dit document gaat over
dat programma: wat het is, hoe je het één keer installeert, hoe je de mail
instelt, en hoe je controleert dat alles werkt.

Lees §1 en §2 eerst. Daarna §3 tot en met §5 in volgorde.

---

## 1. Wat het is

```
bezoeker ── formulier ──▶ nginx ──/api/──▶ app (Node, 127.0.0.1:8790) ──▶ database
                                                   │
                                                   └──▶ Brevo ──▶ mail aan jou
```

- **De app** is één Node-programma zonder extra pakketten. Het draait als
  systemd-dienst `belastinghulp-app` onder een eigen gebruiker `bhz-app`, en
  luistert alleen op de server zelf (127.0.0.1). nginx stuurt `/api/` en
  `/beheer/` erheen.
- **De database** is één SQLite-bestand. Er draait geen databaseserver; SQLite
  zit in Node zelf.
- **De mail** gaat via Brevo: een melding per aanvraag, de bevestigingsmail
  van de herinneringslijst, en de herinnering zelf.
- **Na een uitrol** ziet de app binnen een minuut dat `git reset --hard` iets
  nieuws heeft neergezet, stopt netjes, en systemd start hem opnieuw met de
  nieuwe code. Daarvoor hoef je niets te doen.

Waarom niet alles in nginx, zoals de klikmeting? Een database, een login en
mail versturen kan nginx niet. Om de risico's klein te houden:
- geen npm-pakketten, dus naast Node zelf niets om bij te houden;
- Node gaat mee met de automatische updates;
- de dienst mag alleen in zijn eigen twee mappen schrijven.

Ligt de app toch plat, dan krijgt een bezoeker bij het versturen de melding
"Bel of app ons op 06 19 71 18 48". De klikmeting (`/t`) blijft gewoon in nginx
en merkt er niets van.

### Wat waar staat

| wat | waar | in git? |
|---|---|---|
| code | `/var/www/belastinghulpzaanstad.nl/html/app/` | ja (nginx geeft 404 op `/app/`) |
| publieke instellingen | `data/aanvraag.json` | ja |
| geheimen (mail, app-geheim) | `/etc/belastinghulp/app.env` | **nooit** |
| database | `/var/lib/belastinghulp/leads.db` | **nooit** |
| back-ups (vanaf module 2) | `/var/backups/belastinghulp/` | **nooit** |
| logboek | `journalctl -u belastinghulp-app` | n.v.t. |

In het logboek staan geen namen, telefoonnummers of e-mailadressen, alleen
nummers van aanvragen en soorten gebeurtenissen.

---

## 2. Twee uitrolstappen

Er mag geen moment zijn waarop een formulier naar een server wijst die nog
niet klaar is. Daarom gaat het in twee stappen:

| stap | wat er live komt | formulieren gaan naar |
|---|---|---|
| **Release A** | de app, de serverbestanden, de klikmeting met knop en bron | nog Formspree |
| **Release B** | de formulieren, /bedankt/, de herinneringslijst, /beheer, het nieuwe privacybeleid | de app |

Tussen A en B doe je §3 tot en met §5 van dit document. Pas als §5 helemaal
klopt, rol je B uit.

---

## 3. Installeren (eenmalig)

Na de uitrol van Release A (`git push`, en de cron of
`./server-setup/auto-deploy.sh` is langs geweest):

```bash
ssh <user>@<server>
sudo bash /var/www/belastinghulpzaanstad.nl/html/server-setup/app-installeren.sh
```

Het script legt bij elke stap uit wat het doet. Opnieuw draaien kan altijd;
`app.env` overschrijft het nooit. Wat het doet:

1. **Node.js 24** van NodeSource, en een regel zodat de automatische updates
   Node meenemen.
2. **Gebruiker en mappen**: `bhz-app`, `/var/lib/belastinghulp` en
   `/var/backups/belastinghulp`, allebei alleen voor die gebruiker.
3. **`/etc/belastinghulp/app.env`** uit `server-setup/app.env.voorbeeld`, met
   een nieuw willekeurig `BHZ_GEHEIM`.
4. **De map voor de klikmeting**, als die er nog niet was (DEPLOY.md §2.6),
   en een wekelijkse taak in `/etc/cron.d/belastinghulp-tellingen` die
   klikregels ouder dan 90 dagen samenvat en verwijdert, zoals het
   privacybeleid zegt.
5. **De dienst** `belastinghulp-app`: neerzetten, aanzetten en starten.
   Het script stopt als de app niet reageert.
6. **nginx**. Eerst een back-up van `conf.d` en het server-blok in
   `/root/nginx-backup-<datum>/`. Dan:
   - drie bestanden in `/etc/nginx/conf.d/`:
     - `belastinghulp-app.conf` (de limieten en het adres van de app);
     - `cache-map.conf`, nu met no-store voor `/api/` en `/beheer/`;
     - `tellingen.conf`, met het nieuwe logformaat waarin knop, bron en campagne staan.
   - Het script toont het **verschil** tussen het draaiende server-blok en de
     versie in de repo, en vraagt of het mag vervangen. Verwacht in dat
     verschil:
     - `/api/`, `/beheer/`, `/app/` en `.vcf`;
     - de regels uit DEPLOY.md §4b die nog niet op de server stonden (de 301's
       voor de samengevoegde artikelen en de eigen 404-pagina).

     Zie je gewijzigde `ssl_`-regels, antwoord dan **n**: dan heeft certbot iets
     verplaatst en moet je met de hand samenvoegen (DEPLOY.md §2.4).
   - `nginx -t`. Slaat die af, dan zet het script alles terug uit de back-up
     en draait de site door op de oude config.
7. **Controles**: de logrotatie van nginx (het privacybeleid zegt dat
   serverlogs na 14 dagen weg zijn) en vier curl-verzoeken.

---

## 4. Mail instellen met Brevo

Je domein kan nu alleen mail **ontvangen**: Porkbun stuurt `info@` door. Om te
kunnen **versturen** vanaf `info@belastinghulpzaanstad.nl` gebruikt de app
Brevo. Het gratis abonnement is ruim genoeg; de app verstuurt de jaarlijkse
herinnering in porties van hoogstens 250 per dag, onder de daggrens van Brevo.

De namen van knoppen en menu's in Brevo kunnen iets afwijken van wat hieronder
staat. Zoek dan op het woord tussen aanhalingstekens.

### 4a. Account

Maak een account aan op brevo.com met `info@belastinghulpzaanstad.nl`.

### 4b. Het domein verifiëren (DNS bij Porkbun)

In Brevo, bij "Senders, Domains" (of "Afzenders en domeinen"): voeg het domein
`belastinghulpzaanstad.nl` toe. Brevo toont dan een paar DNS-records:
- een verificatiecode (TXT);
- DKIM (een of twee records);
- een DMARC-voorstel.

Zet die bij Porkbun onder Domain Management > DNS, precies zoals Brevo ze
toont. Let op:

- **Laat de bestaande MX-records en het SPF-record staan.** Die regelen het
  doorsturen van `info@`.
- **Er mag maar één SPF-record zijn** (het TXT-record dat met `v=spf1` begint).
  Vraagt Brevo om een SPF-regel, zet dan het stukje dat Brevo noemt (`include:...`)
  in het bestaande record, voor `~all`. Maak geen tweede SPF-record.
- **DMARC**: er is nu geen DMARC-record. Neem het voorstel van Brevo over, met
  `p=none` om te beginnen. Gmail en Yahoo eisen DMARC van afzenders die
  regelmatig mailen.

Klik in Brevo op "Verify" / "Authenticate". DNS kan tot een paar uur duren.

Controleren vanaf je eigen machine:

```bash
nslookup -type=TXT _dmarc.belastinghulpzaanstad.nl
nslookup -type=TXT belastinghulpzaanstad.nl        # één regel met v=spf1
```

### 4c. SMTP-sleutel

In Brevo, bij "SMTP & API" > "SMTP": maak een SMTP-sleutel aan. Je hebt twee
dingen nodig:
- de **Login** die daar staat;
- de **SMTP-sleutel** zelf. Die zie je maar één keer.

Het is géén Brevo-wachtwoord en géén API-sleutel.

### 4d. In app.env zetten

```bash
sudo nano /etc/belastinghulp/app.env
```

Vul in:

```
SMTP_GEBRUIKER=<de Login uit Brevo>
SMTP_WACHTWOORD=<de SMTP-sleutel>
```

`SMTP_HOST=smtp-relay.brevo.com` en `SMTP_POORT=2525` staan er al. **Poort
2525 en niet 587:** DigitalOcean blokkeert op nieuwe accounts de mailpoorten
25, 465 en 587. Brevo neemt op 2525 dezelfde versleutelde verbinding aan
(STARTTLS; getest op 24 oktober 2026).

Opslaan, dan:

```bash
sudo systemctl restart belastinghulp-app
sudo -u bhz-app node /var/www/belastinghulpzaanstad.nl/html/app/testmail.js info@belastinghulpzaanstad.nl
```

`testmail.js` verstuurt één proefmail rechtstreeks en zegt in gewone taal wat
er mis is als het niet lukt:

| melding | oorzaak en oplossing |
|---|---|
| `kan niet verbinden`, `ECONNREFUSED`, `geen antwoord` | De poort is dicht. Zie het vangnet hieronder. |
| `535`, `authent` | Login of sleutel klopt niet. Kopieer ze opnieuw uit Brevo. |
| `sender`, `domain` | Het domein is nog niet geverifieerd in Brevo (stap 4b). |

Werkt SMTP, ga dan toch door naar 4e: daar komt de mail via de API van Brevo,
zonder volgen per persoon. Dat is ook het vangnet als poort 2525 dicht blijkt.

### 4e. Geen volgen per persoon: Brevo laten anonimiseren (verplicht)

Brevo zet in elke mail een onzichtbaar plaatje en leidt links via een eigen
klikteller, ook bij SMTP (gezien op 25 oktober 2026: "Open in beheer" ging via
`sendibt2.com`). Bij mails aan uzelf maakt dat niet uit. Maar de bevestiging en
de herinnering gaan naar mensen die toestemming gaven voor die mail, niet om
gevolgd te worden.

Helemaal uitzetten kan niet; dat bevestigde Brevo-support op 26 oktober 2026.
Anoniem tellen kan wel: alleen totalen, niet per persoon. Dat valt onder de
uitzondering in artikel 11.7a, derde lid, onder b, van de Telecommunicatiewet:
meten hoe een dienst werkt, met geen of geringe gevolgen voor de privacy. Dan
is geen toestemming nodig. Zo staat het ook in het privacybeleid.

1. **Verplicht:** Settings > Automations > Transactional emails > Tracking:
   zet **Anonymous email tracking** aan. Dat geldt voor alle transactionele
   mail, via SMTP en via de API.
2. **Extra slot (mag, hoeft niet):** Settings > Contacts > **Per-contact pixel
   tracking consent**: zet het aan en zet "unknown consent" op **No**. Via de
   API stuurt de app bij elke ontvanger al `contactPixelTrackingConsent: false`
   mee. Daarvoor zijn nodig: een API-sleutel uit "SMTP & API" > "API-sleutels"
   (niet de SMTP-sleutel), en in `app.env`:

   ```
   MAIL_VIA=brevo-api
   BREVO_API_SLEUTEL=<de API-sleutel>
   ```

   De SMTP-regels mogen blijven staan; ze worden dan niet gebruikt. Herstart en
   draai `testmail.js` opnieuw. De app gaat alleen over IPv4 naar Brevo, dus
   het adres bij Authorized IPs blijft hetzelfde.

Controleren: doe een proefaanvraag (§5), open de melding en klik op een link.
De link loopt nog steeds via `sendibt2.com`; dat is het anonieme tellen. In
Brevo, bij de logs van transactionele mail, hoort bij dat bericht geen
"geopend" of "geklikt" op naam te staan.

Mocht Brevo dit ooit niet meer bieden: de branch `mailjet` bevat een route via
Mailjet, waar het volgen per bericht helemaal uit kan (Frans, gratis zonder
creditcard).

---

## 5. Controleren

Alle vijf moeten kloppen voordat je Release B uitrolt.

```bash
# 1. De app reageert, met de juiste versie en de mail ingesteld
curl -s http://127.0.0.1:8790/api/gezond; echo
# verwacht: {"ok":true,"commit":"<eerste 8 tekens van de laatste commit>","mail":"ingesteld","wachtrij":{"wacht":0,"gestopt":0}}

# 2. Via nginx, van buiten: alleen ok
curl -s https://belastinghulpzaanstad.nl/api/gezond; echo          # {"ok":true}

# 3. De code is niet op te vragen
curl -s -o /dev/null -w "%{http_code}\n" https://belastinghulpzaanstad.nl/app/server.js   # 404
```

**4. Een proefaanvraag**, zoals het formulier hem straks stuurt:

```bash
curl -s -X POST https://belastinghulpzaanstad.nl/api/aanvraag \
  -H "Origin: https://belastinghulpzaanstad.nl" -H "Accept: application/json" \
  --data-urlencode "formulier=terugbellen" --data-urlencode "toestemming_versie=terugbellen-2026-10" \
  --data-urlencode "naam=Proef Aanvraag" --data-urlencode "telefoon=06 12 34 56 78" \
  --data-urlencode "dienst=aangifte" --data-urlencode "akkoord=on" --data-urlencode "h_pagina=/contact/"; echo
# verwacht: {"ok":true,"volgende":"/bedankt/"}
```

Binnen een minuut moet op `info@` een mail binnenkomen met als onderwerp
"Nieuwe aanvraag: Belastingaangifte", met een knop om te bellen en een knop
voor WhatsApp. Haal de proefaanvraag daarna weer weg:

```bash
sudo -u bhz-app node --disable-warning=ExperimentalWarning -e "const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync('/var/lib/belastinghulp/leads.db');console.log(d.prepare(\"DELETE FROM aanvragen WHERE naam='Proef Aanvraag'\").run().changes+' verwijderd')"
```

**5. De limiet**: acht keer snel achter elkaar.

```bash
for i in 1 2 3 4 5 6 7 8; do curl -s -o /dev/null -w "%{http_code} " -X POST https://belastinghulpzaanstad.nl/api/aanvraag -H "Accept: application/json" --data "x=1"; done; echo
# verwacht: een paar keer 422 (formulier niet compleet), daarna alleen nog 429
```

De app laat per IP-adres vijf aanvragen per uur toe en nginx zes per minuut.
Na deze proef doet het adres van de server zelf dus een uur niet mee. Een
bezoeker merkt daar niets van.

---

## 5b. /beheer: uw eigen inlog

/beheer is de lijst met aanvragen. Daar bekijkt u ze, belt of appt u met één
tik, zet u de status, schrijft u notities en exporteert u naar Excel. Ook de
privacyverzoeken en het goedkeuren van de herinnering gaan daar.

**Inloggen vraagt drie dingen:** uw gebruikersnaam, uw wachtwoord, en een
code van 6 cijfers uit een authenticator-app op uw telefoon (bijvoorbeeld
Google Authenticator of Microsoft Authenticator; gratis). Met alleen een
wachtwoord kan dus niemand erin.

Eenmalig aanmaken, op de server:

```bash
sudo -u bhz-app node /var/www/belastinghulpzaanstad.nl/html/app/beheer-gebruiker.js stan
```

1. Typ twee keer een wachtwoord van minstens 12 tekens. U ziet niets
   verschijnen terwijl u typt; dat hoort zo.
2. Er verschijnt een QR-code. Kies in de app "account toevoegen" en
   "QR-code scannen". Lukt scannen niet (bijvoorbeeld in een wit
   terminalvenster), kies dan "sleutel invoeren" en typ de sleutel over die
   eronder staat.
3. Typ de 6 cijfers die de app toont. Klopt het, dan staat er "Gelukt".

Daarna inloggen op https://belastinghulpzaanstad.nl/beheer/. Op uw telefoon
blijft u 30 dagen ingelogd. **Nieuwe telefoon of wachtwoord vergeten?** Draai
hetzelfde commando opnieuw: wachtwoord en app worden opnieuw ingesteld en
alle oude sessies vervallen.

Na 5 verkeerde pogingen vanaf één adres is inloggen 15 minuten dicht. Bij 20
verkeerde pogingen in een uur, van welk adres ook, is het 15 minuten voor
iedereen dicht en krijgt u een mail.

**Wat de app verder elke dag doet:**

| tijd | wat |
|---|---|
| 03:30 | opruimen: aanvragen zonder opdracht na 12 maanden, onbevestigde herinneringen na 7 dagen, klanten na 7 jaar, mails die niet weg konden na 9 dagen |
| 03:45 | back-up van de database in `/var/backups/belastinghulp/`, 14 dagen bewaard |
| 04:15 | de klikmeting inlezen voor het overzicht |
| 17:30 (doordeweeks), 08:30 (weekend) | het dagoverzicht per mail: de open aanvragen, nieuw eerst; alleen als er iets nieuw is |

Het dagoverzicht komt alleen als er sinds het vorige overzicht een nieuwe
aanvraag is binnengekomen, of als er iets mis is (een mail die niet weg kon,
geen back-up). Op een rustige dag krijgt u dus geen mail. Of alles werkt, ziet
u in /beheer/status. Wilt u hem weer elke dag, zet dan
`dagoverzicht_alleen_bij_nieuw` op `false`. De tijden en die instelling staan
in `data/aanvraag.json`.

**Back-ups buiten de server:** de back-ups staan op dezelfde server. Gaat de
hele server verloren, dan zijn ze dat ook. DigitalOcean heeft daarvoor
"Backups" (kost extra, per week een kopie van de hele server). Of haal af en
toe een kopie op:

```bash
scp <user>@<server>:/var/backups/belastinghulp/leads-$(date +%F).db .
```

Bewaar zo'n kopie versleuteld: er staan namen en telefoonnummers in.

**Optioneel: een pushbericht** naast de mail, via Pushover of Telegram. Zie
het einde van `app.env.voorbeeld`. Er gaan geen namen of nummers mee.

**Partners** (makelaar, notaris, ouderenbond, buurthuis): onder Partners voegt
u ze toe, of importeert u een lijst die u zelf in Excel maakte (CSV). Alleen
bedrijven en organisaties; de rechtsvorm is verplicht. Elke partner krijgt:
- een eigen link;
- een QR-code;
- een kaart (PDF, A5) om aan klanten mee te geven.

Wie via die link binnenkomt, ziet u bij de aanvraag en in het overzicht. De
app stuurt partners nooit iets, en een partner hoort niet wie er via hem kwam.
Zet u een partner op Gestopt, dan worden de contactpersoon, het nummer, het
e-mailadres en de notities gewist (privacybeleid: "zolang wij samenwerken").
Scan één QR-code met uw telefoon voordat u kaarten laat drukken.

---

## 6. Dagelijks

- **Kijken of hij draait**: `systemctl status belastinghulp-app`
- **Logboek**: `journalctl -u belastinghulp-app -n 100`. Zoek naar `[fout]`.
- **Herstarten** (na het aanpassen van `app.env`):
  `sudo systemctl restart belastinghulp-app`
- **Mails die blijven hangen**: `curl -s http://127.0.0.1:8790/api/gezond`
  toont de wachtrij. De app probeert het na 1, 5, 15 en daarna elke 60
  minuten opnieuw, tot 48 uur. Een aanvraag zelf raakt nooit kwijt: die staat
  in de database, ook als de melding niet aankomt.

## 7. Terugdraaien

**Alleen de app uit** (de site zelf blijft gewoon werken):

```bash
sudo systemctl disable --now belastinghulp-app
```

Na Release B geven de formulieren dan de melding "Bel of app ons". Wil je terug
naar Formspree, draai dan de commit van Release B terug (`git revert`) en push.

**nginx terug**: de back-up staat in `/root/nginx-backup-<datum>/`.

```bash
sudo cp /root/nginx-backup-<datum>/site.conf /etc/nginx/sites-available/belastinghulpzaanstad.nl
sudo rm /etc/nginx/conf.d/belastinghulp-app.conf
sudo nginx -t && sudo systemctl reload nginx
```

Haal het server-blok en `belastinghulp-app.conf` samen terug. Het server-blok
zonder dat bestand geeft `zero size shared memory zone "bhz_formulier"`.

## De akkoordlink

Een klant geeft online akkoord op de opdracht, de prijs en de voorwaarden.

1. Open de aanvraag in `/beheer` en kies **Akkoordlink maken**. Belde de klant zonder formulier? Voeg eerst een aanvraag toe met **+ Nieuw**.
2. Controleer de opdracht (ook het jaar) en de prijs. Vul de partner in als u ook voor die persoon werkt.
3. Stuur de link met WhatsApp of mail. Hij werkt 30 dagen.
4. Na akkoord krijgt u een mail. In `/beheer` staat het bewijs en of u meteen mag beginnen of pas na de bedenktijd.

De code staat in `app/lib/akkoord.js`, de tabel is `akkoorden`. De pagina is `/api/akkoord?t=...`; nginx hoeft daarvoor niet te veranderen. De voorwaarden komen rechtstreeks uit `/algemene-voorwaarden/`; pas ze alleen daar aan.
Verandert `BHZ_GEHEIM`, dan werken alle eerder verstuurde links niet meer.
