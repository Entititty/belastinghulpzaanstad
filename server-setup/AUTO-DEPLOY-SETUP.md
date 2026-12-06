# Auto-deploy instellen (eenmalig, op de VPS)

> **Sinds december 2026 draait de uitrol als de gebruiker `deploy`, niet als root.**
> Zie `SECURITY.md` en `uitrol-zonder-root.sh`. De stappen hieronder beschrijven de
> oorspronkelijke opzet; de cron-regel staat nu in `sudo crontab -u deploy -e`.

Doel: na een `git push` naar GitHub wordt de live site **automatisch** bijgewerkt,
zonder handmatig `git pull`. Een cron-job op de server checkt periodiek of er
nieuwe commits zijn en spiegelt dan `/var/www/belastinghulpzaanstad.nl/html` aan GitHub.

Je hoeft dit **maar één keer** te doen.

## Stap 1 — dit script op de server krijgen (laatste handmatige pull)

SSH naar de server en pull nog één keer handmatig, zodat `auto-deploy.sh` op de
server staat:

```bash
cd /var/www/belastinghulpzaanstad.nl/html
git pull origin main
chmod +x server-setup/auto-deploy.sh
```

## Stap 2 — script testen

```bash
./server-setup/auto-deploy.sh
cat /var/log/uitrol/belasting-deploy.log   # (vóór december 2026: /tmp/...) bij een update zie je hier een regel; anders leeg = ok
```

Geen foutmelding? Dan werkt het.

## Stap 3 — cron-job installeren

Open de crontab van de gebruiker die eigenaar is van `/var/www/...`
(dezelfde gebruiker waarmee je zojuist pullde):

```bash
crontab -e
```

Voeg onderaan **één** van deze regels toe en sla op:

```cron
# Aanbevolen: elk uur checken (live binnen ~1 uur na een push)
0 * * * * /var/www/belastinghulpzaanstad.nl/html/server-setup/auto-deploy.sh
```

Of, als je liever maar één keer per dag pullt (bijv. elke ochtend om 07:00):

```cron
0 7 * * * /var/www/belastinghulpzaanstad.nl/html/server-setup/auto-deploy.sh
```

> Let op bij 1×/dag: push je een artikel ná dat tijdstip, dan staat het pas de
> volgende dag live. Voor dagelijks publiceren is "elk uur" daarom handiger.

Klaar. Vanaf nu is publiceren = **alleen pushen naar GitHub**; bij de eerstvolgende
check haalt de server het automatisch op.

> **Sneller nodig?** De check is zo licht dat frequenter geen probleem is voor de
> server (het draait op de achtergrond, buiten het serveren van pagina's om). Wil je
> het bijna-direct: `*/2 * * * *` (elke 2 min) of `*/5 * * * *` (elke 5 min).

## Controleren of het loopt

```bash
crontab -l                       # toont de regel
sudo tail -n 5 /var/log/uitrol/belasting-deploy.log   # toont de laatste deploys
```

## Handig om te weten

- **Vertraging:** hangt af van je cron-interval (aanbevolen: ~1 uur). Sneller nodig?
  Gebruik `*/5 * * * *` (elke 5 min) of `*/2 * * * *` (elke 2 min).
- **Veilig:** er gaat geen poort open en er staan geen sleutels in GitHub. De server
  haalt zelf op via het publieke GitHub-repo (HTTPS).
- **Terugdraaien:** verwijder de cron-regel met `crontab -e` om auto-deploy te stoppen.
- **`reset --hard`:** de server-map wordt exact gelijk aan GitHub. Bewerk daarom nooit
  bestanden rechtstreeks op de server — wijzigingen daar worden bij de volgende deploy
  overschreven. Alles gaat via een commit + push.
