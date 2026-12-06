#!/usr/bin/env bash
# ============================================================
#  Auto-deploy voor belastinghulpzaanstad.nl
#  Spiegelt de live web-root aan GitHub 'main'.
#  Draait als cron-job op de VPS (zie AUTO-DEPLOY-SETUP.md).
#
#  - Geen inkomende SSH nodig, geen secrets.
#  - Pullt alleen als er echt nieuwe commits zijn.
#  - 'reset --hard' zorgt dat de map exact gelijk is aan GitHub.
#    (Raakt alleen door git gevolgde bestanden; laat server-only
#     bestanden die niet in git staan met rust.)
#  - Daarna meldt het de gewijzigde pagina's bij IndexNow. Zo weet Bing
#    meteen welke pagina's nieuw zijn, en Bing is de zoekmachine achter
#    ChatGPT en Copilot. Mislukt dat, dan staat de uitrol gewoon.
#    (Een nieuwe versie van dit script geldt pas vanaf de uitrol erna:
#     bash leest door in de oude versie die al draait.)
# ============================================================
set -euo pipefail
export PATH=/usr/local/bin:/usr/bin:/bin

REPO_DIR="/var/www/belastinghulpzaanstad.nl/html"
BRANCH="main"
# Logboek en slot staan in /var/log/uitrol, de map van de gebruiker "deploy"
# (server-setup/uitrol-zonder-root.sh in de repo van belastinghulpzaanstad.nl).
# Bestaat die map nog niet, dan zoals vroeger in /tmp.
UITROL=/var/log/uitrol
if [ -d "$UITROL" ] && [ -w "$UITROL" ]; then MAP="$UITROL"; else MAP=/tmp; fi
LOG="$MAP/belasting-deploy.log"

# Voorkom dat twee runs elkaar overlappen
exec 9>"$MAP/belasting-deploy.lock"
flock -n 9 || exit 0

cd "$REPO_DIR"

git fetch --quiet origin "$BRANCH"
LOCAL="$(git rev-parse HEAD)"
REMOTE="$(git rev-parse "origin/$BRANCH")"

if [ "$LOCAL" != "$REMOTE" ]; then
  git reset --hard "origin/$BRANCH" >>"$LOG" 2>&1
  echo "$(date -Is) deployed ${REMOTE:0:8} (was ${LOCAL:0:8})" >>"$LOG"
  # Security-check december 2026: als root draaien we geen code uit de repo.
  # Wie op main kan pushen, zou anders root op de server zijn. Draai dit script
  # als de gebruiker "deploy" (uitrol-zonder-root.sh); dan doet IndexNow weer mee.
  if [ "$(id -u)" -eq 0 ]; then
    echo "$(date -Is) indexnow overgeslagen: draait als root (zie uitrol-zonder-root.sh)" >>"$LOG"
  elif command -v node >/dev/null 2>&1; then
    node scripts/indexnow.js --sinds "$LOCAL" >>"$LOG" 2>&1 \
      || echo "$(date -Is) indexnow mislukt (uitrol staat wel)" >>"$LOG"
  fi
fi
