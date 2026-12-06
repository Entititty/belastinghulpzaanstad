#!/usr/bin/env bash
# ============================================================
#  Uitrol zonder root, voor beide sites op deze server
#
#  Gebruik (één keer, vanuit SSH):
#    sudo bash /var/www/belastinghulpzaanstad.nl/html/server-setup/uitrol-zonder-root.sh
#
#  WAAROM (security-check december 2026)
#  De cron-job van root draaide auto-deploy.sh, en dat script staat zelf in
#  de repo. Wie iets op main kan zetten (een gestolen GitHub-sessie, een
#  gelekt token) kon zo als root code op de server draaien. Na dit script
#  draait de uitrol als de gebruiker "deploy". Die mag alleen de twee
#  webroots en zijn eigen logmap schrijven: geen sudo, geen nginx, geen
#  certificaten, niet de app-geheimen in /etc/belastinghulp.
#
#  WAT HET DOET (bij elke stap ziet u wat er gebeurt)
#   0. kijkt rond: welke webroots, welke cron-regels, hoe git ophaalt
#   1. back-up van de crontab van root en van de eigenaars
#   2. maakt de gebruiker "deploy" (systeemgebruiker, kan niet inloggen)
#   3. maakt /var/log/uitrol voor het logboek
#   4. regelt dat deploy bij GitHub kan. Een openbare repo via HTTPS: niets
#      nodig. Een privé-repo via SSH: een nieuwe sleutel, die u bij GitHub
#      als deploy key (alleen lezen) toevoegt. Het script wacht daarop.
#   5. maakt deploy eigenaar van de webroots en doet een proefuitrol
#   6. verhuist de cron-regels van root naar deploy (zelfde schema)
#
#  Tot en met stap 4 verandert er niets aan de uitrol zelf. Gaat er iets mis
#  in stap 5, dan zet het script de eigenaars terug. Opnieuw draaien kan.
#  Terugdraaien: de commando's die het script aan het eind toont.
# ============================================================
set -euo pipefail

GEBRUIKER=deploy
THUIS=/var/lib/deploy
LOGMAP=/var/log/uitrol
SITES="belastinghulpzaanstad.nl functioneelbeheer247.nl"
BEWAAR=/root/uitrol-backup-$(date +%F-%H%M%S)

GROEN='\033[0;32m'; GEEL='\033[1;33m'; ROOD='\033[0;31m'; NC='\033[0m'
ok()     { echo -e "${GROEN}[OK]${NC} $1"; }
let_op() { echo -e "${GEEL}[!!]${NC} $1"; }
fout()   { echo -e "${ROOD}[FOUT]${NC} $1"; }
stap()   { echo; echo "=== $1"; }
vraag()  { local a=""; read -r -p "$1 [j/N] " a || a=""; [ "$a" = "j" ] || [ "$a" = "J" ]; }
# git als root in een map van een andere eigenaar: git weigert dat ("dubious
# ownership"), en terecht. Alleen voor lezen staan we het per commando toe.
rgit()   { local d=$1; shift; git -c safe.directory="$d" -C "$d" "$@"; }
alsdeploy() { sudo -u "$GEBRUIKER" -H "$@"; }

[ "$(id -u)" -eq 0 ] || { fout "Draai dit met sudo."; exit 1; }
cd /   # deploy mag /root niet lezen; git en sudo struikelen anders over de werkmap
command -v git >/dev/null && command -v crontab >/dev/null && command -v sudo >/dev/null \
  || { fout "git, crontab en sudo zijn nodig."; exit 1; }

# ---------------------------------------------------------------
stap "0. Rondkijken"
WEBROOTS=()
CRON_ROOT=$(crontab -l -u root 2>/dev/null || true)
for site in $SITES; do
  d=/var/www/$site/html
  if [ ! -d "$d/.git" ]; then let_op "$d is geen git-checkout; overgeslagen"; continue; fi
  if ! grep -q 'UITROL=/var/log/uitrol' "$d/server-setup/auto-deploy.sh"; then
    fout "$site: de nieuwe auto-deploy.sh (december 2026) staat nog niet op de server."
    echo "   Wacht tot de uitrol van de branch security-2026-12 langs is geweest en draai dit dan opnieuw."; exit 1
  fi
  WEBROOTS+=("$d")
  url=$(rgit "$d" remote get-url origin)
  echo "-- $site"
  echo "   eigenaar:  $(stat -c '%U:%G' "$d")"
  echo "   ophalen:   $url"
  regels=$(printf '%s\n' "$CRON_ROOT" | grep -F "$d/server-setup/auto-deploy.sh" | grep -v '^\s*#' || true)
  if [ -n "$regels" ]; then echo "   cron root: $regels"; else let_op "   geen cron-regel bij root voor deze site"; fi
done
[ "${#WEBROOTS[@]}" -gt 0 ] || { fout "Geen webroots gevonden."; exit 1; }
if grep -ls "auto-deploy.sh" /etc/cron.d/* 2>/dev/null; then
  let_op "Er staat ook een regel voor auto-deploy.sh in /etc/cron.d (bestand hierboven)."
  let_op "Die verhuist dit script niet. Verander daar na afloop 'root' in 'deploy'."
fi
echo
vraag "Doorgaan?" || { echo "Gestopt; er is niets veranderd."; exit 0; }

# ---------------------------------------------------------------
stap "1. Back-up"
mkdir -p "$BEWAAR"; chmod 700 "$BEWAAR"
printf '%s\n' "$CRON_ROOT" > "$BEWAAR/crontab-root"
for d in "${WEBROOTS[@]}"; do echo "$(stat -c '%U:%G' "$d") $d" >> "$BEWAAR/eigenaars"; done
ok "back-up in $BEWAAR"

# ---------------------------------------------------------------
stap "2. Gebruiker $GEBRUIKER"
if id "$GEBRUIKER" >/dev/null 2>&1; then
  ok "$GEBRUIKER bestaat al"
else
  useradd --system --home-dir "$THUIS" --create-home --shell /usr/sbin/nologin "$GEBRUIKER"
  ok "$GEBRUIKER gemaakt (systeemgebruiker, kan niet inloggen, geen sudo)"
fi
if id -nG "$GEBRUIKER" | grep -qwE 'sudo|admin|root|adm'; then
  fout "$GEBRUIKER zit in een beheergroep ($(id -nG "$GEBRUIKER")). Haal dat eerst weg."; exit 1
fi
install -d -o "$GEBRUIKER" -g "$GEBRUIKER" -m 700 "$THUIS/.ssh"
if [ -f /etc/cron.allow ] && ! grep -qx "$GEBRUIKER" /etc/cron.allow; then
  echo "$GEBRUIKER" >> /etc/cron.allow
  ok "$GEBRUIKER toegevoegd aan /etc/cron.allow"
fi

# ---------------------------------------------------------------
stap "3. Logmap $LOGMAP"
install -d -o "$GEBRUIKER" -g "$GEBRUIKER" -m 750 "$LOGMAP"
for oud in /tmp/belasting-deploy.log /tmp/fb247-deploy.log; do
  nieuw=$LOGMAP/$(basename "$oud")
  if [ -f "$oud" ] && [ ! -f "$nieuw" ]; then
    cp "$oud" "$nieuw"; chown "$GEBRUIKER:$GEBRUIKER" "$nieuw"; chmod 640 "$nieuw"
    ok "oud logboek overgenomen: $nieuw"
  fi
done
ok "$LOGMAP (alleen $GEBRUIKER schrijft, root leest)"

# ---------------------------------------------------------------
stap "4. Toegang tot GitHub"
SSHCMD=()     # per webroot het sshCommand, leeg bij HTTPS
for i in "${!WEBROOTS[@]}"; do
  d=${WEBROOTS[$i]}; site=$(basename "$(dirname "$d")")
  url=$(rgit "$d" remote get-url origin)
  SSHCMD[$i]=""
  case "$url" in
    https://*)
      if alsdeploy git ls-remote "$url" HEAD >/dev/null 2>&1; then ok "$site: openbaar via HTTPS, $GEBRUIKER kan ophalen"
      else fout "$site: $GEBRUIKER kan $url niet ophalen. Is de repo privé geworden? Zet dan de remote op SSH (git@github.com:...) en draai dit opnieuw."; exit 1; fi
      ;;
    git@*|ssh://*)
      sleutel=$THUIS/.ssh/$site
      if [ ! -f "$sleutel" ]; then
        alsdeploy ssh-keygen -q -t ed25519 -N "" -C "deploy@$(hostname) $site" -f "$sleutel"
      fi
      # GitHub alleen vertrouwen met de vingerafdruk die root al kent; anders bij de eerste keer.
      if [ -f /root/.ssh/known_hosts ] && ssh-keygen -F github.com -f /root/.ssh/known_hosts >/dev/null 2>&1; then
        ssh-keygen -F github.com -f /root/.ssh/known_hosts | grep -v '^#' > "$THUIS/.ssh/known_hosts"
        chown "$GEBRUIKER:$GEBRUIKER" "$THUIS/.ssh/known_hosts"; chmod 644 "$THUIS/.ssh/known_hosts"
      fi
      SSHCMD[$i]="ssh -i $sleutel -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new"
      poging=0
      until alsdeploy env GIT_SSH_COMMAND="${SSHCMD[$i]}" git ls-remote "$url" HEAD >/dev/null 2>&1; do
        poging=$((poging + 1))
        if [ "$poging" -gt 3 ]; then
          fout "$site: nog steeds geen toegang. Er is niets aan de uitrol veranderd; root rolt nog uit."
          echo "Draai het script opnieuw zodra de deploy key erin staat (de sleutel blijft bewaard)."; exit 1
        fi
        echo
        echo "$site is privé. Zet deze sleutel bij GitHub:"
        echo "  repo $url -> Settings -> Deploy keys -> Add deploy key"
        echo "  Title: deploy@$(hostname)   Allow write access: UIT laten"
        echo
        cat "$sleutel.pub"
        echo
        read -r -p "Toegevoegd? Druk op Enter om te testen. " _ || true
      done
      ok "$site: $GEBRUIKER kan ophalen met een eigen deploy key (alleen lezen)"
      ;;
    *) fout "$site: onbekende remote $url"; exit 1 ;;
  esac
done

# ---------------------------------------------------------------
stap "5. Eigenaar van de webroots en proefuitrol"
terug_eigenaars() {
  while read -r eig d; do chown -R "$eig" "$d"; done < "$BEWAAR/eigenaars"
  let_op "eigenaars teruggezet; root rolt nog uit zoals voorheen"
}
for i in "${!WEBROOTS[@]}"; do
  d=${WEBROOTS[$i]}; site=$(basename "$(dirname "$d")")
  chown -R "$GEBRUIKER:$GEBRUIKER" "$d"
  # Leesbaar voor nginx (www-data) en de app (bhz-app); schrijven alleen deploy.
  chmod -R u+rwX,go+rX,go-w "$d"
  if [ -n "${SSHCMD[$i]}" ]; then alsdeploy git -C "$d" config core.sshCommand "${SSHCMD[$i]}"; fi
  if alsdeploy bash "$d/server-setup/auto-deploy.sh"; then
    ok "$site: proefuitrol als $GEBRUIKER gelukt"
  else
    fout "$site: proefuitrol mislukt (zie $LOGMAP)."; terug_eigenaars; exit 1
  fi
  if [ -n "$(alsdeploy git -C "$d" status --porcelain)" ]; then
    let_op "$site: de checkout heeft lokale wijzigingen of losse bestanden (git status). Normaal hoort die leeg te zijn."
  fi
done

# ---------------------------------------------------------------
stap "6. Cron-regels van root naar $GEBRUIKER"
CRON_DEPLOY=$(crontab -l -u "$GEBRUIKER" 2>/dev/null || true)
CRON_ROOT_NIEUW=$CRON_ROOT
for d in "${WEBROOTS[@]}"; do
  regels=$(printf '%s\n' "$CRON_ROOT" | grep -F "$d/server-setup/auto-deploy.sh" | grep -v '^\s*#' || true)
  if [ -z "$regels" ]; then
    if printf '%s\n' "$CRON_DEPLOY" | grep -qF "$d/server-setup/auto-deploy.sh"; then ok "$d: staat al bij $GEBRUIKER"
    else let_op "$d: geen cron-regel gevonden. Voeg er zelf een toe met: sudo crontab -u $GEBRUIKER -e"; fi
    continue
  fi
  while IFS= read -r r; do
    printf '%s\n' "$CRON_DEPLOY" | grep -qxF "$r" || CRON_DEPLOY=$(printf '%s\n%s' "$CRON_DEPLOY" "$r")
  done <<< "$regels"
  CRON_ROOT_NIEUW=$(printf '%s\n' "$CRON_ROOT_NIEUW" | grep -vF "$d/server-setup/auto-deploy.sh" || true)
done
printf '%s\n' "$CRON_DEPLOY" | sed '/^$/d' | crontab -u "$GEBRUIKER" -
printf '%s\n' "$CRON_ROOT_NIEUW" | crontab -u root -
ok "crontab van $GEBRUIKER:"; crontab -l -u "$GEBRUIKER" | sed 's/^/     /'
if crontab -l -u root 2>/dev/null | grep -q "auto-deploy.sh"; then let_op "root heeft nog een regel met auto-deploy.sh (zie hierboven)"; else ok "root draait geen uitrol meer"; fi

# ---------------------------------------------------------------
echo
echo "Klaar. Controleren na de volgende cron-ronde:"
echo "  sudo tail -n 5 $LOGMAP/*.log"
echo "Git als root in een webroot weigert nu ('dubious ownership'). Dat is goed; gebruik:"
echo "  sudo -u $GEBRUIKER git -C /var/www/<site>/html log -3 --oneline"
echo
echo "Terugdraaien:"
echo "  sudo crontab -u root $BEWAAR/crontab-root && sudo crontab -u $GEBRUIKER -r"
while read -r eig d; do echo "  sudo chown -R $eig $d"; done < "$BEWAAR/eigenaars"
