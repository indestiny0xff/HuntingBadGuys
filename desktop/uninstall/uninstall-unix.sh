#!/bin/sh
# Hunting Bad Guys - complete uninstall for Linux (.deb) and macOS.
# Published with each release under two names (same file):
#   Linux:  sh HuntingBadGuys-uninstall-linux.sh
#   macOS:  sh HuntingBadGuys-uninstall-mac.command   (or double-click it
#           after: chmod +x HuntingBadGuys-uninstall-mac.command)
# Removes, after asking: the local server and its data (Docker), the desktop
# app and the app's settings folder.
# Set HBG_ASSUME=yes or HBG_ASSUME=no to answer every question in advance,
# and HBG_DRY_RUN=1 to only print what would be removed.

PROJECT="huntingbadguys-desktop"   # the Docker project the desktop app creates
IMAGE="ghcr.io/indestiny0xff/huntingbadguys"
NAME="Hunting Bad Guys"

ask() {
  case "${HBG_ASSUME:-}" in
    yes) echo "$1 yes"; return 0 ;;
    no) echo "$1 no"; return 1 ;;
  esac
  printf '%s [y/N] ' "$1"
  read -r answer
  case "$answer" in y|Y|yes|YES) return 0 ;; *) return 1 ;; esac
}

# Runs a command, or only prints it in preview mode.
step() {
  if [ "${HBG_DRY_RUN:-}" = "1" ]; then echo "  (preview) would run: $*"; else "$@"; fi
}

as_root() {
  if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi
}

echo
if [ "${HBG_DRY_RUN:-}" = "1" ]; then echo "$NAME - uninstall (preview, nothing is changed)"; else echo "$NAME - uninstall"; fi
echo

# 1. The server this computer runs, if any.
server_gone=1
if command -v docker >/dev/null 2>&1; then
  containers=$(docker ps -a --filter "label=com.docker.compose.project=$PROJECT" --format '{{.Names}}' 2>/dev/null | wc -l | tr -d ' ')
  volumes=$(docker volume ls --filter "label=com.docker.compose.project=$PROJECT" --format '{{.Name}}' 2>/dev/null | wc -l | tr -d ' ')
  if [ "$containers" != "0" ] || [ "$volumes" != "0" ]; then
    echo "A server installed by the app was found ($containers containers, $volumes data volumes)."
    echo "Removing it erases every case, scan, report and account it holds."
    if ask "Delete the server and all its data?"; then
      step docker compose -p "$PROJECT" down --volumes --remove-orphans
      echo "Server removed."
    else
      server_gone=0
      echo "Server kept. It keeps running in Docker."
    fi
  fi
  images=$(docker images "$IMAGE" --format '{{.Repository}}:{{.Tag}}' 2>/dev/null)
  if [ "$server_gone" = "1" ] && [ -n "$images" ] && ask "Delete the downloaded server image (several GB)?"; then
    echo "$images" | while read -r one; do step docker rmi "$one"; done
    echo "Image removed."
  fi
else
  echo "Docker was not found: no server to remove from here."
fi

# 2. The desktop app.
if [ "$(uname -s)" = "Darwin" ]; then
  settings="$HOME/Library/Application Support/$NAME"
  [ "${HBG_DRY_RUN:-}" = "1" ] || osascript -e "quit app \"$NAME\"" >/dev/null 2>&1
  if [ -d "/Applications/$NAME.app" ]; then
    if [ "${HBG_DRY_RUN:-}" = "1" ]; then step rm -rf "/Applications/$NAME.app"; else rm -rf "/Applications/$NAME.app" 2>/dev/null || as_root rm -rf "/Applications/$NAME.app"; fi
    echo "Desktop app removed."
  else
    echo "The desktop app is not in /Applications."
  fi
else
  settings="${XDG_CONFIG_HOME:-$HOME/.config}/$NAME"
  [ "${HBG_DRY_RUN:-}" = "1" ] || pkill -x huntingbadguys >/dev/null 2>&1
  if dpkg -s hunting-bad-guys-desktop >/dev/null 2>&1; then
    echo "Uninstalling the desktop app..."
    if [ "${HBG_DRY_RUN:-}" = "1" ]; then
      step as_root apt-get remove -y hunting-bad-guys-desktop
    elif as_root apt-get remove -y hunting-bad-guys-desktop >/dev/null 2>&1; then
      echo "Desktop app removed."
    else
      echo "The package could not be removed. Try: sudo apt remove hunting-bad-guys-desktop"
    fi
  else
    echo "The desktop app is not installed."
  fi
  desktop_dir=$(xdg-user-dir DESKTOP 2>/dev/null || echo "$HOME/Desktop")
  step rm -f "$desktop_dir/huntingbadguys.desktop"
fi

# 3. Settings (saved servers, and the configuration of a server that was kept).
if [ -d "$settings" ]; then
  if [ "$server_gone" = "0" ]; then
    echo "Settings kept in $settings: they hold the configuration of the server you kept."
  elif ask "Delete the app's settings folder ($settings)?"; then
    step rm -rf "$settings"
    echo "Settings removed."
  fi
fi

echo
echo "Done."
