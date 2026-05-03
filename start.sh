#!/bin/bash
set -e
MODE="$1"
LOG="/tmp/deepscanner-start.log"
exec > >(tee -a "$LOG") 2>&1
trap 'if [ $? -ne 0 ] && [ "$MODE" != "desktop" ]; then echo "\nОшибка запуска. Проверьте $LOG"; echo "Нажмите Enter для закрытия..."; read -r; fi' EXIT

cd "$(dirname "$0")"
echo "--- DeepScannerPro launch ---"
echo "Date: $(date)"
echo "Workdir: $(pwd)"
echo "User: $(whoami)"
echo "PATH=$PATH"
[ -f "$HOME/.bashrc" ] && source "$HOME/.bashrc"
[ -f "$HOME/.profile" ] && source "$HOME/.profile"
export PATH="$HOME/.local/bin:$HOME/.npm-global/bin:$PATH"
echo "PATH after sourcing: $PATH"
command -v bash >/dev/null 2>&1 && echo "bash found: $(command -v bash)"
command -v pnpm >/dev/null 2>&1 || {
  echo "pnpm not found in PATH"
  echo "Install pnpm globally or add it to your PATH"
  echo "Current PATH: $PATH"
  echo "Paths inspected:"
  echo "$HOME/.local/bin" "$HOME/.npm-global/bin" "$PATH" | tr ' ' '\n'
  if [ "$MODE" != "desktop" ]; then
    echo "Нажмите Enter для закрытия..."
    read -r
  fi
  exit 1
}
echo "pnpm: $(command -v pnpm)"

find_free_port() {
  local port=3000
  while ss -tulpn 2>/dev/null | grep -q ":$port\b"; do
    port=$((port+1))
    if [ "$port" -gt 3100 ]; then break; fi
  done
  echo "$port"
}

PORT_ENV=3000
if [ "$MODE" = "desktop" ]; then
  PORT_ENV=$(find_free_port)
  echo "Launching desktop mode on port $PORT_ENV"
  nohup env PORT="$PORT_ENV" pnpm run dev >/tmp/deepscanner-server.log 2>&1 &
  sleep 3
  if command -v xdg-open >/dev/null 2>&1; then
    xdg-open "http://localhost:$PORT_ENV"
  elif command -v gio >/dev/null 2>&1; then
    gio open "http://localhost:$PORT_ENV"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -m webbrowser "http://localhost:$PORT_ENV" >/dev/null 2>&1 &
  fi
  echo "Запущено в фоне. Открываю браузер на http://localhost:$PORT_ENV"
  exit 0
fi

pnpm install
echo "Starting dev server..."
PORT=3000 pnpm run dev
