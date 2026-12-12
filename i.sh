#!/usr/bin/env bash
# Instalador de gestion y seguridad del VPS de OVH (GrupoZK).
# Idempotente: se puede volver a ejecutar. No contiene secretos (solo el hash del token).
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Ejecuta con sudo"; exit 1; }
export DEBIAN_FRONTEND=noninteractive
DOMAIN="vps.salasauxiliaresjw.com"
PORT="8765"
CADDY_CT="portico-demo"
CADDY_DIR="/opt/portico-demo"
say() { printf '\n=== %s ===\n' "$*"; }

say "1/7 Paquetes"
apt-get update -qq
apt-get install -y -qq ufw fail2ban unattended-upgrades python3-venv curl >/dev/null

say "2/7 Cortafuegos (22, 80, 443)"
ufw allow 22/tcp >/dev/null
ufw allow 80/tcp >/dev/null
ufw allow 443/tcp >/dev/null
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw --force enable >/dev/null
ufw status | head -8

say "3/7 SSH solo con clave"
if [ -s /home/ubuntu/.ssh/authorized_keys ]; then
  cat > /etc/ssh/sshd_config.d/10-hardening.conf <<'CONF'
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
CONF
  if sshd -t; then systemctl reload ssh; echo "ok"; else rm -f /etc/ssh/sshd_config.d/10-hardening.conf; echo "sshd -t fallo; revertido"; fi
else
  echo "ubuntu no tiene claves autorizadas: no toco SSH"
fi

say "4/7 fail2ban y actualizaciones de seguridad"
cat > /etc/fail2ban/jail.d/sshd.local <<'CONF'
[sshd]
enabled = true
backend = systemd
maxretry = 5
findtime = 10m
bantime = 1h
CONF
systemctl enable --now fail2ban >/dev/null 2>&1
systemctl restart fail2ban
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'CONF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
CONF
echo "ok (sin reinicio automatico)"

say "5/7 Limpieza semanal"
cat > /etc/systemd/system/vps-limpieza.service <<'CONF'
[Unit]
Description=Limpieza semanal del VPS
[Service]
Type=oneshot
ExecStart=/bin/bash -c 'docker image prune -f; journalctl --vacuum-time=14d; apt-get -y autoremove; apt-get -y clean'
CONF
cat > /etc/systemd/system/vps-limpieza.timer <<'CONF'
[Unit]
Description=Limpieza semanal del VPS
[Timer]
OnCalendar=Sun 04:30
Persistent=true
[Install]
WantedBy=timers.target
CONF
systemctl daemon-reload
systemctl enable --now vps-limpieza.timer >/dev/null 2>&1

say "6/7 Servicio de gestion para Claude"
install -d -m 700 /etc/claude-mcp
install -d -m 755 /opt/claude-mcp
printf '%s\n' "3b7f23516187d7c4989c2cf6a26bf9a1955b9e07a2fc47a80912137dc07a4564" > /etc/claude-mcp/token.sha256
chmod 600 /etc/claude-mcp/token.sha256
touch /var/log/claude-mcp.log; chmod 600 /var/log/claude-mcp.log
cat > /opt/claude-mcp/server.py <<'PYEOF'
"""Servicio de gestion del VPS para Claude (MCP sobre HTTP).
Solo escucha en 127.0.0.1; Caddy publica el acceso. El token va en la ruta
y aqui solo se guarda su hash (SHA-256)."""
import asyncio
import hashlib
import hmac
import json
import logging
import os
import subprocess

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

HASH_FILE = os.environ.get("MCP_TOKEN_HASH_FILE", "/etc/claude-mcp/token.sha256")
LOG_FILE = os.environ.get("MCP_AUDIT_LOG", "/var/log/claude-mcp.log")
MAX_OUT = 20000

TOKEN_HASH = open(HASH_FILE).read().strip().lower()

logging.basicConfig(filename=LOG_FILE, level=logging.INFO,
                    format="%(asctime)s %(message)s")
audit = logging.getLogger("audit")

mcp = FastMCP(
    "vps-ovh",
    instructions="Gestion y seguridad del VPS de OVH de GrupoZK (Ubuntu 24.04). Ejecuta con permisos de root.",
    stateless_http=True,
    json_response=True,
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)


def _cut(s: str) -> str:
    if len(s) <= MAX_OUT:
        return s
    half = MAX_OUT // 2
    return s[:half] + "\n...[recortado]...\n" + s[-half:]


@mcp.tool()
def run(command: str, timeout: int = 120) -> str:
    """Ejecuta un comando de bash como root en el VPS y devuelve codigo de salida, stdout y stderr."""
    audit.info("RUN %s", command)
    timeout = max(1, min(int(timeout), 1800))
    try:
        p = subprocess.run(["bash", "-lc", command], capture_output=True, text=True,
                           timeout=timeout, errors="replace")
        return _cut(f"exit={p.returncode}\n--- stdout ---\n{p.stdout}\n--- stderr ---\n{p.stderr}")
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"")
        out = out.decode(errors="replace") if isinstance(out, bytes) else out
        return _cut(f"TIMEOUT tras {timeout}s\n{out}")


@mcp.tool()
def read_file(path: str, max_bytes: int = 100000) -> str:
    """Lee un archivo de texto del VPS."""
    audit.info("READ %s", path)
    with open(path, "rb") as f:
        return f.read(max(1, min(int(max_bytes), 1000000))).decode(errors="replace")


@mcp.tool()
def write_file(path: str, content: str, mode: str = "0644") -> str:
    """Escribe (sobrescribe) un archivo de texto en el VPS. Crea una copia .bak si ya existia."""
    audit.info("WRITE %s (%d bytes)", path, len(content))
    if os.path.exists(path):
        with open(path, "rb") as src, open(path + ".bak", "wb") as dst:
            dst.write(src.read())
    with open(path, "w") as f:
        f.write(content)
    os.chmod(path, int(mode, 8))
    return f"escrito {path} ({len(content)} bytes)"


STATUS_SH = r"""
echo "== sistema =="; uptime -p; echo "carga: $(cut -d' ' -f1-3 /proc/loadavg)"
free -m | awk 'NR==2{printf "RAM: %s MB usados de %s MB\n",$3,$2}'
echo "== disco =="; df -h / | tail -1
echo "== reinicio pendiente =="; [ -f /var/run/reboot-required ] && echo SI || echo no
echo "== actualizaciones pendientes =="; apt list --upgradable 2>/dev/null | tail -n +2 | wc -l
echo "== docker =="; docker ps --format '{{.Names}}\t{{.Status}}' 2>/dev/null
echo "== cortafuegos =="; ufw status | head -12
echo "== fail2ban =="; fail2ban-client status sshd 2>/dev/null | grep -E 'Currently|Total'
echo "== servicios caidos =="; systemctl --failed --no-legend | head
echo "== intentos SSH fallidos hoy =="; journalctl -u ssh --since today 2>/dev/null | grep -c 'Failed password\|Invalid user'
"""


@mcp.tool()
def status() -> str:
    """Resumen de salud y seguridad: disco, RAM, reinicio pendiente, actualizaciones, Docker, cortafuegos, fail2ban."""
    audit.info("STATUS")
    p = subprocess.run(["bash", "-c", STATUS_SH], capture_output=True, text=True, timeout=60, errors="replace")
    return _cut(p.stdout + p.stderr)


_not_found = {
    "type": "http.response.start", "status": 404,
    "headers": [(b"content-type", b"text/plain")],
}


class Gate:
    """Exige /<token>/... y quita el token de la ruta antes de pasar la peticion."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        if scope["type"] != "http":
            return
        parts = scope["path"].split("/", 2)
        ok = False
        if len(parts) == 3 and parts[1]:
            digest = hashlib.sha256(parts[1].encode()).hexdigest()
            ok = hmac.compare_digest(digest, TOKEN_HASH)
        if not ok:
            await asyncio.sleep(0.2)
            await send(_not_found)
            await send({"type": "http.response.body", "body": b"not found"})
            return
        new = dict(scope)
        new["path"] = "/" + parts[2]
        new["raw_path"] = new["path"].encode()
        await self.app(new, receive, send)


app = Gate(mcp.streamable_http_app())
PYEOF
[ -d /opt/claude-mcp/venv ] || python3 -m venv /opt/claude-mcp/venv
/opt/claude-mcp/venv/bin/pip install -q --upgrade pip
/opt/claude-mcp/venv/bin/pip install -q 'mcp>=1.30,<2' uvicorn
cat > /etc/systemd/system/claude-mcp.service <<CONF
[Unit]
Description=Servicio de gestion del VPS para Claude
After=network-online.target
[Service]
WorkingDirectory=/opt/claude-mcp
ExecStart=/opt/claude-mcp/venv/bin/python -I -m uvicorn --app-dir /opt/claude-mcp server:app --host 127.0.0.1 --port ${PORT} --no-access-log
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
CONF
systemctl daemon-reload
systemctl enable claude-mcp >/dev/null 2>&1
systemctl restart claude-mcp
sleep 3
systemctl is-active claude-mcp

say "7/7 Publicar en Caddy ($DOMAIN)"
CF="$CADDY_DIR/Caddyfile"
if [ ! -f "$CF" ]; then echo "No encuentro $CF; el servicio queda activo solo en local"; exit 0; fi
if grep -q "^$DOMAIN" "$CF"; then
  echo "El bloque ya existe"
else
  cp "$CF" "$CF.bak-$(date +%Y%m%d%H%M%S)"
  printf '\n%s {\n\treverse_proxy 127.0.0.1:%s\n}\n' "$DOMAIN" "$PORT" >> "$CF"
fi
# ruta del Caddyfile dentro del contenedor
DEST="$(docker inspect "$CADDY_CT" --format '{{range .Mounts}}{{if eq .Source "'"$CF"'"}}{{.Destination}}{{end}}{{end}}')"
[ -n "$DEST" ] || { D="$(docker inspect "$CADDY_CT" --format '{{range .Mounts}}{{if eq .Source "'"$CADDY_DIR"'"}}{{.Destination}}{{end}}{{end}}')"; if [ -n "$D" ]; then DEST="$D/Caddyfile"; fi; }
[ -n "$DEST" ] || DEST="/etc/caddy/Caddyfile"
if docker exec "$CADDY_CT" caddy validate --config "$DEST" >/dev/null 2>&1; then
  if docker exec "$CADDY_CT" caddy reload --config "$DEST" >/dev/null 2>&1; then
    echo "Caddy recargado"
  else
    echo "Recarga no disponible (API de administracion desactivada): reinicio $CADDY_CT"
    docker restart "$CADDY_CT" >/dev/null
    sleep 10
    if ! docker ps --filter "name=^${CADDY_CT}$" --filter status=running --format '{{.Names}}' | grep -q .; then
      echo "Caddy no arranca: restauro la copia y lo reinicio"
      LAST="$(ls -t "$CF".bak-* 2>/dev/null | head -1 || true)"
      if [ -n "$LAST" ]; then cp "$LAST" "$CF"; fi
      docker restart "$CADDY_CT" >/dev/null || true
      exit 1
    fi
    echo "Caddy reiniciado"
  fi
else
  echo "Caddyfile no valido: restauro la copia"
  LAST="$(ls -t "$CF".bak-* | head -1)"; cp "$LAST" "$CF"; exit 1
fi
sleep 15
echo "Prueba publica:"; curl -s -o /dev/null -w 'HTTP %{http_code} (404 es lo correcto)\n' "https://$DOMAIN/x/mcp" || echo "aun sin certificado (el DNS puede tardar)"
say "LISTO"
