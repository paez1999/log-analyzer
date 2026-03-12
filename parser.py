import re
from datetime import datetime
from pathlib import Path

# ── Patrones regex para cada tipo de log ─────────────────────────────────────
#
# ¿Por qué regex y no split()?
# Los logs mezclan campos de ancho variable, texto libre y formatos
# distintos por distro. Regex captura exactamente lo que necesitamos
# sin importar qué haya alrededor.

# SSH — auth.log / secure
# Ejemplo: Mar 12 08:01:22 server sshd[1001]: Failed password for root from 45.33.32.156 port 43210 ssh2
_SSH_FAIL = re.compile(
    r"(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>[\d:]+)"   # timestamp
    r".+sshd\[\d+\]:\s+"                                    # proceso
    r"(?P<event>Failed password|Invalid user)"              # tipo de evento
    r"\s+(?:for\s+)?(?:invalid user\s+)?(?P<user>\S+)"     # usuario
    r"\s+from\s+(?P<ip>[\d.]+)"                             # IP origen
    r"\s+port\s+(?P<port>\d+)",                             # puerto
    re.IGNORECASE
)

# SSH — login exitoso
# Ejemplo: Mar 12 08:05:10 server sshd[1011]: Accepted password for juanpaez from 192.168.1.5
_SSH_SUCCESS = re.compile(
    r"(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>[\d:]+)"
    r".+sshd\[\d+\]:\s+"
    r"(?P<event>Accepted (?:password|publickey))"
    r"\s+for\s+(?P<user>\S+)"
    r"\s+from\s+(?P<ip>[\d.]+)"
    r"\s+port\s+(?P<port>\d+)",
    re.IGNORECASE
)

# Apache / Nginx — access.log (formato Combined Log Format)
# Ejemplo: 45.33.32.156 - - [12/Mar/2026:08:01:10 +0000] "GET /admin HTTP/1.1" 404 128
_HTTP_ACCESS = re.compile(
    r"(?P<ip>[\d.]+)"                                       # IP origen
    r'\s+-\s+-\s+\[(?P<timestamp>[^\]]+)\]'                # timestamp
    r'\s+"(?P<method>\w+)\s+(?P<path>\S+)\s+HTTP/[\d.]+"' # método + ruta
    r'\s+(?P<status>\d{3})'                                 # código HTTP
    r'\s+(?P<size>\d+)'                                     # bytes
)


def parse_ssh(filepath: str) -> list[dict]:
    """
    Parsea un archivo auth.log y extrae todos los eventos SSH.
    Devuelve lista de dicts con: type, ip, user, port, timestamp
    """
    entries = []
    path = Path(filepath)

    if not path.exists():
        raise FileNotFoundError(f"No se encontró: {filepath}")

    with open(path, encoding="utf-8", errors="replace") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue

            # Intentar match de fallo primero
            m = _SSH_FAIL.search(line)
            if m:
                entries.append({
                    "type":      "ssh_fail",
                    "ip":        m.group("ip"),
                    "user":      m.group("user"),
                    "port":      int(m.group("port")),
                    "event":     m.group("event"),
                    "timestamp": f"{m.group('month')} {m.group('day')} {m.group('time')}",
                    "raw":       line,
                    "lineno":    lineno,
                })
                continue

            # Intentar match de éxito
            m = _SSH_SUCCESS.search(line)
            if m:
                entries.append({
                    "type":      "ssh_success",
                    "ip":        m.group("ip"),
                    "user":      m.group("user"),
                    "port":      int(m.group("port")),
                    "event":     m.group("event"),
                    "timestamp": f"{m.group('month')} {m.group('day')} {m.group('time')}",
                    "raw":       line,
                    "lineno":    lineno,
                })

    return entries


def parse_http(filepath: str) -> list[dict]:
    """
    Parsea un archivo access.log en formato Combined Log Format.
    Devuelve lista de dicts con: ip, method, path, status, size, timestamp
    """
    entries = []
    path = Path(filepath)

    if not path.exists():
        raise FileNotFoundError(f"No se encontró: {filepath}")

    with open(path, encoding="utf-8", errors="replace") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue

            m = _HTTP_ACCESS.search(line)
            if m:
                entries.append({
                    "type":      "http",
                    "ip":        m.group("ip"),
                    "method":    m.group("method"),
                    "path":      m.group("path"),
                    "status":    int(m.group("status")),
                    "size":      int(m.group("size")),
                    "timestamp": m.group("timestamp"),
                    "raw":       line,
                    "lineno":    lineno,
                })

    return entries


def parse_auto(filepath: str) -> list[dict]:
    """
    Detecta automáticamente el tipo de log por su contenido
    y llama al parser correcto. Útil para la CLI.
    """
    path = Path(filepath)
    if not path.exists():
        raise FileNotFoundError(f"No se encontró: {filepath}")

    # Leer primeras líneas para detectar formato
    with open(path, encoding="utf-8", errors="replace") as f:
        sample = f.read(2048)

    if _HTTP_ACCESS.search(sample):
        return parse_http(filepath)
    elif _SSH_FAIL.search(sample) or _SSH_SUCCESS.search(sample):
        return parse_ssh(filepath)
    else:
        raise ValueError(
            f"Formato de log no reconocido en: {filepath}\n"
            "Formatos soportados: auth.log (SSH), access.log (HTTP)"
        )
