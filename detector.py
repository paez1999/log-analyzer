from collections import defaultdict

# ── Umbrales de detección (tuneable) ─────────────────────────────────────────
BRUTE_FORCE_THRESHOLD  = 5    # fallos SSH desde misma IP en el mismo archivo
HTTP_SCAN_THRESHOLD    = 5    # peticiones a rutas distintas con 404 desde misma IP
HIGH_FREQ_THRESHOLD    = 10   # más de N requests HTTP desde misma IP

# Rutas que no deberían existir en un servidor legítimo —
# cualquier acceso es señal de reconocimiento o exploit attempt
SUSPICIOUS_PATHS = {
    "/.env", "/.git/config", "/etc/passwd", "/etc/shadow",
    "/wp-admin", "/wp-login.php", "/phpmyadmin", "/admin",
    "/config.php", "/xmlrpc.php", "/.htaccess", "/shell.php",
    "/cmd.php", "/backdoor.php", "/.DS_Store",
}


def detect_brute_force(entries: list[dict]) -> list[dict]:
    """
    Detecta ataques de fuerza bruta SSH.
    Criterio: misma IP con >= BRUTE_FORCE_THRESHOLD fallos de autenticación.
    """
    alerts = []
    # Contamos fallos por IP
    fails_by_ip = defaultdict(list)

    for e in entries:
        if e["type"] == "ssh_fail":
            fails_by_ip[e["ip"]].append(e)

    for ip, fails in fails_by_ip.items():
        if len(fails) >= BRUTE_FORCE_THRESHOLD:
            # Usuarios que intentó atacar
            users_tried = list({f["user"] for f in fails})
            alerts.append({
                "type":        "brute_force_ssh",
                "severity":    "HIGH",
                "ip":          ip,
                "count":       len(fails),
                "users_tried": users_tried,
                "first_seen":  fails[0]["timestamp"],
                "last_seen":   fails[-1]["timestamp"],
                "description": (
                    f"Posible fuerza bruta SSH desde {ip}: "
                    f"{len(fails)} intentos fallidos "
                    f"contra usuarios: {', '.join(users_tried)}"
                ),
            })

    return alerts


def detect_http_scan(entries: list[dict]) -> list[dict]:
    """
    Detecta reconocimiento web (scanning).
    Criterio: misma IP accediendo a >= HTTP_SCAN_THRESHOLD rutas distintas
    que devolvieron 404, o acceso a cualquier ruta sospechosa conocida.
    """
    alerts = []
    notfound_by_ip  = defaultdict(set)   # IP → set de rutas con 404
    suspicious_hits = defaultdict(list)  # IP → eventos en rutas sospechosas

    for e in entries:
        if e["type"] != "http":
            continue

        path = e["path"].split("?")[0]   # ignorar query string

        # Acumular 404s por IP
        if e["status"] == 404:
            notfound_by_ip[e["ip"]].add(path)

        # Detectar acceso a rutas peligrosas conocidas
        if path in SUSPICIOUS_PATHS or any(path.startswith(s) for s in SUSPICIOUS_PATHS):
            suspicious_hits[e["ip"]].append(e)

    # Alertar por volumen de 404s (reconocimiento de estructura)
    for ip, paths in notfound_by_ip.items():
        if len(paths) >= HTTP_SCAN_THRESHOLD:
            alerts.append({
                "type":        "http_scan",
                "severity":    "MEDIUM",
                "ip":          ip,
                "count":       len(paths),
                "paths":       list(paths),
                "first_seen":  None,
                "last_seen":   None,
                "description": (
                    f"Posible escaneo web desde {ip}: "
                    f"{len(paths)} rutas distintas con 404"
                ),
            })

    # Alertar por rutas sospechosas específicas
    for ip, events in suspicious_hits.items():
        paths_hit = list({e["path"] for e in events})
        alerts.append({
            "type":        "suspicious_path",
            "severity":    "HIGH",
            "ip":          ip,
            "count":       len(events),
            "paths":       paths_hit,
            "first_seen":  events[0]["timestamp"],
            "last_seen":   events[-1]["timestamp"],
            "description": (
                f"Acceso a rutas sensibles desde {ip}: "
                f"{', '.join(paths_hit)}"
            ),
        })

    return alerts


def detect_high_frequency(entries: list[dict]) -> list[dict]:
    """
    Detecta IPs con actividad anormalmente alta (posible bot o DoS).
    Criterio: más de HIGH_FREQ_THRESHOLD requests HTTP desde misma IP.
    """
    alerts = []
    requests_by_ip = defaultdict(list)

    for e in entries:
        if e["type"] == "http":
            requests_by_ip[e["ip"]].append(e)

    for ip, reqs in requests_by_ip.items():
        if len(reqs) >= HIGH_FREQ_THRESHOLD:
            alerts.append({
                "type":        "high_frequency",
                "severity":    "LOW",
                "ip":          ip,
                "count":       len(reqs),
                "paths":       [],
                "first_seen":  reqs[0]["timestamp"],
                "last_seen":   reqs[-1]["timestamp"],
                "description": (
                    f"Alta frecuencia de requests desde {ip}: "
                    f"{len(reqs)} peticiones"
                ),
            })

    return alerts


def run_all(entries: list[dict]) -> list[dict]:
    """
    Ejecuta todos los detectores y devuelve las alertas ordenadas por severidad.
    """
    severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    alerts = []

    alerts += detect_brute_force(entries)
    alerts += detect_http_scan(entries)
    alerts += detect_high_frequency(entries)

    # Ordenar: HIGH primero
    alerts.sort(key=lambda a: severity_order.get(a["severity"], 9))
    return alerts
