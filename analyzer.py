import argparse
import json
from datetime import datetime
from pathlib import Path

from parser   import parse_auto
from detector import run_all

RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
GREEN  = "\033[92m"
GRAY   = "\033[90m"
RESET  = "\033[0m"

SEVERITY_COLOR = {
    "HIGH":   RED,
    "MEDIUM": YELLOW,
    "LOW":    CYAN,
}

SEVERITY_ICON = {
    "HIGH":   "[!]",
    "MEDIUM": "[~]",
    "LOW":    "[i]",
}


def print_alert(alert: dict):
    color = SEVERITY_COLOR.get(alert["severity"], RESET)
    icon  = SEVERITY_ICON.get(alert["severity"], "[?]")
    print(f"\n  {color}{icon} {alert['severity']:6s}{RESET}  {alert['description']}")
    if alert.get("first_seen"):
        print(f"  {GRAY}       Primera vez: {alert['first_seen']}{RESET}")
    if alert.get("last_seen") and alert["last_seen"] != alert["first_seen"]:
        print(f"  {GRAY}       Última vez:   {alert['last_seen']}{RESET}")
    if alert.get("paths"):
        paths_str = "  ".join(alert["paths"][:5])
        more = f" (+{len(alert['paths'])-5} más)" if len(alert["paths"]) > 5 else ""
        print(f"  {GRAY}       Rutas: {paths_str}{more}{RESET}")


def save_json(filepath: str, alerts: list[dict], meta: dict):
    report = {
        "metadata": {
            **meta,
            "generated_at": datetime.now().isoformat(),
            "total_alerts": len(alerts),
            "by_severity": {
                "HIGH":   sum(1 for a in alerts if a["severity"] == "HIGH"),
                "MEDIUM": sum(1 for a in alerts if a["severity"] == "MEDIUM"),
                "LOW":    sum(1 for a in alerts if a["severity"] == "LOW"),
            }
        },
        "alerts": alerts
    }
    Path(filepath).write_text(json.dumps(report, indent=2))
    print(f"\n[*] JSON guardado → {Path(filepath).resolve()}")


def save_html(filepath: str, alerts: list[dict], meta: dict):
    def badge(severity):
        colors = {"HIGH": "#fee2e2:#991b1b", "MEDIUM": "#fef9c3:#854d0e", "LOW": "#dbeafe:#1e40af"}
        bg, fg = colors.get(severity, "#f3f4f6:#374151").split(":")
        return f'<span style="background:{bg};color:{fg};padding:2px 10px;border-radius:20px;font-size:0.75rem;font-weight:600">{severity}</span>'

    rows = ""
    for a in alerts:
        paths_html = ""
        if a.get("paths"):
            paths_html = "<br><small style='color:#888;font-family:monospace'>" + "  ".join(a["paths"][:5]) + "</small>"
        rows += f"""<tr>
          <td>{badge(a['severity'])}</td>
          <td style="font-family:monospace;font-size:0.85rem">{a['ip']}</td>
          <td>{a['type'].replace('_',' ')}</td>
          <td>{a['description']}{paths_html}</td>
          <td style="color:#888;font-size:0.8rem">{a.get('first_seen','—')}</td>
        </tr>"""

    high   = sum(1 for a in alerts if a["severity"] == "HIGH")
    medium = sum(1 for a in alerts if a["severity"] == "MEDIUM")
    low    = sum(1 for a in alerts if a["severity"] == "LOW")

    html = f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <title>Log Analysis Report</title>
  <style>
    *{{box-sizing:border-box;margin:0;padding:0}}
    body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#f5f5f5;padding:2rem;color:#222}}
    .container{{max-width:960px;margin:0 auto}}
    header{{background:#1a1a2e;color:#eee;padding:1.5rem 2rem;border-radius:10px 10px 0 0}}
    header h1{{font-size:1.4rem;font-weight:600}}
    header p{{font-size:0.85rem;color:#aaa;margin-top:4px}}
    .stats{{display:grid;grid-template-columns:repeat(4,1fr);gap:1px;background:#ddd}}
    .stat{{background:#fff;padding:1rem;text-align:center}}
    .stat .n{{font-size:2rem;font-weight:700}}
    .stat .l{{font-size:0.75rem;color:#666;text-transform:uppercase;letter-spacing:.05em}}
    .card{{background:#fff;border-radius:0 0 10px 10px;padding:1.5rem 2rem;border:1px solid #e5e5e5;border-top:none}}
    .filter-bar{{display:flex;gap:12px;margin-bottom:1rem;align-items:center}}
    .filter-bar input{{border:1px solid #ddd;border-radius:6px;padding:6px 12px;font-size:0.9rem;width:220px}}
    table{{width:100%;border-collapse:collapse;font-size:0.9rem}}
    th{{text-align:left;padding:10px 12px;background:#f9f9f9;border-bottom:2px solid #e5e5e5;font-size:0.78rem;text-transform:uppercase;letter-spacing:.05em;color:#555}}
    td{{padding:10px 12px;border-bottom:1px solid #f0f0f0;vertical-align:top}}
    tr:hover td{{background:#fafffe}}
    footer{{margin-top:1.5rem;text-align:center;font-size:0.8rem;color:#aaa}}
  </style>
</head>
<body>
<div class="container">
  <header>
    <h1>Log Analysis Report</h1>
    <p>Archivo: <strong>{meta.get('file','—')}</strong> &nbsp;·&nbsp; {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
  </header>
  <div class="stats">
    <div class="stat"><div class="n" style="color:#6b7280">{len(alerts)}</div><div class="l">Total alertas</div></div>
    <div class="stat"><div class="n" style="color:#991b1b">{high}</div><div class="l">High</div></div>
    <div class="stat"><div class="n" style="color:#854d0e">{medium}</div><div class="l">Medium</div></div>
    <div class="stat"><div class="n" style="color:#1e40af">{low}</div><div class="l">Low</div></div>
  </div>
  <div class="card">
    <div class="filter-bar">
      <input type="text" id="search" placeholder="Filtrar por IP, tipo, severidad..." oninput="filterTable()">
    </div>
    <table>
      <thead><tr><th>Severidad</th><th>IP</th><th>Tipo</th><th>Descripción</th><th>Primera vez</th></tr></thead>
      <tbody id="tbody">{rows if rows else '<tr><td colspan="5" style="text-align:center;color:#888">No se encontraron alertas</td></tr>'}</tbody>
    </table>
  </div>
  <footer>Generado con log_analyzer.py · Uso ético y legal únicamente</footer>
</div>
<script>
function filterTable(){{
  const q=document.getElementById('search').value.toLowerCase();
  document.querySelectorAll('#tbody tr').forEach(r=>{{
    r.style.display=r.innerText.toLowerCase().includes(q)?'':'none';
  }});
}}
</script>
</body></html>"""

    Path(filepath).write_text(html, encoding="utf-8")
    print(f"[*] HTML guardado → {Path(filepath).resolve()}")


def main():
    parser = argparse.ArgumentParser(
        description="Log Analyzer — Detección de amenazas en archivos de log"
    )
    parser.add_argument("logfile",         help="Archivo de log a analizar (auth.log, access.log)")
    parser.add_argument("-o", "--output",  help="Nombre base del reporte (genera .json y .html)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Mostrar entradas parseadas")
    args = parser.parse_args()

    print(f"\n{CYAN}[*] Analizando: {args.logfile}{RESET}")

    try:
        entries = parse_auto(args.logfile)
    except (FileNotFoundError, ValueError) as e:
        print(f"{RED}[ERROR]{RESET} {e}")
        return

    print(f"[*] Entradas parseadas: {GREEN}{len(entries)}{RESET}")

    if args.verbose:
        for e in entries[:5]:
            print(f"  {GRAY}{e}{RESET}")
        if len(entries) > 5:
            print(f"  {GRAY}... y {len(entries)-5} más{RESET}")

    alerts = run_all(entries)

    print(f"\n{'─'*55}")
    print(f"  Alertas encontradas: {RED}{sum(1 for a in alerts if a['severity']=='HIGH')} HIGH{RESET}  "
          f"{YELLOW}{sum(1 for a in alerts if a['severity']=='MEDIUM')} MEDIUM{RESET}  "
          f"{CYAN}{sum(1 for a in alerts if a['severity']=='LOW')} LOW{RESET}")
    print(f"{'─'*55}")

    for alert in alerts:
        print_alert(alert)

    if not alerts:
        print(f"\n  {GREEN}[OK]{RESET}  No se detectaron amenazas en el archivo.")

    if args.output:
        meta = {"file": args.logfile, "entries_parsed": len(entries)}
        base = args.output.rsplit(".", 1)[0] if "." in args.output else args.output
        save_json(base + ".json", alerts, meta)
        save_html(base + ".html", alerts, meta)


if __name__ == "__main__":
    main()
