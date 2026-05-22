#!/usr/bin/env python3
# =============================================================================
# 04_analyze.py — Análisis de capturas de red PS5 / eFootball
# =============================================================================
# Uso:
#   python 04_analyze.py identificar --pcap <archivo.pcapng> --ps5ip <IP>
#       → Muestra top flujos UDP, geolocaliza IPs, ayuda a encontrar Konami
#
#   python 04_analyze.py analizar --pcap <dir o archivo> --ps5ip <IP> \
#                                  --konami <IP1,IP2> [--freezes HH:MM:SS,...]
#       → Análisis completo: gaps, jitter, timeline, gráficos
#
# Requisitos: pip install -r requirements.txt
# tshark debe estar instalado y en el PATH (viene con Wireshark)
# =============================================================================

import subprocess
import sys
import os
import json
import csv
import argparse
import statistics
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict

# Verificar pandas/matplotlib (se instalan con requirements.txt)
try:
    import pandas as pd
    import matplotlib
    matplotlib.use("Agg")  # sin GUI, para generar PNGs
    import matplotlib.pyplot as plt
    import matplotlib.dates as mdates
    MATPLOTLIB_OK = True
except ImportError:
    MATPLOTLIB_OK = False
    print("[AVISO] matplotlib/pandas no disponible. Los gráficos no se generarán.")
    print("        Ejecutá: pip install -r requirements.txt\n")

# =============================================================================
# CONSTANTES Y CONFIGURACIÓN
# =============================================================================

# IPs conocidas de PSN / Sony — para excluirlas del análisis de juego
# (Actualizá si encontrás más en tus capturas)
REDES_PSN = [
    "103.2.", "103.252.", "104.148.", "104.149.", "104.150.",
    "104.152.", "104.154.", "104.156.", "104.192.",
    "37.244.", "37.245.",   # Sony Europe
    "198.71.", "198.72.",   # PSN CDN
    "57.82.", "57.83.",     # Sony
]

# Umbral de gap para considerarlo anomalía (milisegundos)
# eFootball sincroniza ~30 fps → paquete cada ~33 ms
# Un gap > 500ms es claramente una interrupción
UMBRAL_GAP_MS = 500

# Ventana de análisis alrededor de un freeze (segundos por lado)
VENTANA_FREEZE_S = 120

# Límite de peticiones a ipinfo.io por sesión (gratis: 50.000/mes)
MAX_GEOLOCATE = 30

# =============================================================================
# FUNCIÓN: Verificar que tshark está disponible
# =============================================================================
def verificar_tshark():
    """Retorna el path a tshark o termina con error."""
    paths = ["tshark"]
    if sys.platform == "win32":
        paths += [
            r"C:\Program Files\Wireshark\tshark.exe",
            r"C:\Program Files (x86)\Wireshark\tshark.exe",
        ]
    for p in paths:
        try:
            result = subprocess.run([p, "--version"], capture_output=True, text=True, timeout=5)
            if result.returncode == 0:
                return p
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
    print("ERROR: tshark no encontrado.")
    print("  Instalá Wireshark desde: https://www.wireshark.org/download.html")
    sys.exit(1)


# =============================================================================
# FUNCIÓN: Obtener lista de archivos pcap del argumento
# =============================================================================
def obtener_pcaps(ruta):
    """
    Acepta un archivo .pcapng, un directorio, o un patrón glob.
    Retorna lista de paths ordenada cronológicamente.
    """
    p = Path(ruta)
    if p.is_file():
        return [p]
    elif p.is_dir():
        archivos = sorted(p.glob("*.pcapng")) + sorted(p.glob("*.pcap"))
        if not archivos:
            print(f"ERROR: No se encontraron archivos .pcapng en: {ruta}")
            sys.exit(1)
        return sorted(archivos)
    else:
        # Intentar como glob
        from glob import glob
        archivos = sorted(glob(str(ruta)))
        if not archivos:
            print(f"ERROR: No se encontró: {ruta}")
            sys.exit(1)
        return [Path(a) for a in archivos]


# =============================================================================
# FUNCIÓN: Extraer tráfico UDP via tshark → lista de dicts
# =============================================================================
def extraer_udp(tshark, pcap_files, ps5_ip, verbose=True):
    """
    Ejecuta tshark para extraer paquetes UDP con timestamp, IPs, puertos y tamaño.
    Retorna lista de dicts ordenada por timestamp.
    """
    todos = []
    total_archivos = len(pcap_files)

    for i, pcap in enumerate(pcap_files):
        if verbose:
            print(f"  Procesando {pcap.name} ({i+1}/{total_archivos})...", end="", flush=True)

        cmd = [
            tshark,
            "-r", str(pcap),
            "-Y", f"udp and ip.addr == {ps5_ip}",
            "-T", "fields",
            "-e", "frame.time_epoch",   # timestamp Unix (float, alta precisión)
            "-e", "ip.src",
            "-e", "ip.dst",
            "-e", "udp.srcport",
            "-e", "udp.dstport",
            "-e", "frame.len",
            "-E", "separator=,",
            "-E", "quote=d",
            "-E", "header=n",
        ]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        except subprocess.TimeoutExpired:
            print(" [TIMEOUT - saltando]")
            continue

        paquetes_archivo = 0
        for line in result.stdout.strip().split("\n"):
            if not line.strip():
                continue
            # Quitar comillas del CSV
            partes = [p.strip('"') for p in line.split(",")]
            if len(partes) < 6:
                continue
            try:
                ts, src, dst, sport, dport, length = partes[:6]
                todos.append({
                    "ts": float(ts),
                    "src": src,
                    "dst": dst,
                    "sport": int(sport) if sport else 0,
                    "dport": int(dport) if dport else 0,
                    "len": int(length) if length else 0,
                })
                paquetes_archivo += 1
            except (ValueError, IndexError):
                continue

        if verbose:
            print(f" {paquetes_archivo} paquetes UDP")

    # Ordenar por timestamp
    todos.sort(key=lambda x: x["ts"])
    return todos


# =============================================================================
# FUNCIÓN: Agrupar por flujo (IP src, IP dst, puerto dst)
# =============================================================================
def agrupar_flujos(paquetes, ps5_ip):
    """
    Agrupa paquetes por flujo unidireccional.
    Separa: PS5→server y server→PS5.
    Retorna dict: {(dst_ip, dport): {"ps5_a_server": [...], "server_a_ps5": [...]}}
    """
    flujos = defaultdict(lambda: {"ps5_a_server": [], "server_a_ps5": []})

    for p in paquetes:
        if p["src"] == ps5_ip:
            # PS5 enviando al servidor
            clave = (p["dst"], p["dport"])
            flujos[clave]["ps5_a_server"].append(p)
        elif p["dst"] == ps5_ip:
            # Servidor enviando a PS5
            clave = (p["src"], p["sport"])
            flujos[clave]["server_a_ps5"].append(p)

    return flujos


# =============================================================================
# FUNCIÓN: Calcular estadísticas de un flujo (lista de paquetes)
# =============================================================================
def calcular_stats(paquetes):
    """
    Dado un listado de paquetes ordenados por timestamp,
    calcula estadísticas de inter-arrival time (IAT) y gaps.
    """
    if len(paquetes) < 2:
        return None

    timestamps = [p["ts"] for p in paquetes]
    iats_ms = [(timestamps[i+1] - timestamps[i]) * 1000 for i in range(len(timestamps)-1)]

    if not iats_ms:
        return None

    gaps = [iat for iat in iats_ms if iat > UMBRAL_GAP_MS]

    return {
        "n_paquetes":     len(paquetes),
        "duracion_s":     timestamps[-1] - timestamps[0],
        "bytes_total":    sum(p["len"] for p in paquetes),
        "iat_media_ms":   statistics.mean(iats_ms),
        "iat_mediana_ms": statistics.median(iats_ms),
        "iat_std_ms":     statistics.stdev(iats_ms) if len(iats_ms) > 1 else 0,
        "iat_max_ms":     max(iats_ms),
        "iat_min_ms":     min(iats_ms),
        "iats_ms":        iats_ms,
        "timestamps":     timestamps,
        "n_gaps":         len(gaps),
        "gaps_ms":        gaps,
        "gap_total_ms":   sum(gaps),
    }


# =============================================================================
# FUNCIÓN: Geolocalizar IP via ipinfo.io
# =============================================================================
_geo_cache = {}  # caché para no repetir consultas

def geolocate(ip, timeout=5):
    """
    Consulta ipinfo.io para obtener información de la IP.
    Retorna dict con: country, city, org, etc.
    Usa caché en memoria para no repetir queries.
    """
    if ip in _geo_cache:
        return _geo_cache[ip]

    try:
        url = f"https://ipinfo.io/{ip}/json"
        req = urllib.request.Request(url, headers={"User-Agent": "PS5-NetDiag/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode())
            result = {
                "ip":      data.get("ip", ip),
                "country": data.get("country", "?"),
                "region":  data.get("region", "?"),
                "city":    data.get("city", "?"),
                "org":     data.get("org", "?"),
                "hostname": data.get("hostname", ""),
            }
            _geo_cache[ip] = result
            return result
    except Exception:
        result = {"ip": ip, "country": "?", "region": "?", "city": "?", "org": "?", "hostname": ""}
        _geo_cache[ip] = result
        return result


# =============================================================================
# FUNCIÓN: Detectar si una IP es de PSN/Sony
# =============================================================================
def es_psn(ip):
    return any(ip.startswith(red) for red in REDES_PSN)


# =============================================================================
# COMANDO: identificar — encontrar servidores Konami
# =============================================================================
def cmd_identificar(args):
    """
    Analiza una captura corta para identificar las IPs de los servidores de juego.
    Muestra ranking de flujos UDP por volumen, geolocalizados.
    """
    tshark = verificar_tshark()
    pcaps  = obtener_pcaps(args.pcap)

    print(f"\n{'='*60}")
    print(f"  IDENTIFICACIÓN DE SERVIDORES KONAMI / eFootball")
    print(f"{'='*60}")
    print(f"  PS5 IP  : {args.ps5ip}")
    print(f"  Archivos: {len(pcaps)}")
    print()

    print("Extrayendo tráfico UDP...")
    paquetes = extraer_udp(tshark, pcaps, args.ps5ip)

    if not paquetes:
        print("ERROR: No se encontraron paquetes UDP de la PS5.")
        print("  Verificá que la IP de la PS5 es correcta y que capturaste durante una partida.")
        return

    print(f"\nTotal paquetes UDP: {len(paquetes):,}")
    flujos = agrupar_flujos(paquetes, args.ps5ip)

    # Construir resumen por IP destino
    resumen = defaultdict(lambda: {"pkts_out": 0, "pkts_in": 0, "bytes_out": 0, "bytes_in": 0, "puertos": set()})

    for (ip, puerto), datos in flujos.items():
        r = resumen[ip]
        r["pkts_out"]  += len(datos["ps5_a_server"])
        r["pkts_in"]   += len(datos["server_a_ps5"])
        r["bytes_out"] += sum(p["len"] for p in datos["ps5_a_server"])
        r["bytes_in"]  += sum(p["len"] for p in datos["server_a_ps5"])
        r["puertos"].add(puerto)

    # Ordenar por volumen total (packets in + out)
    ordenado = sorted(resumen.items(), key=lambda x: x[1]["pkts_in"] + x[1]["pkts_out"], reverse=True)

    print(f"\nTop {min(args.top, len(ordenado))} destinos UDP (ordenados por volumen):\n")

    geo_count = 0
    filas = []

    for rank, (ip, r) in enumerate(ordenado[:args.top], 1):
        puertos_str = ",".join(str(p) for p in sorted(r["puertos"])[:3])
        mb_total = (r["bytes_in"] + r["bytes_out"]) / (1024 * 1024)
        pkts_total = r["pkts_in"] + r["pkts_out"]
        es_sony = es_psn(ip)

        # Geolocalizar
        geo = {}
        if geo_count < MAX_GEOLOCATE:
            print(f"  [{rank:2}] Geolocalizando {ip}...", end="", flush=True)
            geo = geolocate(ip)
            geo_count += 1
            print(f" {geo['country']} / {geo['city']}")
        else:
            print(f"  [{rank:2}] {ip} (límite de geolocalización alcanzado)")

        pais    = geo.get("country", "?")
        ciudad  = geo.get("city", "?")
        org     = geo.get("org", "?")[:30]
        tag_psn = " [PSN/Sony]" if es_sony else ""

        filas.append({
            "rank":      rank,
            "ip":        ip,
            "puertos":   puertos_str,
            "pkts_in":   r["pkts_in"],
            "pkts_out":  r["pkts_out"],
            "pkts_total": pkts_total,
            "mb_total":  round(mb_total, 2),
            "pais":      pais,
            "ciudad":    ciudad,
            "org":       org,
            "tag":       tag_psn,
        })

    # Tabla de resultados
    print(f"\n{'─'*100}")
    print(f"  {'Rank':>4}  {'IP':<17} {'Puertos':<14} {'Pkts ↑':>8} {'Pkts ↓':>8} {'MB':>6}  {'País':>5}  {'Ciudad':<15} {'Organización'}")
    print(f"{'─'*100}")

    for f in filas:
        marker = "**" if not f["tag"] and f["mb_total"] > 0.5 else "  "
        print(f"  {marker}{f['rank']:>2}  {f['ip']:<17} {f['puertos']:<14} {f['pkts_out']:>8,} {f['pkts_in']:>8,} {f['mb_total']:>6.1f}  {f['pais']:>5}  {f['ciudad']:<15} {f['org']}{f['tag']}")

    print(f"{'─'*100}")
    print()
    print("  ** = Probable tráfico de juego (alto volumen, no PSN)")
    print()
    print("Interpretación:")
    print("  - Las IPs con mayor volumen y puertos UDP específicos (30001-30010)")
    print("    son probablemente los servidores de eFootball.")
    print("  - Las IPs [PSN/Sony] son infraestructura de PlayStation Network,")
    print("    no del juego en sí (actualizaciones, auth, etc.).")
    print()

    # Sugerir IPs para el análisis
    candidatas = [f["ip"] for f in filas if not f["tag"] and f["mb_total"] > 0.3]
    if candidatas:
        print("IPs candidatas para --konami en el análisis:")
        print("  " + ",".join(candidatas[:5]))
        print()
        print("Próximo paso:")
        print(f"  python 04_analyze.py analizar \\")
        print(f"    --pcap \"{args.pcap}\" \\")
        print(f"    --ps5ip {args.ps5ip} \\")
        print(f"    --konami \"{','.join(candidatas[:3])}\"")

    # Guardar CSV
    if args.salida:
        Path(args.salida).mkdir(parents=True, exist_ok=True)
        csv_out = Path(args.salida) / "konami_ips.csv"
        with open(csv_out, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(filas[0].keys()))
            writer.writeheader()
            writer.writerows(filas)
        print(f"CSV guardado en: {csv_out}")


# =============================================================================
# COMANDO: analizar — análisis completo de gaps, jitter y freezes
# =============================================================================
def cmd_analizar(args):
    """
    Análisis completo del tráfico PS5 ↔ servidores Konami.
    Calcula jitter, gaps, línea de tiempo de anomalías.
    Genera gráficos y CSV de resultados.
    """
    tshark = verificar_tshark()
    pcaps  = obtener_pcaps(args.pcap)
    konami_ips = [ip.strip() for ip in args.konami.split(",")]

    # Parsear timestamps de freezes
    freezes = []
    if args.freezes:
        fecha_hoy = datetime.today().strftime("%Y-%m-%d")
        for ts_str in args.freezes.split(","):
            ts_str = ts_str.strip()
            try:
                # Intentar parsear HH:MM:SS
                dt = datetime.strptime(f"{fecha_hoy} {ts_str}", "%Y-%m-%d %H:%M:%S")
                freezes.append(dt.timestamp())
            except ValueError:
                print(f"[AVISO] No pude parsear timestamp: '{ts_str}' — se omite.")

    # Directorio de salida
    salida_dir = Path(args.salida) if args.salida else Path("resultados")
    salida_dir.mkdir(parents=True, exist_ok=True)

    print(f"\n{'='*60}")
    print(f"  ANÁLISIS DE TRÁFICO PS5 / eFootball")
    print(f"{'='*60}")
    print(f"  PS5 IP      : {args.ps5ip}")
    print(f"  Archivos    : {len(pcaps)}")
    print(f"  IPs Konami  : {', '.join(konami_ips)}")
    if freezes:
        print(f"  Freezes     : {len(freezes)} evento(s)")
    print(f"  Salida      : {salida_dir}")
    print(f"  Umbral gap  : {UMBRAL_GAP_MS} ms")
    print()

    print("Extrayendo tráfico UDP (puede tardar varios minutos para capturas grandes)...")
    paquetes = extraer_udp(tshark, pcaps, args.ps5ip)

    if not paquetes:
        print("ERROR: No se encontraron paquetes UDP de la PS5.")
        return

    print(f"\nTotal paquetes UDP: {len(paquetes):,}")

    # Filtrar solo tráfico hacia/desde IPs de Konami
    paquetes_konami = [
        p for p in paquetes
        if p["src"] in konami_ips or p["dst"] in konami_ips
    ]

    print(f"Paquetes hacia/desde Konami: {len(paquetes_konami):,}")

    if not paquetes_konami:
        print("\nERROR: No se encontraron paquetes para las IPs de Konami especificadas.")
        print("  Verificá las IPs con: python 04_analyze.py identificar ...")
        return

    flujos = agrupar_flujos(paquetes_konami, args.ps5ip)

    # ─────────────────────────────────────────────────────────────
    # ANÁLISIS POR FLUJO
    # ─────────────────────────────────────────────────────────────
    todos_eventos = []
    resumen_flujos = []

    for (ip, puerto), datos in flujos.items():
        for direccion in ["ps5_a_server", "server_a_ps5"]:
            pkts = datos[direccion]
            if len(pkts) < 10:
                continue

            stats = calcular_stats(pkts)
            if not stats:
                continue

            dir_label = "PS5→Server" if direccion == "ps5_a_server" else "Server→PS5"
            nombre_flujo = f"{ip}:{puerto} ({dir_label})"

            resumen_flujos.append({
                "flujo":           nombre_flujo,
                "ip":              ip,
                "puerto":          puerto,
                "direccion":       dir_label,
                "n_paquetes":      stats["n_paquetes"],
                "duracion_min":    round(stats["duracion_s"] / 60, 1),
                "iat_media_ms":    round(stats["iat_media_ms"], 1),
                "iat_std_ms":      round(stats["iat_std_ms"], 1),
                "iat_max_ms":      round(stats["iat_max_ms"], 0),
                "n_gaps":          stats["n_gaps"],
                "gap_total_s":     round(stats["gap_total_ms"] / 1000, 1),
                "gap_peor_ms":     round(max(stats["gaps_ms"]) if stats["gaps_ms"] else 0, 0),
                "mb_total":        round(stats["bytes_total"] / (1024*1024), 2),
            })

            # Registrar eventos de gap para la línea de tiempo
            ts_list = stats["timestamps"]
            iats    = stats["iats_ms"]
            for i, iat in enumerate(iats):
                if iat > UMBRAL_GAP_MS:
                    ts_gap = ts_list[i]  # inicio del gap
                    todos_eventos.append({
                        "timestamp":      datetime.fromtimestamp(ts_gap).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                        "timestamp_unix": ts_gap,
                        "tipo":           "GAP",
                        "flujo":          nombre_flujo,
                        "ip":             ip,
                        "puerto":         puerto,
                        "direccion":      dir_label,
                        "duracion_ms":    round(iat, 0),
                        "severidad":      "ALTO" if iat > 1000 else ("MEDIO" if iat > 500 else "BAJO"),
                    })

            # Detectar burst post-gap (recuperación del juego)
            for i, iat in enumerate(iats):
                if iat > UMBRAL_GAP_MS and i + 1 < len(iats):
                    # Paquetes después del gap
                    ts_burst = ts_list[i + 1]
                    # Contar paquetes en los próximos 500ms
                    pkts_burst = sum(
                        1 for j in range(i + 1, min(i + 50, len(ts_list)))
                        if ts_list[j] - ts_burst < 0.5
                    )
                    if pkts_burst > 5:
                        todos_eventos.append({
                            "timestamp":      datetime.fromtimestamp(ts_burst).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
                            "timestamp_unix": ts_burst,
                            "tipo":           "BURST_POST_GAP",
                            "flujo":          nombre_flujo,
                            "ip":             ip,
                            "puerto":         puerto,
                            "direccion":      dir_label,
                            "duracion_ms":    0,
                            "severidad":      "INFO",
                            "extra":          f"burst de {pkts_burst} pkts",
                        })

    # Ordenar eventos por timestamp
    todos_eventos.sort(key=lambda x: x["timestamp_unix"])

    # ─────────────────────────────────────────────────────────────
    # IMPRIMIR RESUMEN POR FLUJO
    # ─────────────────────────────────────────────────────────────
    print(f"\n{'─'*90}")
    print(f"  RESUMEN POR FLUJO")
    print(f"{'─'*90}")
    print(f"  {'Flujo':<40} {'Pkts':>7} {'IAT avg':>8} {'Jitter':>8} {'Gaps':>5} {'Gap peor':>9}")
    print(f"{'─'*90}")

    for r in sorted(resumen_flujos, key=lambda x: x["n_paquetes"], reverse=True):
        jitter_color = "ALTO" if r["iat_std_ms"] > 30 else ("MED" if r["iat_std_ms"] > 10 else "OK")
        gaps_color   = "ALTO" if r["n_gaps"] > 5 else ("MED" if r["n_gaps"] > 0 else "OK")
        print(f"  {r['flujo']:<40} {r['n_paquetes']:>7,} {r['iat_media_ms']:>7.1f}ms {r['iat_std_ms']:>7.1f}ms {r['n_gaps']:>5} [{jitter_color}] {r['gap_peor_ms']:>8.0f}ms [{gaps_color}]")

    print()

    # ─────────────────────────────────────────────────────────────
    # IMPRIMIR LÍNEA DE TIEMPO DE EVENTOS
    # ─────────────────────────────────────────────────────────────
    gaps_reales = [e for e in todos_eventos if e["tipo"] == "GAP"]
    print(f"{'─'*90}")
    print(f"  LÍNEA DE TIEMPO — {len(gaps_reales)} gaps detectados")
    print(f"{'─'*90}")

    if not gaps_reales:
        print("  No se detectaron gaps significativos. ✔")
    else:
        print(f"  {'Timestamp':<26} {'Dirección':<13} {'Gap (ms)':>10} {'Severidad'}")
        print(f"  {'─'*70}")
        for e in gaps_reales[:50]:  # máximo 50 en pantalla
            print(f"  {e['timestamp']:<26} {e['direccion']:<13} {e['duracion_ms']:>10,.0f}    {e['severidad']}")
        if len(gaps_reales) > 50:
            print(f"  ... y {len(gaps_reales)-50} eventos más (ver CSV)")

    # ─────────────────────────────────────────────────────────────
    # CRUZAR CON TIMESTAMPS DE FREEZES
    # ─────────────────────────────────────────────────────────────
    if freezes:
        print(f"\n{'─'*90}")
        print(f"  ANÁLISIS DE VENTANAS DE FREEZE")
        print(f"{'─'*90}")

        for freeze_ts in freezes:
            dt_freeze = datetime.fromtimestamp(freeze_ts)
            print(f"\n  Freeze en: {dt_freeze.strftime('%H:%M:%S')}  (±{args.ventana}s)")

            inicio = freeze_ts - args.ventana
            fin    = freeze_ts + args.ventana

            eventos_ventana = [
                e for e in todos_eventos
                if inicio <= e["timestamp_unix"] <= fin
            ]

            if not eventos_ventana:
                print("  No se encontraron anomalías en esta ventana.")
                print("  El problema puede estar en una capa que no capturamos (ej: pérdida en el modem).")
            else:
                for e in eventos_ventana:
                    dt_e = datetime.fromtimestamp(e["timestamp_unix"])
                    delta = (dt_e - dt_freeze).total_seconds()
                    signo = "+" if delta >= 0 else ""
                    print(f"  {signo}{delta:+6.1f}s  [{e['tipo']:<16}] {e['direccion']:<13} {e.get('duracion_ms', 0):>8,.0f} ms  {e['severidad']}")

    # ─────────────────────────────────────────────────────────────
    # DIAGNÓSTICO AUTOMÁTICO
    # ─────────────────────────────────────────────────────────────
    print(f"\n{'─'*90}")
    print(f"  DIAGNÓSTICO AUTOMÁTICO")
    print(f"{'─'*90}\n")

    # Clasificar gaps por dirección
    gaps_s2p = [e for e in gaps_reales if e["direccion"] == "Server→PS5"]
    gaps_p2s = [e for e in gaps_reales if e["direccion"] == "PS5→Server"]

    total_gaps = len(gaps_reales)
    jitter_global = max((r["iat_std_ms"] for r in resumen_flujos), default=0)

    if total_gaps == 0:
        print("  ✔ No se detectaron gaps significativos en el tráfico analizado.")
        print("  El problema puede ser:")
        print("  a) Picos de latencia que no llegan a ser silencio total")
        print("  b) Problemas intermitentes no ocurridos durante esta sesión")
        print("  c) El problema está en el servidor (lag del juego, no de red)")

    elif len(gaps_s2p) > len(gaps_p2s) * 2:
        print("  ⚠  PATRÓN: Problema SERVER → PS5")
        print("  Los gaps son principalmente en el sentido Servidor → tu PS5.")
        print("  La PS5 sigue enviando correctamente, pero no recibe del servidor.")
        print()
        print("  Causas probables:")
        print("  1. Congestionamiento en la ruta del servidor hacia Argentina")
        print("  2. El servidor de Konami está saturado o en región lejana")
        print("  3. Pérdida asimétrica en algún nodo del ISP")
        print()
        print("  Qué hacer:")
        print("  - Verificar si el problema es consistente con una IP específica")
        print("    (si usás la de Tokio y la de Brasil, compará cuál tiene más gaps)")
        print("  - Reportar a Konami con evidencia (IPs + CSV de eventos)")

    elif len(gaps_p2s) > len(gaps_s2p) * 2:
        print("  ⚠  PATRÓN: Problema PS5 → SERVER (o local)")
        print("  Los gaps son principalmente en el sentido PS5 → Servidor.")
        print("  Puede ser un problema en la PS5 o en el tramo local hasta el modem.")
        print()
        print("  Causas probables:")
        print("  1. La PS5 está frenando el envío (problema de CPU/red interna)")
        print("  2. Problema en el cable PS5 → modem")
        print("  3. Congestión local en el modem de Telecentro")

    elif total_gaps > 0:
        print("  ⚠  PATRÓN: Problema BIDIRECCIONAL (ISP o ruta)")
        print("  Los gaps ocurren en ambas direcciones simultáneamente.")
        print("  Esto indica una interrupción en la ruta de red (no en PS5 ni en servidor).")
        print()
        print("  Causas probables:")
        print("  1. Microcuts de Telecentro (interrupciones de 0.5-2s en la fibra)")
        print("  2. Congestión en el nodo de distribución del ISP")
        print("  3. Rerouting momentáneo de BGP que pierde paquetes")
        print()
        print("  Qué hacer:")
        print("  - Documentar horas y correlacionar con el historial de Telecentro")
        print("  - Hacer un traceroute durante el problema para ver dónde se pierde")
        print("  - Reportar a Telecentro con timestamps y evidencia")

    if jitter_global > 30:
        print(f"\n  ⚠  JITTER ALTO: {jitter_global:.1f} ms (normal < 10 ms)")
        print("  Alta variabilidad en tiempos de llegada de paquetes.")
        print("  Aunque no haya gaps completos, esto puede causar el freeze-y-acelera.")

    # ─────────────────────────────────────────────────────────────
    # EXPORTAR CSV
    # ─────────────────────────────────────────────────────────────
    # Eventos
    csv_eventos = salida_dir / "eventos.csv"
    if todos_eventos:
        campos = ["timestamp", "tipo", "flujo", "direccion", "duracion_ms", "severidad"]
        with open(csv_eventos, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=campos, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(todos_eventos)
        print(f"\n  CSV de eventos guardado: {csv_eventos}")

    # Resumen de flujos
    csv_resumen = salida_dir / "resumen_flujos.csv"
    if resumen_flujos:
        with open(csv_resumen, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(resumen_flujos[0].keys()))
            writer.writeheader()
            writer.writerows(resumen_flujos)
        print(f"  CSV de resumen guardado: {csv_resumen}")

    # ─────────────────────────────────────────────────────────────
    # GENERAR GRÁFICOS
    # ─────────────────────────────────────────────────────────────
    if MATPLOTLIB_OK and resumen_flujos:
        print("\n  Generando gráficos...")
        generar_graficos(paquetes_konami, args.ps5ip, flujos, todos_eventos, freezes, salida_dir, args.ventana)

    # Resumen final en texto
    resumen_txt = salida_dir / "resumen.txt"
    with open(resumen_txt, "w", encoding="utf-8") as f:
        f.write(f"Análisis PS5 / eFootball — {datetime.now().strftime('%Y-%m-%d %H:%M')}\n")
        f.write("="*60 + "\n\n")
        f.write(f"PS5 IP: {args.ps5ip}\n")
        f.write(f"IPs Konami: {', '.join(konami_ips)}\n")
        f.write(f"Archivos analizados: {len(pcaps)}\n")
        f.write(f"Total paquetes UDP PS5: {len(paquetes):,}\n")
        f.write(f"Total gaps detectados: {total_gaps}\n")
        f.write(f"  - Server→PS5: {len(gaps_s2p)}\n")
        f.write(f"  - PS5→Server: {len(gaps_p2s)}\n")
        f.write(f"Jitter máximo: {jitter_global:.1f} ms\n\n")
        f.write("Flujos:\n")
        for r in sorted(resumen_flujos, key=lambda x: x["n_paquetes"], reverse=True):
            f.write(f"  {r['flujo']}: {r['n_paquetes']} pkts, jitter {r['iat_std_ms']}ms, {r['n_gaps']} gaps\n")
    print(f"  Resumen guardado: {resumen_txt}")


# =============================================================================
# FUNCIÓN: Generar gráficos PNG
# =============================================================================
def generar_graficos(paquetes, ps5_ip, flujos, eventos, freezes, salida_dir, ventana_s):
    """Genera gráficos de IAT por flujo y zoom en ventanas de freeze."""

    for (ip, puerto), datos in flujos.items():
        for direccion in ["ps5_a_server", "server_a_ps5"]:
            pkts = datos[direccion]
            if len(pkts) < 20:
                continue

            stats = calcular_stats(pkts)
            if not stats:
                continue

            ts  = [datetime.fromtimestamp(t) for t in stats["timestamps"][1:]]
            iat = stats["iats_ms"]

            fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(16, 8), sharex=True)
            fig.suptitle(
                f"Flujo: {ip}:{puerto} — {'PS5→Server' if direccion == 'ps5_a_server' else 'Server→PS5'}\n"
                f"Jitter: {stats['iat_std_ms']:.1f}ms | Gaps: {stats['n_gaps']} | IAT avg: {stats['iat_media_ms']:.1f}ms",
                fontsize=12
            )

            # Gráfico 1: IAT por tiempo
            colores = ["red" if v > UMBRAL_GAP_MS else ("orange" if v > 100 else "steelblue") for v in iat]
            ax1.scatter(ts, iat, c=colores, s=3, alpha=0.6)
            ax1.axhline(y=UMBRAL_GAP_MS, color="red", linestyle="--", alpha=0.7, linewidth=1, label=f"Umbral gap ({UMBRAL_GAP_MS}ms)")
            ax1.axhline(y=stats["iat_media_ms"], color="green", linestyle="-", alpha=0.5, linewidth=1, label=f"Media ({stats['iat_media_ms']:.1f}ms)")
            ax1.set_ylabel("Inter-Arrival Time (ms)")
            ax1.set_yscale("symlog", linthresh=100)
            ax1.legend(loc="upper right", fontsize=8)
            ax1.set_ylim(bottom=0)

            # Líneas verticales en freezes
            for ft in freezes:
                dt_f = datetime.fromtimestamp(ft)
                ax1.axvline(x=dt_f, color="purple", linestyle=":", alpha=0.8, linewidth=1.5)
                ax1.text(dt_f, ax1.get_ylim()[1] * 0.9, "FREEZE", rotation=90, color="purple", fontsize=7)

            # Gráfico 2: Tasa de paquetes (paquetes por segundo, rolling)
            if MATPLOTLIB_OK:
                df = pd.DataFrame({"ts": stats["timestamps"], "pkts": 1})
                df["ts_dt"] = pd.to_datetime(df["ts"], unit="s")
                df = df.set_index("ts_dt")
                pps = df["pkts"].resample("1s").sum()
                ax2.fill_between(pps.index.to_pydatetime(), pps.values, alpha=0.4, color="steelblue")
                ax2.set_ylabel("Paquetes por segundo")

            ax2.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M:%S"))
            fig.autofmt_xdate()

            dir_label = "ps5_a_srv" if direccion == "ps5_a_server" else "srv_a_ps5"
            nombre_png = salida_dir / f"flujo_{ip.replace('.','_')}_{puerto}_{dir_label}.png"
            plt.tight_layout()
            plt.savefig(nombre_png, dpi=150, bbox_inches="tight")
            plt.close()
            print(f"    → {nombre_png.name}")

    # Gráficos de zoom en ventanas de freeze
    if freezes and eventos:
        for freeze_ts in freezes:
            dt_freeze = datetime.fromtimestamp(freeze_ts)
            inicio = freeze_ts - ventana_s
            fin    = freeze_ts + ventana_s

            pkts_ventana = [p for p in paquetes if inicio <= p["ts"] <= fin]
            if len(pkts_ventana) < 5:
                continue

            fig, ax = plt.subplots(figsize=(14, 5))
            ax.set_title(f"Zoom freeze {dt_freeze.strftime('%H:%M:%S')} ±{ventana_s}s", fontsize=12)

            # Scatter separado por dirección
            pkts_out = [p for p in pkts_ventana if p["src"] == ps5_ip]
            pkts_in  = [p for p in pkts_ventana if p["dst"] == ps5_ip]

            if pkts_out:
                ts_out = [datetime.fromtimestamp(p["ts"]) for p in pkts_out]
                ax.scatter(ts_out, [1] * len(ts_out), c="steelblue", s=4, alpha=0.6, label="PS5→Server", zorder=2)
            if pkts_in:
                ts_in = [datetime.fromtimestamp(p["ts"]) for p in pkts_in]
                ax.scatter(ts_in, [2] * len(ts_in), c="orange", s=4, alpha=0.6, label="Server→PS5", zorder=2)

            ax.axvline(x=dt_freeze, color="red", linestyle="-", linewidth=2, label="FREEZE anotado", zorder=3)

            # Marcar gaps en la ventana
            evs_ventana = [e for e in eventos if inicio <= e["timestamp_unix"] <= fin and e["tipo"] == "GAP"]
            for e in evs_ventana:
                dt_e = datetime.fromtimestamp(e["timestamp_unix"])
                color_ev = "red" if e["severidad"] == "ALTO" else "orange"
                ax.axvline(x=dt_e, color=color_ev, linestyle="--", alpha=0.5, linewidth=1)

            ax.set_yticks([1, 2])
            ax.set_yticklabels(["PS5→Server", "Server→PS5"])
            ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M:%S"))
            fig.autofmt_xdate()
            ax.legend(loc="upper right", fontsize=9)

            nombre_png = salida_dir / f"freeze_{dt_freeze.strftime('%H-%M-%S')}.png"
            plt.tight_layout()
            plt.savefig(nombre_png, dpi=150, bbox_inches="tight")
            plt.close()
            print(f"    → {nombre_png.name}")


# =============================================================================
# CLI: parseo de argumentos
# =============================================================================
def main():
    parser = argparse.ArgumentParser(
        description="Análisis de capturas de red PS5 / eFootball",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    sub = parser.add_subparsers(dest="comando", required=True)

    # --- Subcomando: identificar ---
    p_id = sub.add_parser(
        "identificar",
        help="Identificar servidores Konami en una captura corta"
    )
    p_id.add_argument("--pcap",   required=True, help="Archivo .pcapng o directorio")
    p_id.add_argument("--ps5ip",  required=True, help="IP de la PS5 (ej: 192.168.1.50)")
    p_id.add_argument("--top",    type=int, default=20, help="Cuántos destinos mostrar (default: 20)")
    p_id.add_argument("--salida", default="", help="Directorio para guardar CSV (opcional)")

    # --- Subcomando: analizar ---
    p_an = sub.add_parser(
        "analizar",
        help="Análisis completo: gaps, jitter, freezes, gráficos"
    )
    p_an.add_argument("--pcap",    required=True, help="Archivo .pcapng, directorio, o glob")
    p_an.add_argument("--ps5ip",   required=True, help="IP de la PS5")
    p_an.add_argument("--konami",  required=True, help="IPs de Konami separadas por coma")
    p_an.add_argument("--freezes", default="",   help="Timestamps de freezes: HH:MM:SS,HH:MM:SS,...")
    p_an.add_argument("--ventana", type=int, default=VENTANA_FREEZE_S, help=f"Ventana de análisis en segundos alrededor de cada freeze (default: {VENTANA_FREEZE_S})")
    p_an.add_argument("--salida",  default="resultados", help="Directorio de salida (default: resultados)")
    p_an.add_argument("--umbral-gap", type=int, default=UMBRAL_GAP_MS, help=f"Umbral de gap en ms (default: {UMBRAL_GAP_MS})")

    args = parser.parse_args()

    # Actualizar umbral global si se pasó
    if hasattr(args, "umbral_gap"):
        global UMBRAL_GAP_MS
        UMBRAL_GAP_MS = args.umbral_gap

    if args.comando == "identificar":
        cmd_identificar(args)
    elif args.comando == "analizar":
        cmd_analizar(args)


if __name__ == "__main__":
    main()
