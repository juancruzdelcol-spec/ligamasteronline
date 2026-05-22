# =============================================================================
# 03_capture.ps1 — Captura de paquetes con ring buffer (tshark)
# =============================================================================
# Uso:
#   .\03_capture.ps1 -PS5IP "192.168.x.x"
#   .\03_capture.ps1 -PS5IP "192.168.x.x" -MaxMB 200 -MaxFiles 30
#   .\03_capture.ps1 -PS5IP "192.168.x.x" -Interfaz "Network Bridge"
#   .\03_capture.ps1 -ListarInterfaces      (no captura, solo lista interfaces)
#
# Descripción:
#   Lanza tshark capturando solo el tráfico de la PS5 (filtrado por IP).
#   Usa ring buffer: archivos de MaxMB MB, manteniendo los últimos MaxFiles.
#   Esto permite correr horas sin llenar el disco.
#
#   Por defecto: 100 MB × 20 archivos = máximo 2 GB en disco.
#   Para una sesión de 4 horas: MaxFiles 40 (4 GB).
#   Para una sesión de 8 horas: MaxFiles 80 (8 GB).
#
# Prerequisito: Wireshark (con tshark) instalado y en el PATH
# =============================================================================

param(
    [string]$PS5IP       = "",
    [string]$Interfaz    = "",
    [int]   $MaxMB       = 100,
    [int]   $MaxFiles    = 20,
    [string]$OutDir      = "",
    [switch]$ListarInterfaces
)

$ErrorActionPreference = "Stop"

# --- Banner ---
Write-Host ""
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "  Captura de Red PS5 — Ring Buffer        " -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host ""

# =============================================================================
# FUNCIÓN: Verificar que tshark esté instalado
# =============================================================================
function Verificar-Tshark {
    $tshark = Get-Command tshark -ErrorAction SilentlyContinue
    if (-not $tshark) {
        # Buscar en el path por defecto de Wireshark
        $paths = @(
            "C:\Program Files\Wireshark\tshark.exe",
            "C:\Program Files (x86)\Wireshark\tshark.exe"
        )
        foreach ($p in $paths) {
            if (Test-Path $p) { return $p }
        }
        Write-Host "✗ tshark no encontrado." -ForegroundColor Red
        Write-Host "  Instalá Wireshark desde: https://www.wireshark.org/download.html" -ForegroundColor Yellow
        Write-Host "  Durante la instalación, marcá 'Install Npcap' y 'WinPcap API-compatible Mode'"
        exit 1
    }
    return $tshark.Source
}

# =============================================================================
# FUNCIÓN: Listar interfaces disponibles
# =============================================================================
function Listar-Interfaces {
    param([string]$TsharkPath)
    Write-Host "── Interfaces disponibles en tshark ──" -ForegroundColor Yellow
    Write-Host ""
    & $TsharkPath -D 2>&1 | ForEach-Object {
        if ($_ -match "Bridge|bridge") {
            Write-Host "  *** $_ ***" -ForegroundColor Green
        } elseif ($_ -match "Npcap|Ethernet|Wi-Fi") {
            Write-Host "  $_" -ForegroundColor White
        } else {
            Write-Host "  $_" -ForegroundColor DarkGray
        }
    }
    Write-Host ""
    Write-Host "Tip: La interfaz del puente está marcada con ***" -ForegroundColor Cyan
    Write-Host "     Anotá el número (ej: '3') o el nombre entre comillas."
    Write-Host ""
}

# =============================================================================
# FUNCIÓN: Detectar automáticamente la interfaz del puente
# =============================================================================
function Detectar-InterfazPuente {
    param([string]$TsharkPath)

    $interfaces = & $TsharkPath -D 2>&1
    foreach ($line in $interfaces) {
        if ($line -match "Bridge") {
            # Extraer el número de interfaz (ej: "3. \Device\..." → "3")
            if ($line -match "^(\d+)\." ) {
                return $matches[1]
            }
        }
    }
    return $null
}

# =============================================================================
# FUNCIÓN: Validar que la IP tiene formato correcto
# =============================================================================
function Validar-IP {
    param([string]$IP)
    return $IP -match "^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"
}

# =============================================================================
# INICIO
# =============================================================================
$tsharkPath = Verificar-Tshark
Write-Host "✔  tshark encontrado en: $tsharkPath" -ForegroundColor Green
Write-Host ""

# Solo listar interfaces
if ($ListarInterfaces) {
    Listar-Interfaces $tsharkPath
    exit 0
}

# --- Validar IP de la PS5 ---
if ($PS5IP -eq "") {
    Write-Host "IP de la PS5:" -ForegroundColor Yellow
    Write-Host "  (Podés encontrarla en: PS5 → Ajustes → Red → Ver estado de la conexión)"
    Write-Host "  (O ejecutá: .\01_bridge_setup.ps1 para verla en la tabla ARP)"
    Write-Host ""
    $PS5IP = Read-Host "Ingresá la IP de la PS5"
}

if (-not (Validar-IP $PS5IP)) {
    Write-Host "✗ IP inválida: '$PS5IP'" -ForegroundColor Red
    exit 1
}

Write-Host "PS5 IP: $PS5IP" -ForegroundColor Green
Write-Host ""

# --- Detectar o pedir interfaz ---
if ($Interfaz -eq "") {
    Write-Host "Buscando interfaz del puente automáticamente..." -ForegroundColor DarkCyan
    $Interfaz = Detectar-InterfazPuente $tsharkPath

    if ($Interfaz) {
        Write-Host "✔  Interfaz detectada: $Interfaz" -ForegroundColor Green
    } else {
        Write-Host "No se detectó automáticamente." -ForegroundColor Yellow
        Write-Host ""
        Listar-Interfaces $tsharkPath
        $Interfaz = Read-Host "Ingresá el número o nombre de la interfaz del puente"
    }
}

# --- Directorio de salida ---
if ($OutDir -eq "") {
    $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    $OutDir = Join-Path (Split-Path -Parent $scriptDir) "captures"
}

if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir | Out-Null
    Write-Host "Directorio de capturas creado: $OutDir" -ForegroundColor DarkCyan
}

# Archivo de salida (tshark agrega el número de rotación automáticamente)
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$archivoBas = Join-Path $OutDir "ps5_cap_$timestamp"

# --- Calcular espacio máximo ---
$maxGB = [math]::Round(($MaxMB * $MaxFiles) / 1024, 1)

# =============================================================================
# RESUMEN ANTES DE EMPEZAR
# =============================================================================
Write-Host "── Configuración de la captura ──" -ForegroundColor Yellow
Write-Host ""
Write-Host "  PS5 IP          : $PS5IP"
Write-Host "  Interfaz        : $Interfaz"
Write-Host "  Archivo base    : $archivoBas"
Write-Host "  Tamaño por arch : $MaxMB MB"
Write-Host "  Máx. archivos   : $MaxFiles (ring buffer)"
Write-Host "  Máx. en disco   : $maxGB GB"
Write-Host "  Filtro          : host $PS5IP"
Write-Host ""
Write-Host "Para detener la captura: Ctrl + C" -ForegroundColor Yellow
Write-Host ""

$resp = Read-Host "¿Empezar la captura? (S/n)"
if ($resp -eq "n" -or $resp -eq "N") {
    Write-Host "Cancelado." -ForegroundColor DarkGray
    exit 0
}

Write-Host ""

# =============================================================================
# LANZAR tshark con ring buffer
#
# Parámetros clave:
#   -i <iface>              interfaz de captura
#   -f "host <IP>"          filtro BPF: solo tráfico hacia/desde la PS5
#   -b filesize:<KB>        rotar cada N kilobytes
#   -b files:<N>            mantener solo los últimos N archivos (ring)
#   -w <archivo>            archivo de salida (tshark agrega _00001, _00002, etc.)
#   -P                      imprimir resumen de cada paquete en pantalla
#   -t ad                   timestamp absoluto con fecha
#   --temp-dir <dir>        directorio temporal para buffers internos
# =============================================================================

# Convertir MaxMB a KB para tshark (usa kilobytes en -b filesize)
$maxKB = $MaxMB * 1024

Write-Host "Iniciando captura..." -ForegroundColor Green
Write-Host "(los archivos se crean en $OutDir)" -ForegroundColor DarkGray
Write-Host ""

# Registrar hora de inicio para el log
$horaInicio = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
Write-Host "Hora de inicio: $horaInicio" -ForegroundColor Cyan
Write-Host "─────────────────────────────────────────────────────────────"

# Guardar metadata de la sesión (útil para el análisis posterior)
$metaArchivo = $archivoBas + "_meta.json"
$meta = @{
    fecha_inicio = $horaInicio
    ps5_ip       = $PS5IP
    interfaz     = $Interfaz
    max_mb       = $MaxMB
    max_files    = $MaxFiles
    archivo_base = $archivoBas
} | ConvertTo-Json
$meta | Out-File -FilePath $metaArchivo -Encoding utf8
Write-Host "Metadata guardada en: $metaArchivo" -ForegroundColor DarkGray

# Ejecutar tshark (bloqueante hasta Ctrl+C)
& $tsharkPath `
    -i $Interfaz `
    -f "host $PS5IP" `
    -b "filesize:$maxKB" `
    -b "files:$MaxFiles" `
    -w "$archivoBas.pcapng" `
    -P `
    -t ad

# =============================================================================
# POST-CAPTURA (se ejecuta después del Ctrl+C)
# =============================================================================
Write-Host ""
Write-Host "─────────────────────────────────────────────────────────────"
$horaFin = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
Write-Host "Captura detenida. Hora: $horaFin" -ForegroundColor Cyan
Write-Host ""

# Actualizar metadata con hora de fin
$meta = $meta | ConvertFrom-Json
$meta | Add-Member -MemberType NoteProperty -Name "fecha_fin" -Value $horaFin -Force
$meta | ConvertTo-Json | Out-File -FilePath $metaArchivo -Encoding utf8

# Listar archivos capturados
Write-Host "── Archivos capturados ──" -ForegroundColor Yellow
$archivos = Get-ChildItem -Path $OutDir -Filter "ps5_cap_$timestamp*.pcapng" | Sort-Object Name
$totalMB = 0
foreach ($f in $archivos) {
    $sizeMB = [math]::Round($f.Length / 1MB, 1)
    $totalMB += $sizeMB
    Write-Host ("  {0,-50} {1,6} MB  {2}" -f $f.Name, $sizeMB, $f.LastWriteTime.ToString("HH:mm:ss"))
}
Write-Host ""
Write-Host ("  Total: {0} archivos, {1} MB" -f $archivos.Count, [math]::Round($totalMB, 1)) -ForegroundColor Cyan
Write-Host ""

Write-Host "── Próximos pasos ──" -ForegroundColor Yellow
Write-Host ""
Write-Host "1. Identificar servidores Konami:"
Write-Host "   python .\04_analyze.py identificar --pcap `"$($archivos[0].FullName)`" --ps5ip $PS5IP"
Write-Host ""
Write-Host "2. Analizar la captura completa:"
Write-Host "   python .\04_analyze.py analizar --pcap `"$OutDir`" --ps5ip $PS5IP --konami <IPs>"
Write-Host ""
