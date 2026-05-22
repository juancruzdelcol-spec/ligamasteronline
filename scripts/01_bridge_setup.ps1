# =============================================================================
# 01_bridge_setup.ps1 — Verificación y diagnóstico del puente de red
# =============================================================================
# Uso:
#   .\01_bridge_setup.ps1              → muestra estado del puente y adapters
#   .\01_bridge_setup.ps1 -ScanRed     → escanea la red para encontrar la PS5
#   .\01_bridge_setup.ps1 -ListTshark  → muestra interfaces disponibles en tshark
#
# IMPORTANTE: Este script NO crea el puente (Windows no tiene cmdlet nativo).
# La creación del puente se hace en la UI:
#   ncpa.cpl → Ctrl+click en ambos adapters → click derecho → Bridge Connections
# =============================================================================

param(
    [switch]$ScanRed,
    [switch]$ListTshark
)

$ErrorActionPreference = "Stop"

# --- Encabezado ---
Write-Host ""
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "  Verificación de Puente de Red — PS5    " -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host ""

# =============================================================================
# SECCIÓN 1: Mostrar todos los adaptadores de red
# =============================================================================
Write-Host "── Adaptadores de red detectados ──" -ForegroundColor Yellow
Write-Host ""

$adapters = Get-NetAdapter | Sort-Object Status, Name

$bridge = $null
$hayPuente = $false

foreach ($a in $adapters) {
    $color = switch ($a.Status) {
        "Up"           { "Green" }
        "Disconnected" { "DarkGray" }
        "Disabled"     { "DarkRed" }
        default        { "White" }
    }

    # Detectar si es el adaptador de puente (tiene "Bridge" en el nombre
    # o usa el driver "ms_bridge")
    $esPuente = $a.InterfaceDescription -match "Bridge" -or $a.Name -match "Bridge"

    $prefijo = if ($esPuente) { "[PUENTE] " } else { "         " }
    Write-Host ("{0}  {1,-35} {2,-15} {3}" -f $prefijo, $a.Name, $a.Status, $a.InterfaceDescription) -ForegroundColor $color

    if ($esPuente -and $a.Status -eq "Up") {
        $bridge = $a
        $hayPuente = $true
    }
}

Write-Host ""

# =============================================================================
# SECCIÓN 2: Verificar si el puente está creado
# =============================================================================
if ($hayPuente) {
    Write-Host "✔  Puente detectado: '$($bridge.Name)'" -ForegroundColor Green
    Write-Host "   Interface Index : $($bridge.ifIndex)"
    Write-Host "   MAC Address      : $($bridge.MacAddress)"
    Write-Host ""

    # Mostrar IP asignada al puente (si tiene)
    $ips = Get-NetIPAddress -InterfaceIndex $bridge.ifIndex -ErrorAction SilentlyContinue
    if ($ips) {
        foreach ($ip in $ips) {
            Write-Host "   IP del puente    : $($ip.IPAddress) / $($ip.PrefixLength) ($($ip.AddressFamily))"
        }
    } else {
        Write-Host "   IP del puente    : (sin IP asignada — normal para puente transparente)" -ForegroundColor DarkGray
    }
    Write-Host ""

} else {
    Write-Host "✗  No se detectó ningún puente activo." -ForegroundColor Red
    Write-Host ""
    Write-Host "Para crear el puente:" -ForegroundColor Yellow
    Write-Host "  1. Abrí: ncpa.cpl  (Win+R → ncpa.cpl → Enter)"
    Write-Host "  2. Ctrl+click para seleccionar los dos adaptadores:"
    Write-Host "     - El Ethernet integrado (conectado al modem)"
    Write-Host "     - El USB-Ethernet (al que va la PS5)"
    Write-Host "  3. Click derecho sobre la selección → 'Bridge Connections'"
    Write-Host "  4. Esperá 15-20 segundos hasta que aparezca 'Network Bridge'"
    Write-Host "  5. Volvé a correr este script para verificar"
    Write-Host ""
}

# =============================================================================
# SECCIÓN 3: Tabla ARP para encontrar la PS5
# =============================================================================
Write-Host "── Dispositivos en la red local (tabla ARP) ──" -ForegroundColor Yellow
Write-Host ""

# Ejecutamos arp -a y parseamos la salida
$arpOutput = arp -a 2>&1

# Filtramos solo entradas dinámicas (dispositivos reales, no multicast)
$arpLines = $arpOutput | Where-Object {
    $_ -match "^\s+\d+\.\d+\.\d+\.\d+" -and $_ -notmatch "224\.\d" -and $_ -notmatch "255\.\d"
}

if ($arpLines) {
    Write-Host "  IP               MAC Address         Tipo"
    Write-Host "  ─────────────────────────────────────────"
    foreach ($line in $arpLines) {
        Write-Host "  $($line.Trim())"
    }
    Write-Host ""
    Write-Host "Buscá la IP de la PS5 en esta lista." -ForegroundColor Cyan
    Write-Host "Si no aparece todavía: encendé la PS5 y corré 'Probar conexión a Internet'."
    Write-Host "Después volvé a correr este script."
} else {
    Write-Host "(Tabla ARP vacía — la PS5 debe generar tráfico primero)" -ForegroundColor DarkGray
}

Write-Host ""

# =============================================================================
# SECCIÓN 4: Escaneo de red (opcional, con -ScanRed)
# =============================================================================
if ($ScanRed) {
    Write-Host "── Escaneo de red (ping sweep) ──" -ForegroundColor Yellow
    Write-Host "Buscando hosts activos en la red local..."
    Write-Host ""

    # Intentamos determinar la subred del puente o de la interfaz principal
    $ifaceIPs = Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
        $_.IPAddress -ne "127.0.0.1" -and $_.PrefixOrigin -ne "WellKnown"
    }

    foreach ($ifIP in $ifaceIPs) {
        $ip = $ifIP.IPAddress
        $partes = $ip -split "\."
        if ($partes.Count -eq 4) {
            $base = "$($partes[0]).$($partes[1]).$($partes[2])"
            Write-Host "Escaneando $base.1 - $base.254 ..." -ForegroundColor DarkCyan

            # Ping paralelo (rápido)
            1..254 | ForEach-Object -Parallel {
                $target = "$using:base.$_"
                $ping = Test-Connection -ComputerName $target -Count 1 -TimeoutSeconds 1 -ErrorAction SilentlyContinue
                if ($ping) {
                    Write-Host "  ACTIVO: $target" -ForegroundColor Green
                }
            } -ThrottleLimit 50
        }
    }
    Write-Host ""
}

# =============================================================================
# SECCIÓN 5: Interfaces disponibles en tshark (opcional, con -ListTshark)
# =============================================================================
if ($ListTshark) {
    Write-Host "── Interfaces disponibles en tshark ──" -ForegroundColor Yellow
    Write-Host "(Usá este nombre en 03_capture.ps1)"
    Write-Host ""

    $tsharkPath = (Get-Command tshark -ErrorAction SilentlyContinue)?.Source

    if (-not $tsharkPath) {
        Write-Host "✗ tshark no encontrado. Instalá Wireshark primero." -ForegroundColor Red
        Write-Host "  Descargá desde: https://www.wireshark.org/download.html"
    } else {
        & tshark -D 2>&1 | ForEach-Object {
            # Resaltar la línea que contiene "Bridge"
            if ($_ -match "Bridge") {
                Write-Host "  *** $_" -ForegroundColor Green
            } else {
                Write-Host "  $_"
            }
        }
        Write-Host ""
        Write-Host "La interfaz del puente está marcada con ***" -ForegroundColor Cyan
        Write-Host "Anotá el número al inicio de la línea (ej: '3') para usarlo en 03_capture.ps1"
    }
    Write-Host ""
}

# =============================================================================
# SECCIÓN 6: Resumen y próximos pasos
# =============================================================================
Write-Host "── Próximos pasos ──" -ForegroundColor Yellow
Write-Host ""
if ($hayPuente) {
    Write-Host "1. Conectá la PS5 al adaptador USB-Ethernet si no está conectada"
    Write-Host "2. Encendé la PS5 y probá la conexión a internet"
    Write-Host "3. Anotá la IP de la PS5 de la tabla ARP (arriba)"
    Write-Host "4. Ejecutá: .\01_bridge_setup.ps1 -ListTshark"
    Write-Host "   para obtener el nombre de interfaz para tshark"
    Write-Host "5. Ejecutá: .\03_capture.ps1 -PS5IP <IP-de-PS5>"
} else {
    Write-Host "1. Creá el puente en ncpa.cpl (instrucciones arriba)"
    Write-Host "2. Volvé a correr este script para verificar"
}
Write-Host ""
