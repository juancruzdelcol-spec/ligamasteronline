# =============================================================================
# 02_bridge_teardown.ps1 — Eliminar el puente y restaurar conectividad normal
# =============================================================================
# Uso:
#   .\02_bridge_teardown.ps1           → muestra instrucciones + estado actual
#   .\02_bridge_teardown.ps1 -Forzar   → intenta eliminar el puente via netsh
#                                        (experimental; la UI sigue siendo más segura)
#
# NOTA: En Windows 11, la forma más segura de eliminar el puente es desde ncpa.cpl.
# Este script guía el proceso y verifica el estado antes y después.
# =============================================================================

param(
    [switch]$Forzar
)

$ErrorActionPreference = "SilentlyContinue"

Write-Host ""
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "  Eliminar Puente de Red — Restaurar PC  " -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host ""

# =============================================================================
# SECCIÓN 1: Verificar estado actual
# =============================================================================
Write-Host "── Estado actual de los adaptadores ──" -ForegroundColor Yellow
Write-Host ""

$adapters = Get-NetAdapter | Sort-Object Name

$bridgeAdapter = $null
foreach ($a in $adapters) {
    $esPuente = $a.InterfaceDescription -match "Bridge" -or $a.Name -match "Bridge"
    $color = if ($esPuente) { "Yellow" } else { "White" }
    $tag = if ($esPuente) { " ← PUENTE" } else { "" }
    Write-Host ("  {0,-30} {1,-12} {2}{3}" -f $a.Name, $a.Status, $a.InterfaceDescription, $tag) -ForegroundColor $color
    if ($esPuente) { $bridgeAdapter = $a }
}
Write-Host ""

if (-not $bridgeAdapter) {
    Write-Host "✔  No hay puente activo. Los adaptadores ya están en estado normal." -ForegroundColor Green
    Write-Host ""
    exit 0
}

Write-Host "Puente detectado: '$($bridgeAdapter.Name)'" -ForegroundColor Yellow
Write-Host ""

# =============================================================================
# SECCIÓN 2: Instrucciones para eliminar el puente (método UI — más seguro)
# =============================================================================
if (-not $Forzar) {
    Write-Host "── Instrucciones para eliminar el puente ──" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Método recomendado (UI de Windows):" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  1. Abrí: ncpa.cpl  (Win+R → ncpa.cpl → Enter)"
    Write-Host "  2. Hacé click derecho sobre 'Network Bridge' → Delete (Eliminar)"
    Write-Host "  3. Confirmá si Windows lo pide"
    Write-Host "  4. Los adaptadores originales vuelven a aparecer solos"
    Write-Host ""
    Write-Host "Después de eliminar el puente:" -ForegroundColor Cyan
    Write-Host "  - Reconectá el cable del modem al adaptador que prefieras"
    Write-Host "    (al integrado si vas directo, o al router si usás Deco X20)"
    Write-Host "  - La PS5 puede quedar sin internet hasta que la reconectes"
    Write-Host "    directamente al modem o al router"
    Write-Host ""
    Write-Host "Para intentar eliminarlo por script (experimental):"
    Write-Host "  .\02_bridge_teardown.ps1 -Forzar"
    Write-Host ""

    # Abrir ncpa.cpl automáticamente
    $resp = Read-Host "¿Abrimos ncpa.cpl ahora? (S/n)"
    if ($resp -ne "n" -and $resp -ne "N") {
        Start-Process "ncpa.cpl"
        Write-Host "ncpa.cpl abierto. Eliminá el puente y volvé aquí." -ForegroundColor Cyan
        Write-Host ""
        Read-Host "Presioná Enter cuando hayas eliminado el puente"
    }
}

# =============================================================================
# SECCIÓN 3: Intento de eliminación por script (método -Forzar)
# =============================================================================
if ($Forzar) {
    Write-Host "── Intentando eliminar el puente por script ──" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Intentando via netsh bridge..." -ForegroundColor DarkCyan

    # Obtener los adapters miembro del puente antes de eliminarlo
    $bridgeIndex = $bridgeAdapter.ifIndex

    # Método 1: deshabilitar y eliminar via netsh (puede no funcionar en Win11)
    $result = netsh bridge show adapter 2>&1
    Write-Host "Adapters en el puente:" -ForegroundColor DarkGray
    $result | ForEach-Object { Write-Host "  $_" -ForegroundColor DarkGray }
    Write-Host ""

    # Método 2: disable el bridge adapter y liberar los adapters miembro
    # Windows libera los adapters cuando el bridge se deshabilita/elimina
    Write-Host "Intentando deshabilitar el adaptador de puente..." -ForegroundColor DarkCyan
    try {
        Disable-NetAdapter -Name $bridgeAdapter.Name -Confirm:$false
        Start-Sleep -Seconds 2
        Write-Host "Adaptador deshabilitado. " -NoNewline
        Write-Host "Ahora eliminalo desde ncpa.cpl para completar." -ForegroundColor Yellow
    }
    catch {
        Write-Host "No se pudo deshabilitar automáticamente. Usá ncpa.cpl manualmente." -ForegroundColor Red
    }

    Write-Host ""
    Write-Host "IMPORTANTE: El método por script puede dejar el sistema en estado" -ForegroundColor Yellow
    Write-Host "intermedio. Se recomienda eliminar desde ncpa.cpl de todas formas." -ForegroundColor Yellow
    Write-Host ""
    Start-Process "ncpa.cpl"
}

# =============================================================================
# SECCIÓN 4: Verificación post-eliminación
# =============================================================================
Write-Host "── Verificando estado final ──" -ForegroundColor Yellow
Write-Host ""
Start-Sleep -Seconds 2

$adaptersPost = Get-NetAdapter | Sort-Object Name
$quedaPuente = $false

foreach ($a in $adaptersPost) {
    $esPuente = $a.InterfaceDescription -match "Bridge" -or $a.Name -match "Bridge"
    if ($esPuente) { $quedaPuente = $true }
    $color = if ($a.Status -eq "Up") { "Green" } else { "White" }
    Write-Host ("  {0,-30} {1}" -f $a.Name, $a.Status) -ForegroundColor $color
}

Write-Host ""
if ($quedaPuente) {
    Write-Host "⚠  Todavía se detecta el puente. Eliminalo manualmente desde ncpa.cpl." -ForegroundColor Yellow
} else {
    Write-Host "✔  Puente eliminado. Adaptadores restaurados correctamente." -ForegroundColor Green
    Write-Host ""
    Write-Host "Próximos pasos:" -ForegroundColor Cyan
    Write-Host "  - Reconectá el cable del modem al puerto Ethernet integrado"
    Write-Host "  - Verificá conectividad en la PC (debería tener internet en segundos)"
    Write-Host "  - Reconectá la PS5 directamente al router/modem"
}
Write-Host ""
