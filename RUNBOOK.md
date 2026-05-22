# Runbook: Diagnóstico de Red PS5 — Puente + Captura + Análisis

**Problema a diagnosticar:** eFootball online se congela unos segundos y luego acelera ~5x  
**Hipótesis:** pérdida de paquetes o pico de jitter hacia los servidores de Konami  
**Método:** PC con Windows 11 como puente transparente → captura total del tráfico PS5  

---

## Índice

1. [Prerequisitos y dependencias](#1-prerequisitos)
2. [Armar el puente de red](#2-puente)
3. [Verificar conectividad de la PS5](#3-verificar-ps5)
4. [Lanzar la captura](#4-captura)
5. [Jugar y anotar los freezes](#5-anotar-freezes)
6. [Detener la captura](#6-detener)
7. [Identificar servidores Konami](#7-konami-ips)
8. [Analizar la captura](#8-analisis)
9. [Interpretar los resultados](#9-interpretar)
10. [Deshacer el puente](#10-teardown)

---

## 1. Prerequisitos

### Hardware necesario
- PC con Windows 11 (siempre encendida mientras jugás)
- Adaptador USB-Ethernet (Realtek RTL8153 o ASIX AX88179 — Gigabit recomendado)
- 2 cables Cat 7:
  - Modem → Puerto Ethernet integrado de la PC
  - Puerto USB-Ethernet de la PC → PS5

### Topología objetivo
```
[Modem/Router]
      │
      │  Cat 7
      ▼
[Ethernet integrado PC]
      │
   Windows Network Bridge (transparente, Layer 2)
      │
[USB-Ethernet adapter PC]
      │
      │  Cat 7
      ▼
   [PS5]
```

La PS5 sigue obteniendo su IP del router normalmente (el puente es transparente).  
La PC no interfiere con el tráfico — solo lo copia para captura.

### Software a instalar

#### Wireshark + tshark (incluye Npcap)
1. Descargá el instalador desde **wireshark.org** → Download → Windows Installer
2. Durante la instalación, marcá **"Install Npcap"** (viene incluido)
3. En las opciones de Npcap, marcá **"WinPcap API-compatible Mode"**
4. Al finalizar, verificá desde PowerShell:
```powershell
tshark --version
```
Deberías ver algo como `TShark (Wireshark) 4.x.x`.

#### Python 3.10 o superior
1. Descargá desde **python.org** → Downloads → Windows
2. Durante la instalación, marcá **"Add Python to PATH"**
3. Verificá:
```powershell
python --version
```

#### Librerías Python
```powershell
cd C:\Users\Juancho\Desktop\PS5\scripts
pip install -r requirements.txt
```

---

## 2. Puente de red (Network Bridge)

> **Nota:** Windows 11 no tiene un cmdlet PowerShell para crear bridges. El método
> oficial es via la UI de Conexiones de Red.

### Pasos en la UI (método más confiable)

1. Conectá el adaptador USB-Ethernet a la PC  
2. Conectá el cable del modem al puerto Ethernet integrado  
3. Conectá el otro cable del USB-Ethernet a la PS5 (o tenerlo listo)  
4. Abrí **Ejecutar** (`Win + R`) → escribí `ncpa.cpl` → Enter  
5. Vas a ver los adaptadores de red. Identificá:
   - **Ethernet** (o "Local Area Connection") = el integrado, conectado al modem
   - **Ethernet 2** (o similar) = el USB-Ethernet, al que irá la PS5
6. Manteniendo **Ctrl**, hacé click en ambos adaptadores para seleccionarlos  
7. Click derecho sobre la selección → **"Bridge Connections"** (Crear puente de red)  
8. Windows crea un adaptador nuevo llamado **"Network Bridge"** (puede tardar 10-15 seg)

### Verificación del puente con PowerShell

Ejecutá el script de verificación:
```powershell
.\scripts\01_bridge_setup.ps1
```
Este script:
- Muestra los adaptadores disponibles y sus estados
- Detecta el adaptador puente si fue creado
- Te da el nombre exacto de la interfaz para tshark

### Advertencias importantes

| Advertencia | Detalle |
|-------------|---------|
| PC siempre encendida | Si la PC se apaga o el puente se desconecta, la PS5 pierde internet |
| Sin suspensión | Deshabilitar suspensión/sleep de la PC mientras capturás |
| CPU/RAM | El bridging + captura es leve, pero cerrá procesos pesados |
| Velocidad | Un puente transparente Gigabit no limita la velocidad real |
| Calor | Con captura activa por horas, monitoreá la temperatura de la PC |

---

## 3. Verificar conectividad de la PS5

1. Conectá el cable de la PS5 al adaptador USB-Ethernet
2. En la PS5: **Ajustes → Red → Ver estado de la conexión**
3. Deberías ver una IP asignada (ej. 192.168.x.x o 10.0.x.x)
4. Corré el Test de conexión a Internet desde la PS5

### Averiguar la IP de la PS5

**Opción A — desde la PS5:**  
Ajustes → Red → Ver estado de la conexión → anota la IP

**Opción B — desde la PC:**
```powershell
arp -a
```
Buscá la entrada que corresponde a la MAC de la PS5.  
O ejecutá el script que escanea el rango:
```powershell
.\scripts\01_bridge_setup.ps1 -ScanRed
```

**Anotá la IP:** `_____________` (la vas a necesitar para los scripts)

---

## 4. Lanzar la captura

```powershell
.\scripts\03_capture.ps1 -PS5IP "192.168.x.x"
```

El script te pide la interfaz del puente si no la detecta automáticamente.  
La captura crea archivos en `captures\` con rotación automática.

**Parámetros disponibles:**
```
-PS5IP      IP de la PS5 (requerido)
-MaxMB      MB por archivo (default: 100)
-MaxFiles   Máximo de archivos a mantener (default: 20 = 2 GB)
-OutDir     Directorio de salida (default: ..\captures)
```

**Ejemplo para sesión larga de noche:**
```powershell
.\scripts\03_capture.ps1 -PS5IP "192.168.1.50" -MaxFiles 40
```
Eso reserva hasta 4 GB de capturas (~4-6 horas de juego típico).

---

## 5. Jugar y anotar los freezes

### Formato de timestamp para anotar

Cada vez que veas un freeze, anotá:
```
HH:MM:SS
```
Ejemplo: `14:32:15` — usá el reloj de la PC (Windows, esquina inferior derecha).  
Si tenés duda del segundo exacto, anotá el minuto y una nota como "~30s después de empezar el partido".

### Plantilla de notas

```
Sesión: [fecha] 
PS5 IP: ___________
IPs Konami: (completar después)

Freezes observados:
- HH:MM:SS — descripción breve (ej: "congela 3s, acelera, vuelve normal")
- HH:MM:SS — ...
- HH:MM:SS — ...

Notas adicionales:
- ¿Ocurrió en un momento específico del partido? (ej: durante un gol)
- ¿Frecuencia? ¿Cada cuánto tiempo?
- ¿Mejoró o empeoró con el tiempo?
```

---

## 6. Detener la captura

En la ventana de PowerShell donde corre tshark, presioná **Ctrl + C**.  
Los archivos ya capturados quedan en `captures\` y no se pierden.

---

## 7. Identificar servidores Konami

Después de capturar aunque sea **una partida completa** (sin necesitar los freezes aún):

```powershell
python .\scripts\04_analyze.py identificar --pcap "captures\ps5_capture_00001.pcapng" --ps5ip "192.168.x.x"
```

Esto muestra las top 20 conexiones UDP ordenadas por volumen, geolocalizadas:

```
Rank  IP              Puerto   Pkts   MB    País         ASN              Empresa
   1  52.194.228.x    30001   15420  12.3  Japón        AS16509 Amazon   AWS (Tokio)
   2  54.92.x.x       30001    8230   6.1  EE.UU        AS16509 Amazon   AWS (Virginia)
   3  52.82.x.x       30001    3890   2.8  Brasil       AS16509 Amazon   AWS (São Paulo)
...
```

Las IPs con tráfico alto y puerto UDP específico (30001-30010 típico de eFootball) son los servidores del juego.  
Anotá las 2-3 IPs principales → las vas a pasar al análisis.

---

## 8. Analizar la captura

### Análisis básico (todos los freezes)

```powershell
python .\scripts\04_analyze.py analizar `
    --pcap "captures\" `
    --ps5ip "192.168.x.x" `
    --konami "52.194.228.x,54.92.x.x" `
    --salida "resultados\"
```

### Con zoom en freezes específicos

```powershell
python .\scripts\04_analyze.py analizar `
    --pcap "captures\" `
    --ps5ip "192.168.x.x" `
    --konami "52.194.228.x" `
    --freezes "14:32:15,14:45:02,15:01:33" `
    --ventana 120 `
    --salida "resultados\"
```

`--ventana 120` analiza ±120 segundos alrededor de cada freeze.

### Salida del análisis

El script genera en `resultados\`:
- `resumen.txt` — estadísticas globales en texto
- `eventos.csv` — línea de tiempo completa de anomalías
- `flujo_XXX.png` — gráfico de IAT y gaps por flujo Konami
- `freeze_HH-MM-SS.png` — zoom en cada ventana de freeze

---

## 9. Interpretar los resultados

### Patrones y diagnóstico

#### Problema del ISP o ruteo (lo más probable)

**Señal:** Gaps de 200ms-2s en ambas direcciones (PS5→server y server→PS5) simultáneamente

```
[14:32:10] → tráfico normal, IAT ~33ms
[14:32:13] → GAP 1800ms (sin paquetes en ninguna dirección)
[14:32:15] → burst de 54 paquetes en <200ms (juego acelerando)
```

**Diagnóstico:** La conexión se interrumpió brevemente a nivel de red. Puede ser:
- Microcuts del ISP Telecentro
- Congestionamiento en el nodo de distribución
- Rerouting momentáneo

**Qué hacer:** Anotá la hora exacta y contactá a Telecentro con evidencia. Tambén probá con VPN a servidor cercano para ver si el problema rodea el segmento de red.

---

#### Problema de los servidores Konami

**Señal:** Gaps o alta jitter SOLO en server→PS5, mientras PS5→server sigue enviando normalmente

```
[14:45:00] → PS5→server: paquetes normales cada 33ms
[14:45:00] → server→PS5: silencio de 1500ms
[14:45:01] → PS5→server: PS5 sigue mandando (¡no sabe que no recibe!)
[14:45:01] → server→PS5: burst de 40 paquetes
```

**Diagnóstico:** El servidor de Konami (o la ruta server→vos) está congestionado. El juego en tu PS5 no recibe actualizaciones del estado, se congela esperando, y cuando llegan todas juntas "acelera" para alcanzar.

**Qué hacer:** Verificá si el problema es consistente con un servidor de una región específica (ej: siempre pasa con el de Tokyo, no con el de São Paulo). Reportá a Konami con evidencia.

---

#### Problema local (descartable si el cable es bueno)

**Señal:** Gaps SOLO en PS5→server, con el server→PS5 normal

**Diagnóstico:** La PS5 o el cable no están enviando. Revisá cable, reiniciá PS5, probá otro puerto del modem.

---

#### Jitter alto sin gaps (inestabilidad general)

**Señal:** IAT muy variable (std dev > 30ms en flujo que debería ser ~33ms), sin gaps claros

**Diagnóstico:** Fluctuación de latencia en la ruta. El juego puede "tartamudear" visualmente aunque no pierda paquetes.

---

### Estadísticas de referencia (eFootball ~30 FPS sync)

| Métrica | Normal | Atención | Problema |
|---------|--------|----------|----------|
| IAT promedio (server→PS5) | 25-40 ms | 40-80 ms | >80 ms |
| Jitter (std dev IAT) | <10 ms | 10-30 ms | >30 ms |
| Gaps >200ms por hora | 0-2 | 3-10 | >10 |
| Gaps >1s por hora | 0 | 1-2 | >3 |

---

## 10. Deshacer el puente

```powershell
.\scripts\02_bridge_teardown.ps1
```

O manualmente:
1. Abrí `ncpa.cpl`
2. Click derecho sobre **"Network Bridge"** → **Delete** (Eliminar)
3. Windows restaura los adaptadores a su estado original
4. Reconectá el cable del modem directo al switch o a la PS5

---

## Flujo rápido de referencia

```
[Preparar]                              [Capturar]
 ncpa.cpl → crear bridge                03_capture.ps1 -PS5IP X.X.X.X
 PS5: probar conexión                    ↓ (jugar, anotar freezes con hora)
 01_bridge_setup.ps1                     Ctrl+C para detener

[Analizar]                              [Interpretar]
 04_analyze.py identificar               Ver resumen.txt
 → anotar IPs Konami                     Ver freeze_*.png
 04_analyze.py analizar                  Comparar con tabla de patrones
   --freezes "HH:MM:SS,..."
```
