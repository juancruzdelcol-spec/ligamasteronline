# Diagnóstico de Red · PS5

Single-page app para monitorear latencia, jitter y pérdida de paquetes en tiempo real.
Diseñada para detectar picos de conexión mientras jugás online (eFootball, etc.).

## Despliegue en Vercel

1. Subí este repo a GitHub (solo necesitás `index.html` en la raíz).
2. En [vercel.com](https://vercel.com), click **Add New → Project → Import Git Repository**.
3. Seleccioná el repo. Framework: **Other**. Root directory: `/`. Sin build command.
4. Click **Deploy**. En ~30 segundos tenés una URL pública (ej. `https://ps5-red.vercel.app`).

No hay backend, no hay dependencias, no hay build. Es un archivo HTML estático.

## Cómo abrir el navegador en la PS5

La PS5 tiene un navegador WebKit integrado, accesible por estos métodos:

**Método 1 — desde la PlayStation Store (más fácil):**
1. Abrí la PlayStation Store.
2. Buscá cualquier juego gratuito y entrá a su ficha.
3. Si el juego tiene un link externo (sitio web oficial), tocarlo abre el navegador.
4. Desde ahí podés escribir tu URL de Vercel en la barra de direcciones.

**Método 2 — desde configuración de red:**
1. Ajustes → Red → Configuración de red → Configurar → Wi-Fi o LAN de cable.
2. Avanzá hasta "Dirección del servidor proxy" → elegí **Usar**.
3. Ingresá cualquier IP/puerto inválido → guardá → cuando falle la prueba de red aparece
   un botón "Para más información visita..." que abre el navegador.
4. Cancelá la configuración de proxy después; solo necesitabas el navegador.

**Método 3 — link desde otra app:**
Algunas apps de streaming (YouTube, etc.) tienen links "Más información" que abren el navegador.

**Una vez en el navegador:**
- Escribí tu URL de Vercel en la barra de direcciones.
- Presioná **Iniciar** para comenzar el monitoreo.
- Dejá la página en primer plano mientras jugás en otra consola/TV,
  o usala desde la notebook en paralelo para no interrumpir el juego.

## Uso

| Botón | Acción |
|-------|--------|
| **▶ Iniciar** | Comienza el loop de pings (cada 2 s por defecto) |
| **■ Detener** | Pausa el monitoreo (los datos se conservan) |
| **↓ CSV** | Exporta todas las mediciones a un archivo CSV |
| **✕ Limpiar** | Borra la sesión actual de memoria y localStorage |

Los datos se persisten en `localStorage` automáticamente cada 10 mediciones.
Si recargás la página la sesión anterior se restaura.

## Configuración

Todos los parámetros están en el bloque `CONFIG` al inicio del `<script>` en `index.html`:

```js
var CONFIG = {
  endpoints: [...],          // URLs para medir latencia
  latencyThreshold: 100,     // ms — umbral de pico
  jitterThreshold:   30,     // ms — umbral de jitter
  lossThreshold:      5,     // %  — umbral de pérdida
  pingInterval:    2000,     // ms entre pings
  speedTestInterval: 300000, // ms entre tests de velocidad (5 min)
  jitterWindow:      20,     // mediciones para calcular jitter/pérdida
  requestTimeout:  5000,     // ms — timeout por request
  chartPoints:      120,     // puntos visibles en el gráfico
};
```

## Notas técnicas

- **Sin dependencias**: canvas 2D puro, fetch + Promise.race, cero CDNs.
- **CORS**: se usan endpoints con CORS abierto (Cloudflare CDN-CGI, Google DNS-over-HTTPS).
  Si un endpoint da error CORS, la app lo marca en naranja y sigue con los demás.
- **Background**: cuando la pestaña pierde el foco el navegador de la PS5 puede pausar
  los timers. La app detecta esto con `visibilitychange` y registra la pausa como evento.
- **Test de velocidad**: descarga 2 MB cada 5 minutos. No satura la red.
  Se puede ajustar `speedTestInterval` y `speedTestUrl` en CONFIG.
- **CSV**: incluye mediciones crudas, tests de velocidad y lista de anomalías con timestamps.
