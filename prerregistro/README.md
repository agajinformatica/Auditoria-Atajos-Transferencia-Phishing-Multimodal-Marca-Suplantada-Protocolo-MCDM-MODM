# Prerregistro

| Archivo | Contenido | Fecha |
|---|---|---|
| [`PRERREGISTRO-v1.md`](PRERREGISTRO-v1.md) | Pregunta, datos, particiones, extracción, modelos, métricas, umbrales y reglas de decisión | Redactado el 03/11/2026; registrado el 06/11/2026 |
| [`ENMIENDA-01.md`](ENMIENDA-01.md) | Reducción del diseño antes de abrir ningún dato confirmatorio y nota de notación | 11/12/2026 |

Los dos documentos quedaron congelados el 11/12/2026 con la etiqueta `prerreg-v1` del repositorio de trabajo de la tesis. Aquí se publican sin cambios de contenido; solo se sustituyó la ruta absoluta de la carpeta local de datos por `~/datos/…`.

## Cómo leerlos juntos

El prerregistro v1 conserva los códigos con que se registró. La Enmienda 01 es la clave de lectura vigente y **manda sobre el v1** en todo lo que modifica:

| En el prerregistro v1 | Vigente tras la Enmienda 01 |
|---|---|
| Familia confirmatoria de cinco hipótesis (§1, §7.2) | F = {HG, H1a}, con Holm a α = 0,05 |
| Hipótesis de caída por kit y por tiempo y de transferencia desde P1 (§1) | Eliminadas, con sus umbrales |
| Hipótesis de marca (§1, §6) | H1: H1a confirmatoria y H1b exploratoria, sin cambios de texto, métrica ni umbral |
| Proposición de diseño «P1» (§1, §7.3) | PP1; «P1» nombra solo la partición por grupo de kit con purga |
| Fases de la cascada abreviadas con «F» y su número (§1, §6) | Fases 1-4, para no confundirlas con la métrica F1 |
| Razón de consistencia «CR» del AHP (§7.3, §7.4) | RC; CR1-CR3 son los criterios de éxito y de cumplimiento |
| Veredicto en tres categorías (§7.5) | Depende solo de la HG: «sobreestimación confirmada» o «sin sobreestimación» |
| Reproducción de una cifra publicada con prueba de equivalencia (§3.3, §7.3) | Retirada del estudio |

Se mantienen sin cambios las particiones P0, P1, P2′, P5, X1 y X2, la métrica primaria F1₀.₅, los umbrales de lo que queda y los criterios CR1, CR2 y CR3. La versión legible por máquina del protocolo vigente está en [`../configuracion/protocolo.yaml`](../configuracion/protocolo.yaml).

## Rutas citadas

Las rutas `04-Proyecto/…` y las menciones a «Lab», «propuesta» y «Sem» de ambos documentos remiten al repositorio de trabajo de la tesis y al material del curso, que no forman parte de este repositorio. La correspondencia con este repositorio es:

| Ruta citada | Ruta aquí |
|---|---|
| `04-Proyecto/datos/phishing-putra/descargar_subconjunto.py` | [`../datos/putra/descargar_subconjunto.py`](../datos/putra/descargar_subconjunto.py) |
| `04-Proyecto/experimentos/PH01-auditoria-putra/` | [`../experimentos/ph01-auditoria-putra/`](../experimentos/ph01-auditoria-putra/) |
| `reloj_scan_date.py` | [`../experimentos/ph01-auditoria-putra/reloj_scan_date.py`](../experimentos/ph01-auditoria-putra/reloj_scan_date.py) |
| `particiones.py`, `particiones.csv`, `microbench.json` | Pendientes: se publicarán con la etiqueta `prerreg-v1.1`, antes de abrir ningún dato confirmatorio |
| `DESVIACIONES.md` | Se creará con la primera desviación que haya que registrar |
