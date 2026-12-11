# Enmienda 01 al prerregistro v1 · 11/12/2026

**Motivo.** Observaciones del docente a la tesis (ver `04-Proyecto/tesis/OBSERVACIONES-DOCENTE-2026-12.md`,
puntos 9 a 11 y 19): el problema general debe ser una sola pregunta y el objetivo general uno solo; «la H1 y la
H2 no van»; y los labs, la tesis y el paper deben ser congruentes. **Decisiones del estudiante (11/12/2026):**
eliminar las filas completas de PE2/OE2/H1 y PE3/OE3/H2, y quedarse como pregunta general con la sostenibilidad
del desempeño (la selección de la cascada pasa a ser solo un problema específico).

**Momento.** Ningún dato confirmatorio se ha abierto: las capturas de test de Putra, PhreshPhish (X1) y
Phish-IRIS (X2) siguen sin abrir, y los Labs 7 a 10 no se han ejecutado. La enmienda reduce el diseño antes de
ejecutar; no añade contrastes ni cambia umbrales de lo que queda. Se declara como desviación del prerregistro v1
(PRISMA/REFORMS: registro de enmiendas).

Esta tabla es la **fuente única** de la matriz nueva. Los Labs 2, 3, 4 y 11, la propuesta, la tesis y el paper
copian estos textos literalmente.

## 1. Matriz nueva

**PG.** ¿En qué medida el desempeño de la detección de phishing web y de la identificación de la marca
suplantada estimado en Putra con partición aleatoria se sostiene al controlar los atajos de metadatos, la fuga
por kit, el tiempo y la procedencia de los datos?

**OG.** Determinar en qué medida el desempeño de la detección de phishing web y de la identificación de la marca
suplantada estimado en Putra se sostiene al controlar los atajos, la fuga, el tiempo y la procedencia de los datos.

**HG [H]** (sin cambios en el texto, la métrica ni el umbral). El F1₀.₅ que estima la partición aleatoria de
Putra (P0) supera de forma significativa y relevante al F1₀.₅ del **mismo** detector de texto en el corpus externo
y posterior X1, con una diferencia media ≥ 0,05. Cubre las causas C3 (evaluación sin corte temporal ni externo) y,
de forma descriptiva, C4 (tasa base irreal): la AP a tasas base del 0,05 al 5 % en X1-test se informa como **VD
secundaria descriptiva**, sin contraste ni umbral.

| Código nuevo | Código anterior | Problema | Objetivo | Hipótesis / proposición / criterio | Causas |
|---|---|---|---|---|---|
| PE1 / OE1 / CR1 | igual | sin cambios | sin cambios | CR1 sin cambios | C1, C2 |
| PE2 / OE2 / **H1** | PE4 / OE4 / H3 | texto del antiguo PE4 | texto del antiguo OE4 | **H1a** (confirmatoria) = antigua H3a; **H1b** (exploratoria) = antigua H3b; textos, métricas y umbrales sin cambios | C5 |
| PE3 / OE3 / P1 + CR2 | PE5 / OE5 / P1 + CR2 | texto del antiguo PE5 | texto del antiguo OE5 | P1 y CR2 sin cambios | C6 |
| PE4 / OE4 / CR3 | PE6 / OE6 / CR3 | texto del antiguo PE6 | texto del antiguo OE6 | CR3 sin cambios | — |

**Eliminado.** Antiguo PE2/OE2 con H1 (H1a, H1b, H1c: caída por kit y por tiempo en Putra y corte temporal en
PhreshPhish) y antiguo PE3/OE3 con H2 (H2a: transferencia del test de P1 a X1-test; H2b: AP a π = 0,5 % frente al
modelo entrenado en PhreshPhish). Con ellos salen sus variables, métricas, umbrales (incluidos ΔF1₀.₅ ≥ 0,03 de
H1c y ΔF1₀.₅ ≥ 0,05 de H2a), notas de umbral exclusivas y filas de trazabilidad. **Atención: «H1» pasa a ser la
antigua H3.** Toda mención de H1 o H2 en sentido antiguo se elimina; toda H3 se renombra H1.

**Se mantienen** (los usan otras filas): las particiones P0, P1, P2′, P5, X1 y X2; P2′ sigue en P1 (prueba
interna de la cascada); X1 sigue en la HG.

## 2. Consecuencias en el análisis

- **Familia de Holm:** F = {HG, H1a}, con α = 0,05 (antes {HG, H1c, H2a, H2b, H3a}).
- **Hipótesis de conocimiento [H]:** HG y H1 (H1a confirmatoria, H1b exploratoria). **Proposición de diseño
  [P]:** P1. **Criterios:** CR1, CR2 y CR3.
- **Cobertura de causas:** C1 y C2 → PE1; C3 → HG; C4 → HG (descriptiva); C5 → PE2; C6 → PE3.
- **Veredicto global** (sustituye la regla del prerregistro v1, §7.5, que combinaba HG con H1c y H2a): depende solo de la HG. «Sobreestimación confirmada» si la HG se confirma; «sin sobreestimación» si no se confirma. La categoría «parcial» desaparece. H1a se informa aparte y no cambia el veredicto.
- Lo que antes se describía como «cinco hipótesis» pasa a ser **dos hipótesis (HG y H1) y una proposición (P1)**.
- **Réplica de Patil et al. (2026): retirada.** Sale del estudio la reproducción de su cifra: la partición D_Patil (70/15/15 por eTLD+1, SEED = 42), la variable de reproducción y su prueba de equivalencia (TOST ± 0,02), cuya referencia sale de las listas de referencias. Patil et al. (2026) se sigue citando como antecedente y como la cifra publicada que motiva la HG (F1 = 0,9528, obtenido con partición por dominio registrable), no como análisis del estudio. P0 sigue siendo la referencia de la partición aleatoria.

## 3. Nota de notación (11/12/2026)

Por la revisión de congruencia de la tesis (decisiones D1 y D11 del estudiante), se cambian tres nombres sin tocar
ningún contenido, métrica ni umbral:

- La proposición de diseño P1 se llama **PP1**. «P1» queda solo para la partición por grupo de kit con purga; donde
  esta enmienda dice «P1» en la columna de proposición (§1 y §2), léase PP1.
- Las fases de la cascada se llaman **fases 1-4** (en tablas, «fase 1» a «fase 4»), no «F1-F4», para no confundirlas
  con la métrica F1.
- La razón de consistencia del AHP se escribe **RC** (RC = CI / RI < 0,10), para no confundirla con los criterios
  CR1-CR3, que no cambian.
