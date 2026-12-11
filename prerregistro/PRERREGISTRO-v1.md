# PH01 · Auditoría de atajos y transferencia en Putra (prerregistro v1)

**Autor:** Arnold Jonatan Alvarado Giron
**Proyecto:** auditoría de atajos y transferencia en la detección multimodal de phishing web y en la identificación de la marca suplantada (dataset de Putra, 2023, Zenodo 10.5281/zenodo.8041387, CC BY 4.0)
**Fecha de registro:** 06/11/2026, con `git tag prerreg-v1`. Redactado el 03/11/2026.
**Ruta:** `04-Proyecto/experimentos/PH01-auditoria-putra/PRERREGISTRO.md`

> Este documento, `particiones.csv`, los scripts de partición y extracción y `SHA256SUMS` se versionan en el commit del tag `prerreg-v1`. Ese commit es **anterior** a abrir las capturas de test de Putra, X1 (PhreshPhish) y X2 (Phish-IRIS).
>
> Cualquier cambio posterior a los criterios se hará en un commit nuevo y fechado, y el resultado que se apoye en él se declarará como **análisis post hoc**.

**Estado: lo que ya se vio antes del registro**
- **Texto, URL, HTML de etiquetas y metadatos de Putra, completos.** Se usaron en el piloto del 31/10 y en la auditoría del 02/11. Por eso todo contraste textual *dentro* de Putra es **réplica**, no confirmación.
- La partición por kit antigua se evaluó en su test y luego se perdió. Se sustituye por la regla del §3, que no se ha evaluado.
- **Capturas de Putra:** se vieron cinco capturas legítimas a mano. No se ha entrenado ni evaluado ningún modelo de imagen.
- **X1:** solo metadatos (pies de los parquet, tamaños, fechas) y una estadística parcial de `target` y `date` en 18 553 filas del test. No se ha evaluado ningún modelo.
- **X2:** solo metadatos de Mendeley y DataCite.

---

## 1. Pregunta

¿En qué medida el desempeño de la detección de phishing web y de la identificación de la marca suplantada, estimado en Putra con partición aleatoria, se sostiene al controlar los atajos de metadatos, la fuga por kit, el tiempo y la procedencia?

La segunda parte del problema general (Lab 4, §1 y §3.1), qué configuración F1–F4 ejecutable en CPU ofrece el mejor compromiso entre desempeño robusto, coste y explicabilidad, se responde como validación del tratamiento (§7.3).

La primera parte es la condición de la que depende el tema. Si el desempeño se sostiene, la contribución se desplaza a la cascada en CPU. Si no se sostiene, la auditoría es el resultado principal. Las dos respuestas son publicables.

**Familia confirmatoria F** (Holm, α = 0,05, m = 5):

| Código | Hipótesis | Modalidad y modelo primarios | Datos que deciden (no vistos) |
|---|---|---|---|
| HG | F1₀.₅(test de P0) > F1₀.₅(X1-test) con el mismo modelo, Δ ≥ 0,05 | Texto del extractor propio, TF-IDF + LR | X1-test |
| H1c | En PhreshPhish, F1₀.₅(test aleatorio purgado) > F1₀.₅(test posterior purgado) con el mismo modelo, Δ ≥ 0,03 | Ídem | S_train y X1-test |
| H2a | F1₀.₅(test de P1) > F1₀.₅(X1-test) con el mismo modelo, Δ ≥ 0,05 | Ídem | X1-test |
| H2b | Con π = 0,5 %, AP(entrenado en Putra) < AP(entrenado en PhreshPhish, mismo n, extractor y modelo) | Ídem | Benchmark de PhreshPhish |
| H3a | top-1(SmolVLM-256M-Instruct, zero-shot) > top-1(sonda lineal ResNet-50 entrenada en Putra) en las 12 marcas comunes de X2, Δ ≥ 0,05 | Captura | X2 |

**Fuera de F**

| Tipo | Contrastes |
|---|---|
| Réplicas | H1a (P0 > P1), H1b (P0 > P2′) y la reproducción de Patil (TOST) |
| Exploratorios | H3b (marcas vistas frente a retenidas), las modalidades URL y HTML, la captura en HG, la fusión, el bloque infra, P3, P4, E-CPU (SmolVLM-500M en la GPU T4 de Kaggle; §7.3). Qwen2.5-VL-7B no se ejecuta: queda solo como referencia de magnitud (Ji y Kim, 2025) |
| Validación del tratamiento | La cascada (proposición P1 y CR2), con sus propios umbrales en el §7 |
| Criterio de cumplimiento del procedimiento | CR3 (OE6, comunicación): release y preprint con DOI y envío del manuscrito. No es un contraste ni entra en F; se verifica como hito (Lab 4, §3.2) |

## 2. Datos

**Putra**
- Zenodo 10.5281/zenodo.8041387, versión 1, CC BY 4.0, autor I Kadek Agus Ariesta Putra.
- `phishing.csv` (5 151 filas, 30 columnas), `not-phishing.csv` (5 244 filas, 29 columnas) y `brands.csv`, verificados por MD5 contra la API.
- SHA-256 en `~/datos/phishing-putra-zenodo-8041387/SHA256SUMS`, copiado al repositorio en el commit del tag.
- Las capturas `shot_js_off.jpg` y el `index.html.txt` de cada sitio se bajan por Range con `04-Proyecto/datos/phishing-putra/descargar_subconjunto.py`, verificados contra el CRC del ZIP y registrados en `MANIFIESTO.csv`.
- Fuera del repositorio (`.gitignore`).

**X1, PhreshPhish**
- Hugging Face `phreshphish/phreshphish`, revisión **eca603e0**, CC BY 4.0, «only for anti-phishing research».
- Columnas usadas: `url`, `html`, `label`, `target`, `date`.
- Se descargan los parquet indicados abajo a `~/datos/phreshphish-eca603e0/` (nunca a /tmp) y se leen por grupos de filas con pyarrow, guardando solo el texto extraído.
- **Elección de archivos:** antes de abrir el contenido se eligen los 3 parquet de train y los 3 de test con menor SHA-256(«ph01:» + nombre de archivo).
- **S_train:** 10 000 filas del train, estratificadas por mes × clase en proporción a su frecuencia, con semilla 20261106.
- **X1-test:** 10 000 filas del test con el mismo esquema.
- **Benchmark:** las listas `benchmark/` de la misma revisión para π = 0,5 % (m = 59, Dalton et al., 2025, p. 7; la Tabla 4 está en la p. 8). Si no existen, se aplica el respaldo del §6.

**X2, Phish-IRIS**
- Mendeley 10.17632/tk4fkswtj5.1, CC BY 4.0, 2018, solo capturas.
- Se usan las imágenes de las 12 marcas comunes con sitios en Putra: adobe, amazon, apple, boa → bankofamerica, chase, dhl, facebook, linkedin, microsoft, paypal, wellsfargo y yahoo.
- «other» solo entra en el AUROC de conjunto abierto (descriptivo). dropbox queda excluida.

**Unidad de análisis:** el sitio web (URL, HTML y captura). En X2, la imagen.

## 3. Particiones

Todo se genera con `particiones.py`. Versiones fijadas: sklearn 1.9.x, el commit del script y la lista PSL con su SHA-256. El archivo resultante `particiones.csv`, con `_id`, grupo y una columna por partición y por r, se versiona con su SHA-256. **El CSV manda sobre la descripción** si difieren.

### 3.1 Grupos de kit G (sobre Putra completo)

1. **Texto de agrupación:** `features.text`, que existe en los 10 395 sitios. Normalización: NFKC, minúsculas, correos → `<EMAIL>` y espacios colapsados. *(La agrupación queda congelada sobre este texto aunque el extractor propio cambie.)*
2. **Unidad base:** eTLD+1 según la PSL **con sección privada**. Las IP se toman literales.
3. **Aristas:**
   - mismo eTLD+1;
   - o coseno ≥ 0,95 entre vectores TF-IDF (palabras, `sublinear_tf=True`, `min_df=1`, ajustado sobre Putra completo, que es solo un agrupador y no un modelo);
   - o hash exacto del texto normalizado.
   - Los textos de menos de 20 caracteres solo se enlazan por hash exacto.
4. **Grupos:** G = componentes conexos.
5. **Ruptura de encadenamiento:** todo componente con más de 520 sitios (5 % del corpus) se reagrupa por **enlace completo** sobre sus eTLD+1. La distancia entre dos eTLD+1 es 1 − el coseno mínimo entre sus sitios, y el corte es 0,05. Cada subgrupo resultante es un grupo.
6. Se registran el tamaño y la composición por marca de los 10 grupos mayores.

### 3.2 Purga (se aplica a todo test interno)

Se elimina del test todo sitio con un vecino de coseno ≥ 0,95 (representación del punto 3.1) en el train de esa partición. Se informa cuántos sitios purga cada corrida.

**Respaldo prerregistrado:** si la purga elimina más del 10 % del test en la corrida r = 0, se vuelve a los componentes sin romper y el componente mayor se fija en train en todas las corridas, declarando la pérdida de representatividad.

### 3.3 Particiones de Putra (semilla base S = 20261106)

| Código | Regla | Corridas | Uso |
|---|---|---|---|
| P0 | `StratifiedShuffleSplit(test_size=0,3, random_state=S+r)` | r = 0…28 | HG, H1a, H1b |
| **P1** | `StratifiedGroupKFold(n_splits=10, shuffle=True, random_state=S+r)` sobre G; test = pliegues {0, 1, 2}; purga | r = 0…28; **r = 0 congelada** | H2a, H1a, H3a (train de la sonda), cascada |
| **P2′** | Temporal por clase: el train son los sitios con `scan_date` ≤ p70 de su clase y el resto es test; purga **de kit**, que quita del test todo sitio cuyo grupo G tiene miembros en train | Test fijo; 29 bootstrap del train (semilla S+r) | H1b; cascada |
| P3 | Temporal global, p70 de `scan_date` | Igual que P2′ | Sensibilidad |
| P4 | Ventana común del 01/01 al 17/04/2023, corte en el p70 de la ventana | Igual que P2′ | Sensibilidad (sin los legítimos anteriores a 2023) |
| P5 | Las 57 marcas con 20 sitios o más (de una sola marca) se reparten en 5 pliegues por orden de SHA-256(«ph01-marca:» + id). En cada pliegue el test son los phishing de esas marcas (un sitio con varias marcas va a test si alguna está retenida) más los legítimos de test de P1 r = 0; se purga del train todo sitio de un grupo G presente en el test | 5 pliegues | H3b |
| D_Patil | 70/15/15 por eTLD+1, estratificado por la etiqueta mayoritaria del dominio, SEED = 42 (Patil et al., 2026, Tabla 3 y Sec. 4.2, pp. 8-10) | 1 | Reproducción |

**Reloj de partición.** `scan_date` es el reloj de P2′, P3 y P4, **nunca un predictor**. Justificación (V, 03/11/2026, `reloj_scan_date.py`): entre los 1 465 legítimos con `scan_date` anterior a 2023, el 97,5 % de los certificados TLS estaba vigente en su `scan_date`, y solo el 14,1 % lo habría estado el 15/04/2023. `scan_date` es, por tanto, el instante de captura. `_id` codifica la carga en la base y nunca se usa como tiempo.

**Validación interna.** `StratifiedGroupKFold(5)` por G dentro de cada train, para hiperparámetros, umbral y τ. La validación temporal es el último 15 % del train de P2′ por `scan_date`.

### 3.4 Particiones de X1

| Contraste | Regla |
|---|---|
| H1c | Para cada r: train = 70 % aleatorio estratificado de S_train (semilla S+r); A = el 30 % restante; B = X1-test. A y B se purgan con coseno ≥ 0,95 contra el train de r |
| HG y H2a | El modelo de P0 r (HG) o de P1 r (H2a) se evalúa en X1-test, purgado contra el train de Putra correspondiente |
| H2b | El modelo A es el de P1 r; el modelo B se entrena con el train de H1c en la corrida r, que tiene el mismo n que el train de P1 r (si difieren, se submuestrea al menor) |

## 4. Extracción

**Lectura segura**
- El HTML se lee como bytes y texto con selectolax (respaldo: lxml), **sin red y sin JavaScript**.
- Nunca se abre en un navegador, no se extraen los `.js` y no se visita ninguna URL.

**Texto visible (extractor propio, común a Putra y X1)**
1. Se eliminan `script`, `style`, `noscript` y `template`.
2. Se toma el texto de los nodos y se añaden `title`, `alt`, `placeholder` y `value` de los `input`.
3. NFKC, minúsculas, espacios colapsados.
4. Correos → `<EMAIL>`, URL → `<URL>`.
5. Se trunca a 20 000 caracteres.

**Etiquetas HTML**
- Secuencia de nombres de etiqueta en orden de documento, truncada a 5 000.
- Su TF-IDF de n-gramas 1-3 se usa en la modalidad HTML (secundaria). Sus 5-gramas se usan en el Jaccard de la auditoría.

**URL**
- Se quitan la query y el fragmento.
- Correos → `<EMAIL>`, también tras una doble decodificación de la URL; base64 que decodifica a un correo → `<EMAIL_B64>`.

**Captura**
- `shot_js_off.jpg` de 1920 × 995. Para ResNet-50 se reescala a 224 × 224 completa, con *letterbox* y sin recorte.
- Para SmolVLM se usa el procesador por defecto del modelo.
- pHash de 64 bits.

**Puerta del extractor (13/11/2026).**
- Si para esa fecha no está el `index.html.txt` de al menos el 95 % de los sitios de phishing de Putra, el texto de Putra en HG, H2a y H2b será `features.text` y el de X1 el del extractor propio. La asimetría se declara como amenaza de constructo y no cambia ningún umbral.
- `features.text` se usa en todo caso para la reproducción de Patil y para los grupos G.

**Ausencia de captura**
- Se calcula la AUC del indicador «sin captura» frente a la clase, con CV agrupada por G.
- Si es ≥ 0,60, se informan dos análisis: caso completo y el *missing modality test* de Sem08, diap. 62. El primario es el de caso completo.
- H3a exige como mínimo 20 capturas de train por cada una de las 12 marcas comunes. Una marca que no llegue sale de H3a, y se declara.

## 5. Conjuntos de características (fijados antes de mirar)

| Bloque | Contenido | Uso |
|---|---|---|
| **Primario** | Texto visible (extractor propio), URL sin query y etiquetas HTML | **Decide** HG, H1c, H2a y H2b (solo texto) |
| **Infra** | whois (fechas y edad del dominio, nunca `whois_raw_text`), TLS (emisor, protocolo, estado, vigencia), IP, ASN, ISP, país, `protocol`, `assets_downloaded`, `language`, indicadores de huecos | Solo ablación. PhreshPhish no tiene este bloque |
| **Prohibido** | `_id` y su instante, `folder_path`, `scan_date` como rasgo, `brands` (solo existe en phishing), orden y número de ZIP, nombre de archivo | Nunca entra en un modelo. Un *assert* lo comprueba en cada pipeline |

**Regla de legitimidad (CR1a).** Un atributo es **prohibido** si cumple alguna de estas condiciones:
- no estaría disponible al predecir sobre un sitio nuevo;
- codifica el proceso de recolección o de etiquetado (L2, Kapoor y Narayanan, 2023, p. 5).

Es **infra** si está disponible pero depende de servicios externos o falta en X1. Lo demás es primario.

La AUC global ≥ 0,80 solo **marca** columnas para revisarlas; no decide.

## 6. Modelo y medición

**Modelo primario**
- `TfidfVectorizer` de palabras 1-2, `sublinear_tf=True`, `min_df=2`, `max_features=200 000`, seguido de `LogisticRegression` con `solver="liblinear"` y `class_weight="balanced"`.
- C ∈ {0,1; 1; 10} por validación interna.
- El umbral maximiza F1₀.₅ en la validación interna y se congela.
- Todo dentro de un `Pipeline`, ajustado solo en train.

**Secundarios**
- URL: n-gramas de caracteres 2-5 + LR.
- Etiquetas HTML + LR.
- LinearSVC.
- LightGBM sobre rasgos tabulares de URL y HTML.
- MiniLM + SVM-RBF (reproducción de Patil; variante de MiniLM según su código o, si no consta, `all-MiniLM-L6-v2`, declarada).

**Marca**
- **Sonda lineal:** embeddings de 2048 dimensiones de ResNet-50 (torchvision IMAGENET1K_V2) y `LogisticRegression` multinomial con C = 1. Se entrena con 87 clases: las 86 marcas, usando solo sitios de una marca, más «otra» = legítimos de train de P1 r = 0. Son 29 réplicas por bootstrap del train.
- **SmolVLM-256M-Instruct** (Apache-2.0):
  - en CPU fp32, decodificación voraz, `max_new_tokens = 10`;
  - pregunta fija: «¿Qué marca suplanta o muestra esta página? Responde solo con un nombre de esta lista o "otra": …»;
  - la salida se normaliza (minúsculas, sin espacios ni signos) y se mapea por coincidencia exacta y luego por el alias de `brands.csv`. Lo que no mapea → «otra».

**Fuente de variación declarada.**
- Las semillas no cambian los modelos convexos. Cada corrida r varía la partición (P0, P1) o el bootstrap del train (P2′, sondas).
- El VLM es determinista: su variabilidad solo viene del remuestreo de sitios.

**Métricas**
- **Primaria:** F1₀.₅ = 2·Prec₀.₅·TPR / (Prec₀.₅ + TPR), con Prec₀.₅ = TPR / (TPR + FPR).
- **Secundarias descriptivas:** F1 observado, MCC y AUC-ROC.
- **AP_π** = Σₙ (Rₙ − Rₙ₋₁)·Pₙ sobre las listas de benchmark. **Respaldo** si las listas no existen: 59 submuestras de X1-test con todos los positivos y negativos reponderados por w = (1 − π)·n_pos / (π·n_neg).
- **top-1** = (1/N)·Σ 1[ŷ = y].
- **Descriptivas:** F1 macro por marca y AUROC de «otra» con la confianza máxima.

**Incertidumbre**
- Media ± DE entre las 29 corridas, e IC 95 % de P(A>B) por bootstrap percentil (B = 2 000) sobre las corridas.
- En los tests fijos, IC 95 % BCa (Efron, 1987) por bootstrap pareado de sitios (B = 2 000).

**Coste (cascada).**
- Latencia de reloj por sitio en el i5-8250U con 4 hilos de torch y MemoryMax = 2G, tras 20 sitios de calentamiento, sobre 500 sitios: media y p95.
- RSS pico por fase.
- Toda la inferencia de la cascada y toda medición de latencia, RAM y coste se hacen en el i5-8250U. Ninguna cifra medida en Kaggle entra en estos criterios.

**Entorno de entrenamiento y precómputo: Kaggle** (decidido el 03/11/2026; no es entorno de despliegue).
- **Cuenta del estudiante, verificada el 03/11/2026:** GPU NVIDIA Tesla T4 de 16 GB e internet habilitados; un notebook previo con `enable_gpu=true` se completó el 09/10/2026.
- **Usos:** ajustar la sonda lineal ResNet-50, calcular los embeddings de MiniLM y repetir los entrenamientos de las 29 corridas si en CPU no da el tiempo. Los modelos y las salidas se bajan al portátil.
- **Condiciones:** notebooks privados y versionados, con la imagen Docker fijada por su digest sha256; un dataset privado de Kaggle con **solo las capturas** (nunca los HTML, que contienen kits de phishing); semillas fijas (las del §3).
- **Evidencia de entorno (REFORMS M2):** de cada ejecución se registran el digest de la imagen Docker, la versión del notebook, el tipo de GPU y la fecha.
- **Kaggle acelera, no es dependencia. Respaldo:** si no está disponible, la sonda lineal y los embeddings se calculan en CPU, con más tiempo.
- **Cuota NV:** la cuota semanal de GPU (unas 30 h según la política habitual de Kaggle) no está verificada; se registra antes de usarla.

**Micro-benchmark previo al tag.**
- Veinte sitios **de train** de P1 r = 0 con SmolVLM-256M, ResNet-50 y Qwen2.5-1.5B-Instruct en GGUF Q4.
- Latencias y RSS en `microbench.json`, en el commit del tag. **No** se usan como umbrales.
- Si SmolVLM-256M supera los 10 s por imagen, F3 se evalúa sobre una submuestra estratificada de 1 500 sitios del test de P1 r = 0 (declarado).

**Regla de MiniLM (03/11/2026):** Kaggle puede calcular los embeddings de *entrenamiento*; los que alimentan la inferencia y la medición de la cascada se recalculan en CPU, y se comprueba la equivalencia en 200 sitios (coseno ≥ 0,999). A Kaggle solo sube el texto visible ya extraído y con la PII enmascarada, nunca el HTML.

## 7. Auditorías y reglas de decisión

### 7.1 Auditorías (OE1, criterio CR1)

| Ítem | Medida | Criterio |
|---|---|---|
| CR1a | Tabla de las 30 columnas con categoría, AUC global (CV de 5 pliegues por G, semilla 20261106) y AUC intra-día (media ponderada en los 179 días con las dos clases) | 100 % clasificadas; 0 columnas prohibidas o infra en el bloque primario (*assert*) |
| CR1b | Pares train-test en P1 r = 0…28 tras la purga, con tres representaciones: coseno ≥ 0,95 en el texto del **extractor propio**, Hamming ≤ 6 en pHash y Jaccard ≥ 0,90 en 5-gramas de etiquetas. Fracción purgada | 0 pares en las tres. Si aparecen pares en pHash o Jaccard, esos sitios se purgan también, se cuentan y se informa la sensibilidad. Fracción purgada ≤ 10 % (si no, se aplica el respaldo del §3.2) |
| CR1c | Recall del enmascarado en 200 **instancias** de PII, con al menos 50 de URL y base64, revisadas a mano | Límite inferior de Wilson al 95 % ≥ 0,95 |
| CR1d | La fecha del commit del tag es anterior al primer registro de acceso a las capturas de test, a X1 y a X2 (log de los scripts) | Requisito |
| Diagnóstico | AUC de `_id` estratificada por día de `scan_date`; AUC del indicador «sin captura» | Descriptivo |

### 7.2 Regla de decisión de la familia F

Una hipótesis de F se declara **confirmada** si se cumplen las tres condiciones:
1. **Holm** (α = 0,05, m = 5). El p unilateral sale del t remuestreado corregido de Nadeau y Bengio (2003) en HG, H1c, H2a y H2b. En H3a sale del bootstrap pareado por sitio (proporción de réplicas con Δ ≤ 0).
2. **Significancia.**
   - En HG, H1c, H2a y H2b se aplica la P-crit de Bouthillier et al. (2021, pp. 8-9; ap. C.6, p. 16): límite inferior del IC 95 % de P(A>B) > 0,5 y límite superior > 0,75. Es **pareada** en HG, H1c y H2a (mismo modelo o mismo train por r) y **no pareada** 29 × 29 en H2b.
   - En H3a: límite inferior del IC 95 % de Δtop-1 > 0.
3. **Magnitud.** Δ medio ≥ 0,05 (HG, H2a, H3a) o ≥ 0,03 (H1c). H2b no tiene umbral de magnitud.

Si una hipótesis no se confirma, se informa como **no confirmada**, con su IC. No se reformula.

### 7.3 Réplicas y validación del tratamiento

- **H1a y H1b:** P-crit no pareada, sin Holm.
- **Reproducción de Patil:** TOST con margen ± 0,02 frente al F1 de 0,9528 en D_Patil.
- **H3b:** P-crit no pareada, exploratoria.
- **E-CPU, coste de la restricción a CPU (exploratorio).** SmolVLM-500M-Instruct en zero-shot en la GPU T4 de Kaggle, sobre las mismas capturas de las 12 marcas comunes de X2 (Phish-IRIS) que usa H3a. Se informa Δtop-1 = top-1(500M, GPU) − top-1(256M, CPU), con IC 95 % por bootstrap pareado por imagen. Queda fuera de la familia F y de Holm, fuera del Pareto y del AHP-TOPSIS, y no tiene umbral. Su latencia se rotula «GPU Kaggle (T4)» y no se compara con las de CPU. La respuesta es útil en cualquier sentido: dice cuánto se pierde por exigir CPU.
- **Cascada (P1), sobre el test de P1 r = 0 y el de P2′:**

| Criterio | Umbral |
|---|---|
| No inferioridad | Límite inferior del IC 95 % BCa de F1₀.₅(cascada) − F1₀.₅(mejor unimodal) > −0,01 |
| Latencia | Media ≤ 3,2 s y p95 ≤ 20 s |
| Fracción escalada | ≤ 0,20 |
| RSS | ≤ 2 GiB por fase |
| Fidelidad | Límite de Wilson ≥ 0,85 en 100 explicaciones anotadas a ciegas de la configuración |
| Concordancia | κ ≥ 0,61 con un segundo anotador en 30 de ellas |

- **CR2:**
  - CR < 0,10 por matriz y decisor;
  - el mismo primer puesto en SAW (pesos AHP, agregados con AIJ) y en TOPSIS;
  - el primer puesto se mantiene en ≥ 90 % de las perturbaciones de ±10 % de cada peso;
  - la rejilla global de paso 0,05 (10 626 vectores) es descriptiva;
  - toda la selección se hace en validación, nunca en test.

### 7.4 Justificación de los umbrales

**Con fuente**

| Umbral | Fuente |
|---|---|
| P-crit y k = 29 | Bouthillier et al. (2021): regla del IC en la p. 8 y en el ap. C.6, p. 16; γ = 0,75 en la p. 9; k = 29 en el ap. C.3, p. 16 |
| CR < 0,10 | Borrego et al. (2025), p. 7 |
| Latencia media ≤ 3,2 s | PhishLLM con GPT-3.5 en línea (Liu et al., 2024, Tabla 3, p. 9): se exige a la CPU local lo mismo que al referente en línea |
| κ ≥ 0,61 | Concordancia «sustancial» de Landis y Koch (1977) |
| RSS ≤ 2 GiB | Requisito del equipo |

**Parámetros del tesista** (no salen de una norma):

| Umbral | Justificación |
|---|---|
| **0,05 de F1₀.₅** (HG, H2a) | A F1 de 0,95, cinco puntos duplican los errores (de 5 a 10 por cada 100 decisiones a prevalencia 0,5), y el analista lo nota. **No** se fijó por debajo de las caídas publicadas para facilitar la confirmación |
| **0,03** (H1c) | El desfase temporal dentro de PhreshPhish es de meses, y 0,03 equivale a unos 60 % más errores a F1 de 0,95 |
| **0,05 de top-1** (H3a) | Una marca más acertada por cada 20 capturas: por debajo de eso, el coste del VLM en CPU no compensa |
| **−0,01** (no inferioridad) | Un punto de F1₀.₅ es menos de lo que se gana al verificar la marca frente al dominio en los casos de dominios confiables |
| **p95 ≤ 20 s y fracción escalada ≤ 0,20** | La media sola se puede manipular eligiendo τ. Referencia de orden de magnitud, no fuente del 0,20: PhishLens evitaría invocar al LLM en el 80,55 % de los casos externos (Nandhini et al., 2026, resumen) |
| **Fidelidad ≥ 0,85 (límite de Wilson)** | Con n = 100 equivale a observar 92 aciertos o más. Una explicación que inventa evidencia en más de 1 de cada 10 casos no le sirve al analista |
| **Recall de PII ≥ 0,95** | Es una puerta de publicación. Con 200 instancias exige 197 aciertos o más |
| **Purga ≤ 10 %, 520 sitios, coseno ≥ 0,95 y TOST ± 0,02** | Fijan cuándo la partición sigue siendo representativa y cuándo una reproducción es equivalente |

**Referencias de magnitud que no son umbral:**
- F1 de 0,9528 (Patil et al., 2026, Tabla 5, p. 14);
- AP de 0,5825 (Dalton et al., 2025, Tabla 4, p. 8);
- 91,97 % (Ji y Kim, 2025, Tabla 4, p. 8).

**Ninguna cifra del piloto ni de la auditoría** del 31/10 o del 02/11 se usa como umbral.

### 7.5 Veredicto y consecuencias

| Veredicto | Condición | Consecuencia |
|---|---|---|
| **Sobreestimación confirmada** | HG y al menos una de H2a o H1c confirmadas | La auditoría es la contribución central. La cascada se presenta como la respuesta de diseño |
| **Sobreestimación parcial** | Solo HG, o solo H2a o H1c | Se informa qué factor (procedencia o tiempo) explica la caída, y se declara el otro como no confirmado |
| **Sin sobreestimación** | HG no confirmada | El desempeño sobre Putra se sostiene fuera de distribución en texto. La contribución se desplaza a la marca (H3a) y a la cascada en CPU |
| H3a confirmada o no | — | Decide si F3 entra en la configuración recomendada o queda como explicación auxiliar |

## 8. Desviaciones y puertas previstas

- **Puerta del extractor el 13/11** (§4).
- **Puerta de la purga:** más del 10 % activa el respaldo del §3.2.
- **Listas de benchmark ausentes:** se usa el respaldo por reponderación del §6.
- **Capturas insuficientes por marca:** la marca sale de H3a.
- **Micro-benchmark** por encima de 10 s por imagen: submuestra de 1 500.
- **Cuota o disponibilidad de Kaggle:** la sonda lineal y los embeddings se calculan en CPU, con más tiempo (respaldo del §6). La cuota se registra antes del primer uso.
- Cualquier otra desviación se registra en `DESVIACIONES.md`, con fecha, motivo y efecto, y los resultados afectados se marcan como post hoc.

## 9. Lo que este prerregistro NO dice

- **No** confirma nada sobre texto dentro de Putra: ese texto ya se exploró. H1a y H1b son réplicas.
- **No** evalúa la cascada completa en ningún externo: ninguno tiene URL, HTML y captura a la vez. Su validez externa es por componentes.
- **No** dice nada de marcas peruanas: Putra no las tiene. El conteo de `target` en PhreshPhish es descriptivo.
- **No** mide la implantación en un SOC (FEDS: trabajo futuro) ni la robustez frente a ataques adversarios.
- **No** garantiza que la etiqueta de marca de Putra sea independiente de las palabras clave del texto. Esa amenaza de constructo se declara.
- Un resultado «sin sobreestimación» **no** prueba que Putra esté libre de fuga. Solo dice que, con los controles declarados, la caída no alcanza el umbral relevante.
