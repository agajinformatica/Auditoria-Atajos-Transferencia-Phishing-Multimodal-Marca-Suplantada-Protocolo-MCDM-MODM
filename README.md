# Auditoría de atajos y transferencia en la detección multimodal de phishing web y en la identificación de la marca suplantada

[![Python](https://img.shields.io/badge/Python-3.14-blue?logo=python)](https://www.python.org/)
[![Licencia del código](https://img.shields.io/badge/C%C3%B3digo-MIT-green)](LICENSE)
[![Licencia de los datos](https://img.shields.io/badge/Datos-CC%20BY%204.0-lightgrey)](#licencia)
[![Estado](https://img.shields.io/badge/Estado-Proyecto%20de%20tesis-orange)](#estado-y-resultados)

Repositorio oficial del código, los scripts de datos y el material suplementario de la tesis:

> A. J. Alvarado Giron, **«Auditoría de atajos y transferencia en la detección multimodal de phishing web y en la identificación de la marca suplantada»**, proyecto de tesis de maestría, 2026.
>
> Maestría en Inteligencia Artificial, Unidad de Posgrado, Facultad de Ingeniería de Sistemas e Informática, Universidad Nacional Mayor de San Marcos (UNMSM), Lima, Perú.

> ⚠️ **Alcance.** Este repositorio documenta un **diseño prerregistrado** y un piloto exploratorio. Ninguna hipótesis se ha contrastado todavía: las cifras que aquí aparecen son exploratorias, no son umbrales y no estiman el desempeño de ningún detector en producción. La cascada asiste al analista de seguridad; no sustituye su criterio.

---

## Tabla de contenidos

- [Descripción general](#descripción-general)
- [Arquitectura](#arquitectura)
- [Datos](#datos)
- [Protocolo híbrido MODM-MCDM](#protocolo-híbrido-modm-mcdm)
- [Estado y resultados](#estado-y-resultados)
- [Configuración experimental](#configuración-experimental)
- [Instalación](#instalación)
- [Uso](#uso)
- [Estructura del repositorio](#estructura-del-repositorio)
- [Ética y gobernanza de datos](#ética-y-gobernanza-de-datos)
- [Licencia](#licencia)
- [Cita](#cita)

---

## Descripción general

La detección de phishing web suele evaluarse con particiones aleatorias de un único corpus. Esas estimaciones pueden estar infladas por metadatos que delatan la clase, por kits repetidos a ambos lados de la partición, por el tiempo y por una proporción de clases irreal. La tesis pregunta **en qué medida el desempeño de la detección de phishing web y de la identificación de la marca suplantada estimado en Putra con partición aleatoria se sostiene al controlar los atajos de metadatos, la fuga por kit, el tiempo y la procedencia de los datos**.

El artefacto tiene dos partes: un **protocolo de evaluación auditado** (grupos de kit, purga, bloque de rasgos permitido y F1 a prevalencia fija, F1₀.₅) y una **cascada de cuatro fases** ejecutable en procesador central (CPU), cuya configuración se elige con un **protocolo híbrido MODM-MCDM** en lugar de dejarla al criterio del investigador.

| Fase | Tarea | Candidatos | Ajuste |
|---|---|---|---|
| **Fase 1** | Triaje por URL | Sin filtro · n-gramas de caracteres 2-5 de la URL + regresión logística (LR) | 29 corridas; umbral en validación interna |
| **Fase 2** | Clasificación (phishing o legítimo, y marca: 86 + «otra») | TF-IDF + LR · MiniLM + SVM · sonda lineal ResNet-50 · fusión tardía | 29 corridas; C ∈ {0,1; 1; 10} en validación interna |
| **Fase 3** | Verificación marca-dominio con un modelo de visión y lenguaje (VLM) | Ninguno · SmolVLM-256M-Instruct en CPU | Sin entrenamiento (*zero-shot*) |
| **Fase 4** | Explicación de los casos inciertos con un modelo de lenguaje (LLM) | Ninguno · Qwen2.5-1.5B-Instruct (GGUF Q4) | Sin entrenamiento; solo la fracción escalada |

- **Espacio factorial:** 2 × 4 × 2 × 2 = **32 configuraciones**. Cada fase se infiere una sola vez por sitio y se guarda en caché; las 32 se combinan después sin volver a inferir.
- **Métrica primaria:** F1₀.₅ = 2·Prec₀.₅·TPR / (Prec₀.₅ + TPR), con Prec₀.₅ = TPR / (TPR + FPR).
- **Hipótesis:** una hipótesis general (HG) y una específica (H1: H1a confirmatoria y H1b exploratoria); una proposición de diseño (PP1) sobre la cascada, y tres criterios (CR1-CR3). La familia confirmatoria es {HG, H1a}, con corrección de Holm a α = 0,05. El veredicto global depende solo de la HG.

| Código | Enunciado | Datos que deciden | Umbral |
|---|---|---|---|
| **HG** | El F1₀.₅ que estima la partición aleatoria de Putra (P0) supera al del mismo detector de texto en el corpus externo y posterior X1 | X1-test | ΔF1₀.₅ medio ≥ 0,05 |
| **H1a** | top-1(SmolVLM-256M-Instruct, *zero-shot*) > top-1(sonda lineal ResNet-50 entrenada en Putra) en las 12 marcas comunes de X2 | X2 | Δtop-1 ≥ 0,05 |
| **H1b** | Recall binario en marcas vistas (P1) > en marcas retenidas (P5) | P1 y P5 | Exploratoria, sin umbral |
| **PP1** | La cascada no es inferior en F1₀.₅ a la mejor modalidad aislada, con latencia, memoria y fidelidad dentro de umbral | Tests internos de P1 y P2′ | Margen −0,01; media ≤ 3,2 s; p95 ≤ 20 s |

<img src="docs/figuras/problema-y-propuesta.png" width="800"/>

### Contribuciones

1. Un protocolo de evaluación auditado y reproducible para Putra: regla de legitimidad de los atributos, grupos de kit, purga, particiones por kit y por tiempo y F1 a prevalencia fija, con sus huellas criptográficas.
2. Un diseño prerregistrado, con su enmienda, que fija hipótesis, particiones, métricas y umbrales antes de abrir los datos que deciden ([`prerregistro/`](prerregistro/)).
3. Una cascada de cuatro fases para equipos de seguridad sin procesadores gráficos, seleccionada entre 32 configuraciones con frente de Pareto, pesos AHP y TOPSIS.
4. Un piloto exploratorio (PH01) reproducido cifra a cifra, con sus scripts y salidas ([`experimentos/ph01-auditoria-putra/`](experimentos/ph01-auditoria-putra/)).

---

## Arquitectura

```
 ┌───────────────────────── PROTOCOLO DE EVALUACIÓN AUDITADO ─────────────────────────┐
 │ Putra (10 395 sitios) ─► Auditoría de 30 columnas ─► Grupos de kit G ─► Purga      │
 │                          (legítima/infra/prohibida)   (eTLD+1, coseno   (coseno    │
 │                                                        ≥ 0,95, hash)     ≥ 0,95)   │
 │ Particiones:  P0 aleatoria │ P1 por kit │ P2′ temporal por clase │ P5 marcas       │
 │ Externos:     X1 PhreshPhish (texto, posterior)  │  X2 Phish-IRIS (capturas, 2018) │
 └──────────────────────────────────────────┬─────────────────────────────────────────┘
                                            ▼
 ┌──────────────────────────── CASCADA DE CUATRO FASES (CPU) ─────────────────────────┐
 Sitio ──► Fase 1 Triaje ──► Fase 2 Clasificación ──► Fase 3 VLM ──► Fase 4 LLM
           sin filtro /       TF-IDF+LR, MiniLM+SVM,   ninguno /      ninguno /
           URL + LR           sonda ResNet-50,         SmolVLM-256M   Qwen2.5-1.5B
           (2)                fusión tardía (4)        (2)            (2)
           └── decide los casos claros; escala los inciertos con el umbral τ ──┘
 └──────────────────────────────────────────┬─────────────────────────────────────────┘
                                            ▼
                Métricas por configuración → CSV (32 configuraciones × 5 criterios)
                                            ▼
 ┌──────────────────────────────── SELECCIÓN MODM-MCDM ───────────────────────────────┐
 │ Frente de Pareto → pesos AHP (RC < 0,10) → SAW frente a TOPSIS                     │
 │ → sensibilidad de ±10 % en cada peso → criterio CR2                                │
 └────────────────────────────────────────────────────────────────────────────────────┘
                          S1 (óptima)               S2 (robusta)
```

Cada fase decide los casos confiados y escala los inciertos a la siguiente. La fase 3 compara la marca que muestra la captura con el dominio registrable (eTLD+1), una señal que no depende de fechas ni de kits. Toda la selección se hace con métricas de validación, nunca de prueba.

<img src="docs/figuras/flujo-metodologico.png" width="800"/>

<img src="docs/figuras/trazabilidad-metodologica.png" width="800"/>

---

## Datos

El estudio usa tres corpus públicos. Ninguno se redistribuye aquí.

| Conjunto | Fuente | Licencia | Tamaño usado | Periodo | Papel |
|---|---|---|---:|---|---|
| **Putra** | Zenodo [10.5281/zenodo.8041387](https://doi.org/10.5281/zenodo.8041387), versión 1 | CC BY 4.0 | 10 395 sitios | 2018-2023 | Auditoría, particiones P0, P1, P2′ y P5 |
| **X1, PhreshPhish** | Hugging Face `phreshphish/phreshphish`, revisión `eca603e0` | CC BY 4.0, solo investigación antiphishing | 10 000 filas | Sep.-dic. de 2025 | HG (externo y posterior) |
| **X2, Phish-IRIS** | Mendeley [10.17632/tk4fkswtj5.1](https://doi.org/10.17632/tk4fkswtj5.1) | CC BY 4.0 | ≤ 1 452 imágenes | 2018 | H1a (12 marcas comunes) |

### Embudo de Putra

| Paso | Resultado |
|---|---|
| Registro de Zenodo | ZIP por lotes de 500 sitios, 38,5 GB en total |
| Descarga por peticiones HTTP Range | 20 780 miembros, 0 errores (03/11/2026) |
| Archivos de metadatos | `phishing.csv` (5 151 × 30), `not-phishing.csv` (5 244 × 29), `brands.csv` (86 marcas) |
| **Corpus congelado** | **10 395 sitios · 10 395 capturas · 10 385 HTML · 3,7 GB** |

| Clase | Sitios | Columnas | Capturas | HTML |
|---|---:|---:|---:|---:|
| Phishing | 5 151 | 30 | 5 151 | 5 142 |
| Legítimos | 5 244 | 29 | 5 244 | 5 243 |
| **Total** | **10 395** | | **10 395** | **10 385** |

Las marcas suplantadas son 86, con 5 186 asignaciones; 57 marcas tienen 20 sitios o más de una sola marca. La ficha de datos completa está en [`datos/putra/DATASHEET.md`](datos/putra/DATASHEET.md).

### Control de la fuga

Las particiones **no** son aleatorias, salvo P0, que solo sirve de referencia para medir la sobreestimación.

- **Grupos de kit.** Dos sitios van al mismo grupo si comparten dominio registrable (eTLD+1, con la sección privada de la lista de sufijos públicos), si el coseno TF-IDF de su texto es ≥ 0,95 o si su texto normalizado es idéntico. Los grupos son los componentes conexos; todo componente de más de 520 sitios (5 % del corpus) se reagrupa por enlace completo. Un grupo nunca queda a los dos lados de una partición.
- **Purga.** Sale de la prueba todo sitio con un vecino de coseno ≥ 0,95 en el entrenamiento de esa partición. Si la purga quita más del 10 % de la prueba, se aplica el respaldo prerregistrado.
- **Atributos prohibidos.** `_id` y su instante, `folder_path`, `scan_date` como rasgo, `brands`, el orden y el número de ZIP y el nombre de archivo nunca entran en un modelo. `scan_date` solo ordena las particiones temporales.
- **Comprobación.** El criterio CR1b exige 0 pares casi duplicados entre entrenamiento y prueba en tres representaciones distintas de la usada para agrupar.

| Partición | Regla | Corridas | Uso |
|---|---|---|---|
| P0 | Aleatoria estratificada 70/30 | r = 0…28 | HG (referencia) |
| P1 | `StratifiedGroupKFold(10)` sobre los grupos de kit; prueba = pliegues {0, 1, 2}; purga | r = 0…28 | H1a, H1b, PP1 |
| P2′ | Temporal por clase (percentil 70 de `scan_date`), con purga de kit | Prueba fija; 29 bootstrap | PP1 |
| P5 | 57 marcas en 5 pliegues por hash; marcas retenidas | 5 pliegues | H1b |
| X1 | Los modelos de P0 se evalúan en X1-test, purgado contra su entrenamiento | r = 0…28 | HG |
| X2 | Imágenes de las 12 marcas comunes | Prueba fija | H1a |

### Formatos

| Archivo | Formato |
|---|---|
| `phishing.csv`, `not-phishing.csv` | Una fila por sitio; `_id` (ObjectId de 24 hexadecimales), URL, texto, whois, TLS e IP |
| `<clase>/<_id>/index.html.txt` | HTML del sitio, guardado como texto |
| `<clase>/<_id>/shot_js_off.jpg` | Captura sin JavaScript, 1920 × 995 |
| [`MANIFIESTO.csv`](datos/putra/MANIFIESTO.csv) | `zip, miembro, crc32, bytes, sha256` (20 780 filas) |
| [`grupos_kit_0211.csv`](experimentos/ph01-auditoria-putra/grupos_kit_0211.csv) | `_id, y, grupo` (10 395 filas; versión exploratoria) |

### Descarga

El corpus de Putra se descarga y se verifica con [`datos/putra/descargar_subconjunto.py`](datos/putra/descargar_subconjunto.py), que comprueba cada miembro contra el CRC-32 del ZIP y cada CSV contra el MD5 de Zenodo. Los SHA-256 de los tres CSV están en [`datos/putra/SHA256SUMS`](datos/putra/SHA256SUMS), y el estado del congelado, en [`datos/putra/CONGELADO.md`](datos/putra/CONGELADO.md). Los scripts de descarga de X1 y X2 se publicarán antes de abrir esos datos.

---

## Protocolo híbrido MODM-MCDM

| Etapa | Contenido |
|---|---|
| **1. Espacio de búsqueda** | 2 × 4 × 2 × 2 = 32 configuraciones de la cascada, evaluadas desde la caché |
| **2. Frente de Pareto** | Cinco criterios medidos solo en validación: F1₀.₅ en la validación por kit, robustez temporal, precisión promedio a una tasa base del 0,5 %, latencia p95 y fidelidad de la fase 4 |
| **3. Pesos AHP** | Tres decisores (el autor y dos profesionales de seguridad); juicios agregados por media geométrica; razón de consistencia RC < 0,10 por matriz |
| **4. Ranking** | Suma ponderada simple (SAW) con los pesos AHP frente a TOPSIS |
| **5. Sensibilidad** | Perturbación de ±10 % de cada peso; rejilla global de paso 0,05 (10 626 vectores), descriptiva |
| **6. Selección dual** | S1, la óptima, y S2, la robusta |

### Criterios y umbrales prerregistrados

| Criterio | Qué exige | Umbral |
|---|---|---|
| **CR1a** | Las 30 columnas clasificadas como legítima, infra o prohibida | 100 % clasificadas; 0 infra o prohibidas en el bloque primario |
| **CR1b** | Pares entrenamiento-prueba tras la purga, en tres representaciones | 0 pares; purga ≤ 10 % de la prueba |
| **CR1c** | Recall del enmascarado de información personal en 200 instancias | Límite inferior de Wilson al 95 % ≥ 0,95 |
| **CR1d** | Etiqueta del prerregistro anterior al primer acceso a los datos que deciden | Requisito |
| **CR2** | Selección consistente y estable | RC < 0,10; mismo primer puesto en SAW y TOPSIS; se mantiene en ≥ 90 % de las perturbaciones |
| **CR3** | Comunicación: publicación del repositorio y preprint con DOI; manuscrito enviado | Cumplimiento del procedimiento; no es un contraste |

| Umbral de la proposición PP1 | Valor |
|---|---:|
| No inferioridad en F1₀.₅ frente a la mejor modalidad aislada (límite inferior del IC 95 % BCa) | > −0,01 |
| Latencia media por sitio | ≤ 3,2 s |
| Latencia p95 por sitio | ≤ 20 s |
| Fracción escalada | ≤ 0,20 |
| Memoria residente por fase | ≤ 2 GiB |
| Fidelidad de las explicaciones (límite de Wilson, n = 100) | ≥ 0,85 |
| Concordancia con un segundo anotador (κ, n = 30) | ≥ 0,61 |

La versión legible por máquina, con la sección del prerregistro que fija cada valor, está en [`configuracion/protocolo.yaml`](configuracion/protocolo.yaml).

---

## Estado y resultados

| Componente | Estado (11/12/2026) |
|---|---|
| Prerregistro v1 y Enmienda 01 | Congelados |
| Corpus de Putra | Congelado y verificado |
| Piloto PH01 | Ejecutado y reproducido; **exploratorio** |
| Particiones prerregistradas (`particiones.csv`) | Pendiente |
| Auditoría confirmatoria (CR1) | Pendiente |
| HG en X1 y H1a en X2 | Pendiente; datos sin abrir |
| Cascada (PP1) y selección MODM-MCDM (CR2) | Pendiente |

### Piloto PH01 (exploratorio)

El piloto leyó solo los tres CSV de Putra; no abrió ninguna captura ni ningún HTML. **Ninguna de estas cifras es un umbral ni un resultado confirmatorio**, y no sustituyen a las mediciones de CR1. Los valores salen de los JSON de [`experimentos/ph01-auditoria-putra/`](experimentos/ph01-auditoria-putra/).

**Atajos de metadatos** (AUC de cada columna por sí sola, validación cruzada de 5 pliegues; [`ph01_atajos.json`](experimentos/ph01-auditoria-putra/ph01_atajos.json))

| Columna | CV estratificada | Por eTLD+1 | Por grupo de kit |
|---|---:|---:|---:|
| `_id` (instante de inserción) | 0,993 | 0,993 | 0,993 |
| `whois_raw_text` | 0,987 | 0,978 | 0,974 |
| `scan_date` | 0,902 | 0,899 | 0,901 |
| `assets_downloaded` | 0,740 | 0,699 | 0,648 |
| Solo qué campos están vacíos | 0,606 | 0,604 | 0,601 |

Dentro de un mismo día de `scan_date`, el `_id` sigue separando las clases: AUC intra-día de 0,992 en los 179 días con las dos clases (7 528 sitios).

**Kits repetidos** ([`ph01_kits.json`](experimentos/ph01-auditoria-putra/ph01_kits.json))

| Medida | Phishing | Legítimos |
|---|---:|---:|
| Sitios | 5 151 | 5 244 |
| Textos distintos | 1 868 | 5 148 |
| Sitios que comparten texto con otro | 3 912 | 139 |
| Sitios con el texto de otro eTLD+1 | 3 455 | 84 |
| Sitios con un vecino de otro eTLD+1, coseno ≥ 0,95 | 3 927 | 177 |

Los grupos exploratorios son 5 528, con un único componente de más de 520 sitios: 1 741 sitios en 1 037 dominios registrables, el 99,8 % de phishing. Según el vectorizador, ese componente va de 1 574 a 1 761 sitios.

**F1 observado de la línea base TF-IDF + LR por partición** (un sorteo, umbral 0,5, prevalencias distintas; [`ph01_particiones.json`](experimentos/ph01-auditoria-putra/ph01_particiones.json))

| Partición | Prueba (phishing / legítimos) | Prevalencia | F1 | AUC |
|---|---:|---:|---:|---:|
| Aleatoria 30 % | 1 546 / 1 573 | 0,496 | 0,972 | 0,991 |
| Por eTLD+1 | 1 476 / 1 654 | 0,472 | 0,966 | 0,995 |
| Temporal por clase | 1 545 / 1 573 | 0,496 | 0,944 | 0,988 |
| Temporal global | 1 310 / 1 809 | 0,420 | 0,933 | 0,988 |
| Por grupo de kit | 892 / 1 604 | 0,357 | 0,871 | 0,985 |
| Marca retenida (11 marcas) | 766 / 1 654 | 0,317 | 0,248 | 0,897 |

Con 29 sales distintas, el F1 por grupo de kit va de 0,699 a 0,914 (mediana 0,862) y la prevalencia de la prueba, de 0,348 a 0,658. Por eso la métrica primaria del estudio es el F1 a prevalencia fija y no el F1 observado. Con la marca retenida, el recall al umbral 0,5 es 0,146.

**Marcas** ([`ph01_marcas.json`](experimentos/ph01-auditoria-putra/ph01_marcas.json))

| Clasificador de marca por texto (57 marcas, 4 847 sitios) | Prueba | Exactitud | F1 macro |
|---|---:|---:|---:|
| Aleatoria 30 % | 1 455 | 0,983 | 0,980 |
| Por eTLD+1 | 1 370 | 0,985 | 0,976 |
| Por grupo de kit | 778 | 0,941 | 0,911 |

La marca aparece literalmente en el texto del 73,2 % de los sitios de una sola marca. Las 12 marcas comunes con Phish-IRIS cubren 2 292 etiquetas (44,2 %).

**Información personal** (conteos de sitios; [`ph01_pii.json`](experimentos/ph01-auditoria-putra/ph01_pii.json))

| Medida | Phishing | Legítimos |
|---|---:|---:|
| Correo en la URL (en claro + base64) | 31 | 12 |
| Correo en el texto visible | 77 | 902 |
| `whois_raw_text` con correo | 4 184 | 4 109 |

La comparación de cada cifra con la auditoría anterior está en [`REPRODUCCION.md`](experimentos/ph01-auditoria-putra/REPRODUCCION.md).

---

## Configuración experimental

| Componente | Configuración |
|---|---|
| Inferencia y medición de coste | Portátil con Intel Core i5-8250U, 4 hilos, `MemoryMax = 2G`, solo CPU |
| Entrenamiento y precómputo | Kaggle, GPU NVIDIA Tesla T4 de 16 GB; no es entorno de despliegue |
| Corridas por contraste | 29 (r = 0…28) |
| Semilla | 20261106 + r |
| Bootstrap | B = 2 000 |
| Software del piloto PH01 | Python 3.14.6, pandas 3.0.3, NumPy 2.4.6, scikit-learn 1.9.0, SciPy 1.18.0, libpsl 0.21.5, Linux x86_64 |

Ninguna cifra medida en Kaggle entra en los criterios de coste. A Kaggle solo suben las capturas y el texto ya extraído y con la información personal enmascarada, nunca el HTML. Para reproducir el piloto PH01 basta una CPU con 2 GB de memoria libre.

---

## Instalación

```bash
git clone https://github.com/agajinformatica/Auditoria-Atajos-Transferencia-Phishing-Multimodal-Marca-Suplantada-Protocolo-MCDM-MODM.git
cd Auditoria-Atajos-Transferencia-Phishing-Multimodal-Marca-Suplantada-Protocolo-MCDM-MODM

# Entorno de Python
python3 -m venv ~/.venvs/auditoria-phishing
source ~/.venvs/auditoria-phishing/bin/activate
pip install -r requirements.txt

# Biblioteca del sistema para el dominio registrable (eTLD+1)
sudo pacman -S libpsl          # Arch Linux
sudo apt install libpsl5       # Debian y Ubuntu

# Comprobación del entorno
python3 -c "import pandas, numpy, sklearn, scipy; print(pandas.__version__, numpy.__version__, sklearn.__version__, scipy.__version__)"
```

Paquetes principales: `pandas`, `numpy`, `scikit-learn` y `scipy`. Los scripts del piloto cargan `libpsl.so.5` y se ejecutaron en Linux con `systemd-run` para limitar la memoria; en otro sistema se pueden lanzar sin ese prefijo.

---

## Uso

Los scripts se ejecutan desde la carpeta personal, nunca desde la carpeta de datos, y con `python3 -I`.

```bash
cd ~
R="$HOME/Auditoria-Atajos-Transferencia-Phishing-Multimodal-Marca-Suplantada-Protocolo-MCDM-MODM"
E="$R/experimentos/ph01-auditoria-putra"
D="$HOME/datos/phishing-putra-zenodo-8041387"
```

### 1. Descarga y congelado de Putra

```bash
python3 -I "$R/datos/putra/descargar_subconjunto.py" "$D"
```

Salidas: en `$D`, los tres CSV, una carpeta por sitio con `index.html.txt` y `shot_js_off.jpg`, `MANIFIESTO.csv` y `SHA256SUMS`. Es reanudable.

### 2. Verificación de las huellas

```bash
cd "$D" && sha256sum -c "$R/datos/putra/SHA256SUMS" && cd ~
```

Salidas: `OK` para `brands.csv`, `not-phishing.csv` y `phishing.csv`.

### 3. Grupos de kit

```bash
systemd-run --user --scope -p MemoryMax=2G python3 -I "$E/ph01_kits.py" "$D"
```

Salidas: `ph01_kits.json` y `grupos_kit_0211.csv`, que leen `ph01_marcas.py` y los pasos 5 y 6.

### 4. Estructura, marcas e información personal

```bash
systemd-run --user --scope -p MemoryMax=2G python3 -I "$E/ph01_estructura.py" "$D"
systemd-run --user --scope -p MemoryMax=2G python3 -I "$E/ph01_marcas.py"     "$D"
systemd-run --user --scope -p MemoryMax=2G python3 -I "$E/ph01_pii.py"        "$D"
```

Salidas: `ph01_estructura.json`, `ph01_marcas.json` y `ph01_pii.json`, solo con conteos y métricas.

### 5. Atajos de metadatos

```bash
systemd-run --user --scope -p MemoryMax=2G python3 -I "$E/ph01_atajos.py" "$D"
```

Salidas: `ph01_atajos.json`, con la AUC de cada columna en tres esquemas de validación cruzada.

### 6. Particiones y línea base

```bash
systemd-run --user --scope -p MemoryMax=2G python3 -I "$E/ph01_particiones.py" "$D"
```

Salidas: `ph01_particiones.json`, con tamaños, prevalencias y métricas por partición y el detalle de las 29 sales.

### 7. Reloj de las particiones temporales

```bash
systemd-run --user --scope -p MemoryMax=1G python3 -I "$E/reloj_scan_date.py" "$D"
```

Salidas: por pantalla, el contraste de `scan_date` con el instante del `_id` y con la vigencia de los certificados TLS.

Un segundo argumento cambia la carpeta de salida de los pasos 3 a 6 (por defecto, la del script); conviene usarlo para comparar con los JSON publicados sin sobrescribirlos. Los pasos confirmatorios (particiones prerregistradas, extracción, entrenamiento, evaluación externa, cascada y selección) se añadirán a esta lista cuando se ejecuten.

---

## Estructura del repositorio

```
.
├── configuracion/
│   └── protocolo.yaml               # Protocolo vigente: particiones, métricas, umbrales, CR1-CR3 y AHP-TOPSIS
├── datos/
│   └── putra/
│       ├── descargar_subconjunto.py # Descarga por HTTP Range y verificación por CRC-32 y MD5
│       ├── MANIFIESTO.csv           # ZIP, miembro, CRC-32, bytes y SHA-256 de los 20 780 archivos
│       ├── SHA256SUMS               # SHA-256 de los tres CSV
│       ├── ORIGEN.json              # DOI, versión, licencia y fecha de consulta
│       ├── CONGELADO.md             # Estado del congelado del 03/11/2026
│       └── DATASHEET.md             # Ficha de datos del corpus auditado
├── docs/
│   └── figuras/                     # Láminas del problema, del procedimiento y de la trazabilidad
├── experimentos/
│   └── ph01-auditoria-putra/        # Piloto exploratorio PH01
│       ├── ph01_comun.py            # Lectura, eTLD+1, normalización y procedencia
│       ├── ph01_kits.py             # Dominios, duplicados y grupos de kit
│       ├── ph01_estructura.py       # Estructura, huecos, fechas e idiomas
│       ├── ph01_marcas.py           # Marcas y clasificador de marca por texto
│       ├── ph01_pii.py              # Conteos de información personal
│       ├── ph01_atajos.py           # AUC de cada columna por sí sola
│       ├── ph01_particiones.py      # Particiones y F1 de la línea base
│       ├── reloj_scan_date.py       # Qué fecha es scan_date
│       ├── ph01_*.json              # Salidas: solo conteos y métricas
│       ├── grupos_kit_0211.csv      # _id, clase y grupo de kit (exploratorio)
│       └── REPRODUCCION.md          # Comparación cifra a cifra
├── prerregistro/
│   ├── PRERREGISTRO-v1.md           # Prerregistro del 06/11/2026
│   ├── ENMIENDA-01.md               # Enmienda del 11/12/2026 y nota de notación
│   └── README.md                    # Cómo leerlos juntos
├── CITATION.cff
├── LICENSE                          # MIT (código)
├── requirements.txt
└── README.md
```

---

## Ética y gobernanza de datos

- **Sin sujetos humanos.** Es un análisis secundario de tres corpus con licencia abierta; no se reclutó a nadie ni se recogieron datos personales nuevos. Los decisores del AHP y el segundo anotador firmarán un consentimiento informado simple.
- **Información personal enmascarada.** Los correos se sustituyen por `<EMAIL>`, también tras una doble decodificación de la URL; el base64 que decodifica a un correo, por `<EMAIL_B64>`; se quitan la query y el fragmento de las URL, y `whois_raw_text` no se distribuye. El recall del enmascarado se audita (CR1c). Las salidas de este repositorio solo contienen conteos, métricas, identificadores y huellas.
- **HTML de phishing, contenido no confiable.** Los HTML son kits de phishing reales: se guardan con sufijo `.txt` y se leen solo como texto, sin red y sin JavaScript. Nunca se abren en un navegador, no se extraen los `.js` y no se visita ninguna URL.
- **Uso dual.** No se genera phishing ni se publican kits. La auditoría describe debilidades de la evaluación, no técnicas de evasión, y no se evalúa la robustez adversaria.
- **Licencias de las fuentes.** Los tres corpus tienen licencia CC BY 4.0, que se atribuye. Se respeta la condición de PhreshPhish de usarlo solo en investigación antiphishing. La licencia de Putra cubre la compilación, no el contenido de terceros.
- **Marcas de terceros.** Los nombres de las marcas se usan solo como etiquetas de clase; las capturas no se redistribuyen.
- **Retiro.** Quien tenga derechos sobre un sitio de los corpus o figure en él puede pedir que su identificador salga de los archivos derivados abriendo una incidencia en este repositorio.

---

## Licencia

- **Código:** licencia MIT (ver [LICENSE](LICENSE)).
- **Datos:** no se redistribuyen y conservan su licencia de origen: **CC BY 4.0** en Putra (2023), en PhreshPhish, con uso restringido a la investigación antiphishing, y en Phish-IRIS. Los archivos derivados de Putra que sí se publican aquí (`MANIFIESTO.csv`, `SHA256SUMS` y `grupos_kit_0211.csv`) solo contienen identificadores y huellas y se distribuyen bajo CC BY 4.0, con atribución a su autor.

---

## Cita

Si usa el protocolo, los scripts o los resultados del piloto, cite:

```bibtex
@mastersthesis{alvarado2026auditoria,
  title   = {Auditor{\'i}a de atajos y transferencia en la detecci{\'o}n multimodal de phishing web
             y en la identificaci{\'o}n de la marca suplantada},
  author  = {Alvarado Giron, Arnold Jonatan},
  school  = {Universidad Nacional Mayor de San Marcos},
  address = {Lima, Per{\'u}},
  year    = {2026},
  type    = {Proyecto de tesis de maestr{\'i}a},
  note    = {Maestr{\'i}a en Inteligencia Artificial, Facultad de Ingenier{\'i}a de Sistemas e Inform{\'a}tica}
}
```

**Prerregistro:** Alvarado Giron, A. J. (2026). *PH01 · Auditoría de atajos y transferencia en Putra (prerregistro v1)*, registrado el 06/11/2026, con la Enmienda 01 del 11/12/2026. Disponible en [`prerregistro/`](prerregistro/).

**Corpus:** Putra, I. K. A. A. (2023). *Phishing website dataset* (Versión 1) [Conjunto de datos]. Zenodo. https://doi.org/10.5281/zenodo.8041387
