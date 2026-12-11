# PH01 · Reproducción de la auditoría de los CSV de Putra del 02/11/2026

**Fecha:** 03/11/2026. **Datos:** Putra (2023), Zenodo 10.5281/zenodo.8041387, CC BY 4.0. Solo se leyeron
`phishing.csv`, `not-phishing.csv` y `brands.csv`. Sus SHA-256 coinciden con los de `SHA256SUMS`:
3869a4e0…23dc, af07ef04…195b y 038b324c…ac61. No se abrió ninguna captura ni ningún HTML, y no se hizo
ninguna petición a zenodo.org.

> **Nota de lectura.** PH01 es un piloto **exploratorio**: ninguna de sus cifras es umbral ni resultado
> confirmatorio. Los códigos PE y H siguen la notación de la Enmienda 01 del prerregistro
> (`../../prerregistro/ENMIENDA-01.md`). Las rutas `02-Lecturas/…`, `03-Laboratorios/…`, `04-Proyecto/…` y
> `05-Material/…` y los nombres «Lab», «PROPUESTA» y «frente A/B/C» remiten a los documentos de trabajo de
> la tesis, que no forman parte de este repositorio; se conservan para que la comparación sea trazable.

**Por qué existe este documento.** Los scripts de la auditoría del 02/11 vivían en /tmp y se perdieron
(PROPUESTA, aviso de evidencia). Aquí se reconstruyen como scripts versionados y se compara cada cifra.
**Ninguna de estas cifras es umbral** (prerregistro §7; Bravo Roldán, 2026c, diap. 22), así que las
diferencias no cambian la matriz del Lab 4.

**Fuente de las cifras del 02/11.** La auditoría de los CSV es el frente B, en
`05-Material/PHISHING-borrador/frente-B-auditoria-datos.md` (los nombres de los frentes se corrigieron el
04/11/2026; hasta entonces estaba guardada como `frente-D-consignas.md`). Hay además tres cifras
de otros informes del 02/11 que la PROPUESTA atribuye a la auditoría: el 0,976 del `_id` y el 0,902 de
`scan_date` (frente A, `frente-A-estado-arte.md`, y piloto del 31/10) y las 29 sales
(`revision-metodologia.md`, punto 5).

## 1. Cómo se ejecuta

Siempre desde `~`, nunca desde la carpeta de datos. Con `-I`, Python no añade la carpeta del script a
`sys.path`, así que cada script la añade a mano para importar `ph01_comun.py`. Hay que ejecutar
`ph01_kits.py` **primero**, porque escribe `grupos_kit_0211.csv`, que leen atajos, particiones y marcas.

```bash
cd ~
E="$HOME/Auditoria-Atajos-Transferencia-Phishing-Multimodal-Marca-Suplantada-Protocolo-MCDM-MODM/experimentos/ph01-auditoria-putra"
D="$HOME/datos/phishing-putra-zenodo-8041387"
systemd-run --user --scope -p MemoryMax=2G python3 -I "$E/ph01_kits.py"        "$D"   # ~1 min
systemd-run --user --scope -p MemoryMax=2G python3 -I "$E/ph01_estructura.py"   "$D"   # <1 min
systemd-run --user --scope -p MemoryMax=2G python3 -I "$E/ph01_marcas.py"       "$D"   # ~1 min
systemd-run --user --scope -p MemoryMax=2G python3 -I "$E/ph01_pii.py"          "$D"   # <1 min
systemd-run --user --scope -p MemoryMax=2G python3 -I "$E/ph01_atajos.py"       "$D"   # ~25 min
systemd-run --user --scope -p MemoryMax=2G python3 -I "$E/ph01_particiones.py"  "$D"   # ~25 min
```

Un segundo argumento opcional cambia la carpeta de salida (por defecto, la del script). Atajos y
particiones se pueden lanzar a la vez: son los dos únicos procesos pesados, y así no se supera el límite
de dos que fija la memoria del portátil. Cada JSON guarda en `procedencia` el SHA-256 del script, el de
`ph01_comun.py` y el de los tres CSV, más las versiones de Python 3.14.6, pandas 3.0.3, numpy 2.4.6,
sklearn 1.9.0 y scipy 1.18.0, y la fecha de la lista PSL de libpsl 0.21.5 (06/03/2024, la misma del 02/11).

| Script | Bloque del frente B | Salida | SHA-256 (inicio) |
|---|---|---|---|
| `ph01_comun.py` | Lectura, eTLD+1 con libpsl, normalización, hash de partición | — | efeecf3c906e9c33 |
| `ph01_kits.py` | §4 dominios, duplicados y grupos de kit | `ph01_kits.json`, `grupos_kit_0211.csv` | aacbecf3aad3a4a4 |
| `ph01_estructura.py` | §1 estructura y huecos, §3 fechas, §5 idiomas | `ph01_estructura.json` | 53dc08059865e9c9 |
| `ph01_marcas.py` | §2 marcas | `ph01_marcas.json` | f9098dca6303e58d |
| `ph01_pii.py` | §6 datos personales | `ph01_pii.json` | 182b814f910d2e17 |
| `ph01_atajos.py` | §7 AUC por columna, AUC de huecos e idioma | `ph01_atajos.json` | ca56be7ff7ba96af |
| `ph01_particiones.py` | §8 particiones y F1; 29 sales | `ph01_particiones.json` | e8edb52e3cc06612 |
| `reloj_scan_date.py` | (03/11, ya existía; no se tocó) | salida por pantalla | — |

Los SHA-256 de esta tabla y los del campo `procedencia` de cada JSON son los de los scripts tal como se
ejecutaron el 03/11/2026. En la versión publicada solo cambió, en la cabecera de los seis `ph01_*.py` con
salida, la ruta de ejemplo de la carpeta de datos (ahora `~/datos/phishing-putra-zenodo-8041387`), de modo
que su SHA-256 actual es otro; la lógica es la misma, y `ph01_comun.py` y `reloj_scan_date.py` no cambiaron.

**Semillas.** 20261102, la del 02/11, en la CV de las AUC, en la partición aleatoria y en el clasificador
de marca. 20261106 + r, la del prerregistro, solo en el rango de 29 particiones aleatorias.
HistGradientBoosting usa `random_state=0`. Las particiones por hash no tienen azar: dependen de
SHA-256(sal + clave).

**PII.** Las salidas solo contienen conteos y métricas. Se comprobó que ningún JSON contiene «@» ni «http».
`grupos_kit_0211.csv` solo lleva `_id`, clase y número de grupo.

## 2. Tabla de reproducción

Criterio de «coincide»: **sí** si la cifra es idéntica al redondeo con que se publicó. **No** en cualquier
otro caso, y la diferencia se explica. «Se usa en» indica los documentos vigentes que citan la cifra.

### 2.1 Atajos de metadatos (C1; PE1)

| Cifra | 02/11 | Hoy | ¿Coincide? | Explicación | Se usa en |
|---|---|---|---|---|---|
| AUC del instante del `_id` (ObjectId), CV estratificada / por eTLD+1 | 0,992 / 0,992 | 0,993 / 0,993 (por kit 0,993) | **No** (+0,001) | Codificación reconstruida: HistGradientBoosting sobre el instante en segundos. El modelo del 02/11 no consta | Lab 4 C1, Lab 2, Lab 3, Lab 11, PROPUESTA C1 |
| AUC del `_id` como puntuación monótona (phishing insertado antes) | 0,976 (frente A) | 0,9764 | **Sí** | Mann-Whitney sobre −instante, sin modelo | PROPUESTA C1 |
| AUC de `scan_date`, CV estratificada / por eTLD+1 / por kit | 0,897 / 0,893 / 0,887 | 0,902 / 0,899 / 0,901 | **No** (+0,005 a +0,014) | Misma codificación por HGB. El intervalo 0,897-0,902 que citan los labs sigue cubriendo el valor de hoy | Lab 4 C1, Lab 2, Lab 11, PROPUESTA |
| AUC de `scan_date` = 0,902 (piloto del 31/10) | 0,902 | 0,902 con HGB y CV estratificada; 0,471 como puntuación monótona | **Sí** con HGB | No es una AUC monótona: `scan_date` no ordena las clases, porque los legítimos tienen colas a ambos lados. Separa por ventanas (meses sin phishing), y eso solo lo capta un modelo no lineal | Lab 4, Lab 2, Lab 11, PROPUESTA |
| AUC de `whois_raw_text`, estratificada / eTLD+1 | 0,983 / 0,974 | 0,987 / 0,978 (kit 0,974) | **No** (+0,004) | TF-IDF 1-2 + LR(C=10), reconstruido | PROPUESTA C1 |
| `features.text` | 0,996 / 0,994 | 0,997 / 0,995 (kit 0,985) | **No** (+0,001) | Ídem | — |
| `features.css` | 0,994 / 0,989 | 0,996 / 0,992 | **No** (+0,002) | Ídem | — |
| `features.html` (etiquetas) | 0,979 / 0,972 | 0,979 / 0,972 | **Sí** | Con unigramas y C=1 daba 0,917. Las cifras del 02/11 solo salen con bigramas y C=10 | — |
| `url` (n-gramas de caracteres) | 0,950 / 0,921 | 0,953 / 0,926 | **No** (+0,003) | char_wb 2-5 + LR(C=10) | — |
| `domain` | 0,898 / 0,850 | 0,904 / 0,862 | **No** (+0,006/+0,012) | Ídem | — |
| `whois_registry_created_at` | 0,853 | 0,863 | **No** (+0,010) | HGB con NaN nativos | — |
| Longitud del texto / n.º de etiquetas | 0,846 / 0,842 | 0,856 / 0,851 | **No** (+0,01) | HGB | — |
| `whois_domain_age` | 0,837 | 0,841 | **No** (+0,004) | HGB | — |
| `security_valid_from` | 0,792 | 0,803 | **No** (+0,011) | HGB | — |
| ASN, ISP y dominio de la IP | 0,766-0,774 | 0,780-0,790 | **No** (+0,015) | One-hot (min_frequency=2) + LR | — |
| Emisor TLS / TLD | 0,712 / 0,683 | 0,715 / 0,691 | **No** (+0,003/+0,008) | Ídem | — |
| Débiles: idioma, país, protocolo, estado TLS, esquema, raíz | < 0,61 | 0,528-0,608 | **Sí** (todas < 0,61) | — | — |
| AUC del idioma | 0,595 | 0,598 | **No** (+0,003) | One-hot + LR | — |
| AUC de «la URL es la raíz» | 0,537 | 0,543 | **No** (+0,006) | Ídem | — |
| AUC usando solo qué campos están vacíos | 0,604 | 0,606 (eTLD+1 0,604) | **No** (+0,002) | 29 indicadores + LR | — |
| `brands` solo existe en phishing | Sí | Sí: 30 frente a 29 columnas, y la única diferencia es `brands` | **Sí** | — | Lab 4 (columna prohibida), PROPUESTA C1, prerregistro §5 |
| *Extra, nuevo:* AUC intra-día del `_id` (monótona, 179 días, 7 528 sitios) | — | **0,992** | — | Diagnóstico del prerregistro §7.1. Dentro de un mismo día de `scan_date`, el `_id` sigue separando las clases. Es un atajo **distinto** del de `scan_date`, no un reflejo suyo. Esto responde al pendiente «independencia no demostrada» de PROPUESTA C1 | PROPUESTA §10 (pendiente) |

**Lectura.** Las AUC de hoy salen sistemáticamente entre 0 y 0,015 por encima de las del 02/11 porque
el modelo por columna se reconstruyó: el del 02/11 no consta. El orden de las columnas y las banderas
de cribado (≥ 0,80, U11) son los mismos. `_id`, `scan_date` y `whois_raw_text` siguen siendo atajos fuertes.

### 2.2 Kits repetidos (C2; PE1)

| Cifra | 02/11 | Hoy | ¿Coincide? | Explicación | Se usa en |
|---|---|---|---|---|---|
| Textos distintos en phishing / sitios | 1 868 / 5 151 | 1 868 / 5 151 | **Sí** | Normalización del 02/11, recuperada: minúsculas, cada dígito → «0» y espacios colapsados. Fue la única de 20 variantes que dio exactamente 1 868 y 5 148. Con la del prerregistro §3.1 (NFKC + correos) salen 1 980 | Lab 4 C2, Lab 2, Lab 11, PROPUESTA C2 |
| Sitios de phishing que comparten texto | 3 912 | 3 912 | **Sí** | — | — |
| Legítimos: textos distintos / con texto repetido | 5 148 / 139 | 5 148 / 139 | **Sí** | — | — |
| Sitios con el mismo texto que un sitio de otro eTLD+1 | 3 539 | 3 539 = **3 455 de phishing + 84 legítimos** | **Sí** (el total) | **Error de atribución**: el 3 539 cuenta las dos clases. Los sitios de phishing son 3 455 de 5 151. El Lab 6 (K7) dice «3 539 de los 5 151 sitios de phishing», y debe decir 3 455. El Lab 2 y la PROPUESTA lo ponen junto a «5 151 sitios de phishing» | Lab 6 K7, Lab 2 C2, PROPUESTA C2 |
| Grupo de texto idéntico más grande | 198 | 198 | **Sí** | — | — |
| Sitios que comparten texto entre clases | 16 | 16 | **Sí** | — | — |
| Casi duplicados con otro eTLD+1, ≥ 0,90 / 0,95 / 0,99 (phishing) | 4 060 / 3 886 / 3 550 | 4 098 / 3 927 / 3 587 | **No** (+1 %) | Vectorizador reconstruido: TF-IDF sublinear, min_df=2, sobre el texto crudo. Se probaron 32 variantes y es la más cercana | — |
| Ídem, legítimos | 217 / 176 / 136 | 214 / 177 / 137 | **No** (±3) | Ídem | — |
| Con vecino de la otra clase, ≥ 0,90 / ≥ 0,95 (ph / leg) | 51/11 · 16/7 | 51/11 · 16/7 | **Sí** | — | — |
| N.º de grupos de kit (con phishing / con legítimos) | 5 552 (1 024 / 4 544) | 5 528 (1 000 / 4 543) | **No** (−0,4 %) | Depende del vectorizador (ver la fila siguiente) | — |
| **Componente de kit mayor: sitios / eTLD+1** | **1 508 / 984** | **1 741 / 1 037** (99,8 % phishing) | **No** | No se pudo recuperar el vectorizador exacto. En 8 configuraciones razonables, el componente mayor va de **1 574 a 1 761 sitios** y de 888 a 1 061 eTLD+1, y en todas hay **exactamente un** componente de más de 520 sitios (5 % del corpus). Lo que se sostiene es cualitativo: un solo componente gigante formado por encadenamiento, que hay que romper (prerregistro §3.1, punto 5). El «1 508» no se debe citar como cifra exacta | PROPUESTA C2 y §6 (P1), tarea del frente B |
| Marcas del componente mayor | microsoft 702, genericemail 181, usps 130 | microsoft 713, genericemail 193, paypal 184 | **No** | Otro componente, que se encadena un poco más y absorbe sitios de paypal | — |
| Grupos mixtos / sitios | 16 / 1 995 | 15 / 2 003 | **No** | Ídem | — |

### 2.3 F1 de la línea base TF-IDF + LR por partición (E1; antecedente de la HG)

Modelo de hoy: TF-IDF de palabras 1-2 (sublinear, min_df=2) + LR liblinear balanceada, C=1, umbral 0,5.
Es el primario del prerregistro §6, sin búsqueda de C ni de umbral. Todo es un único sorteo, salvo donde
se indica.

| Cifra | 02/11 | Hoy | ¿Coincide? | Explicación | Se usa en |
|---|---|---|---|---|---|
| F1, aleatoria 30 % | 0,974 | 0,972 (en 29 semillas: 0,958-0,973, mediana 0,967) | **No** (−0,002) | Modelo y semilla del 02/11 desconocidos. Está dentro del rango de semillas | Lab 2 §5, Lab 3, PROPUESTA E1 |
| F1, por eTLD+1 (D) | 0,967 | 0,966 | **No** (−0,001) | El test es **idéntico**: [1 476, 1 654], con la cubeta SHA-256(«putra-8041387-2026-11-06:» + eTLD+1) mod 100 < 30, que se recuperó. Solo cambia el modelo | Lab 2, PROPUESTA C2 |
| F1, temporal por clase (B) | 0,951 | 0,944 | **No** (−0,007) | Mismos cortes (30/03 y 11/04/2023). Train de phishing 3 606 frente a 3 605, por el empate en el p70 (≤). Cambia el modelo | Lab 2 |
| F1, temporal global (A) | 0,940 | 0,933 | **No** (−0,007) | Mismo corte (02/04/2023 14:14 UTC) y mismos tamaños [3 841, 3 435] / [1 310, 1 809] | — |
| Ventana común (C): fuera / train / test | 3 361 · [3 391, 1 533] · [1 538, 572] | idénticos | **Sí** | F1 de hoy: 0,959 (el 02/11 no lo dio) | — |
| **F1, por grupo de kit (D′)** | **0,865**, test [1 206, 1 591] | **0,871**, test [892, 1 604] | **No** (+0,006) | No se recuperó la clave del hash de grupo (aquí, el `_id` mínimo del grupo) y los grupos difieren (§2.2). Es otro sorteo. Con 29 sales, el F1 por kit va de **0,699 a 0,914** (mediana 0,862), así que el 0,865 es un valor típico, no un extremo. Sigue siendo un único sorteo y no vale como magnitud | Lab 2 §5, Lab 3, PROPUESTA C2 y E1 |
| D′ con CV de 5 pliegues por kit: AUC / F1 | 0,981 / 0,901 | 0,978 / 0,856 | **No** | Grupos y modelo distintos. El F1 es sensible a la prevalencia de cada pliegue (fila siguiente) | — |
| D′ con 29 sales: prevalencia del test | 0,334-0,645 | 0,348-0,658 | **No** | Grupos distintos. El argumento de la revisión se sostiene: la prevalencia varía unos 0,3 entre sales, y por eso se usa F1₀.₅ | PROPUESTA §6 (F1₀.₅) |
| D′ con 29 sales: tamaño del test | 2 319-4 349 | 2 394-4 639 | **No** | Ídem | — |
| D′: el grupo gigante cae en el test | 8 de 29 | 10 de 29 | **No** | Ídem. Mediana de F1 con el gigante en test 0,889, y en train 0,829 | — |
| E, marca retenida: recall a 0,5 | 0,119 | 0,146 | **No** (+0,027) | Mismas 11 marcas y mismo test (766 phishing + 1 654 legítimos). Fuera del train quedan 356 sitios frente a 359. Cambia el modelo | Lab 2 C5, PROPUESTA C5 |
| E: AUC / FPR / F1 | 0,893 / 0,016 / 0,206 | 0,897 / 0,016 / 0,248 | **No** (FPR sí) | Ídem | — |
| E: recall por marca, paypal / coinbase / metamask / aol | 0,05 / 0 / 0,054 / 0,688 | 0,025 / **0,508** / 0,046 / 0,750 | **No** | El «0 en coinbase» **no es robusto**: con el mismo test y otro modelo lineal sube a 0,508 (no se investigó la causa). Paypal sigue cerca de 0 | PROPUESTA E2 («0 en coinbase») |
| Recall con la partición D | 0,961 | 0,955 en todo el phishing del test de D; 0,912 en el de esas 11 marcas | **No** (−0,006) | El informe no decía sobre qué sitios lo medía | — |

### 2.4 Marcas (C5; PE2)

| Cifra | 02/11 | Hoy | ¿Coincide? | Explicación | Se usa en |
|---|---|---|---|---|---|
| Etiquetas distintas en phishing / filas de brands.csv | 86 / 86 | 86 / 86 | **Sí** | — | Lab 4 C5 y PE2 (86 + «otra»), Lab 2 |
| sharepoint sin fila en brands.csv (sitios) / alibaba sin sitios | 2 / sí | 2 / sí | **Sí** | — | frente C, Lab 4 |
| Asignaciones de marca | 5 186 | 5 186 | **Sí** | — | frente C |
| Sitios con 1 / 2 / 3 marcas | 5 118 / 31 / 2 | 5 118 / 31 / 2 | **Sí** | — | — |
| Marcas con ≥ 5, 10, 20, 50 y 100 sitios (de una sola marca) | 82 (80), 72 (71), 58 (57), 23 (22), 10 (10) | idénticas | **Sí** | Las **57** marcas de P5 (prerregistro §3.3) quedan confirmadas | prerregistro P5 |
| Top 10 (microsoft 1 109 … metamask 131) y cuotas 21,4 / 43,2 / 56,5 % | — | idénticos | **Sí** | — | — |
| Genéricas: genericemail 259, genericcrypto 72, generic 5 | — | idénticas | **Sí** | — | Lab 2 C5 |
| Legítimos que son el sitio oficial de una marca | 188 | 188 | **Sí** | — | — |
| 12 marcas comunes con Phish-IRIS: etiquetas cubiertas | 2 292 (44,2 %), sin dropbox | 2 292 (44,2 %); dropbox no está en Putra | **Sí** | La lista de las 12 sale del prerregistro §2 | Lab 4 PE2 (12 marcas), frente C |
| Marca literal en el texto / URL / texto o URL | 73,2 / 18,5 / 74,5 % | 73,2 / 18,4 / 74,5 % | **No** (URL −0,1) | Regla recuperada: identificador o nombre compactado ([0-9a-z]) como subcadena del texto compactado | PROPUESTA §7 (6c) |
| Literal en genericemail / genericcrypto / microsoft | 0 / 0 / 59,9 % | 0 / 0 / 59,5 % | **No** (microsoft −0,4) | Calculado sobre sitios de una sola marca | PROPUESTA §7 |
| Límite de palabra: correcta entre coincidencias / única / ninguna | 69,7 / 60,1 / 26,0 % | 70,8 / 61,0 / 25,1 % | **No** (±1) | Regex reconstruida | — |
| Exactitud de marca (57 marcas, 4 847 sitios): aleatoria / eTLD+1 / kit | 0,987 / 0,972 / 0,933 (F1 macro 0,889) | 0,983 / 0,985 / **0,941** (F1 macro 0,911) | **No** | LR multinomial C=10: sklearn 1.9 ya no admite liblinear multiclase. La caída por kit se mantiene (−0,04), pero por eTLD+1 hoy no cae | PROPUESTA §7 (0,933 frente a 0,987) |

### 2.5 Estructura, fechas, dominios e idiomas

| Cifra | 02/11 | Hoy | ¿Coincide? | Explicación | Se usa en |
|---|---|---|---|---|---|
| Filas y columnas: 5 151 × 30 y 5 244 × 29 | Sí | Sí | **Sí** | — | prerregistro §2 |
| `_id` repetidos entre clases; `folder_path` = «phishing/<_id>»; `whois_registrar` nulo | 0; 100 %; 100 % | 0; 100 %; 100 % | **Sí** | — | prerregistro §5 |
| Huecos TLS / fechas whois / `remote_ip_isp_org` (ph frente a leg) | 1 273/857 · 674/843 · 243/13 | idénticos | **Sí** | — | — |
| Rango de `scan_date`, phishing: mín / p5 / mediana / máx | 27/01/2022 · 18/01/2023 · 22/03/2023 · 17/04/2023 | idénticos | **Sí** | — | — |
| Rango de `scan_date`, legítimos: mín / p5 / máx | 08/12/2018 · 09/12/2021 · 08/05/2023 | idénticos | **Sí** | — | — |
| Por mes (2021-08 a 2022-01: 871/1; 2023-01: 156/566; 2023-03: 1 175/2 576; 2023-04: 1 506/1 444; 2023-05: 329/0…) | — | idénticos | **Sí** | — | — |
| Semanas ISO 2023-W17 a W19: legítimos / phishing | 856 / 0 | 856 / 0 | **Sí** | — | — |
| Días con datos / días con las dos clases / sitios en ellos | 580 / **179** / **7 528** | 580 / 179 / 7 528 | **Sí** | — | Lab 4 PE1 (AUC intra-día), prerregistro §7.1 |
| Instante del `_id`, por mes (leg/ph): 2023-03 0/2 763; 2023-04 3 436/2 388; 2023-05 1 808/0 | — | idénticos | **Sí** | — | — |
| Antes de 2023: legítimos / phishing (cifra del 03/11) | 35 % / 4,3 % | 35,0 % / 4,3 % | **Sí** | — | PROPUESTA C3 |
| Desfase mediano `_id` − `scan_date`: phishing / legítimos (03/11) | 1 / 33 días | 1 / 33 | **Sí** | — | PROPUESTA C1 |
| `_id` y `scan_date` el mismo día (frente A) | 1 436 | 1 436 | **Sí** | — | — |
| Hosts únicos ph / leg / en las dos clases; hosts que son IP | 5 082 / 5 069 / 2; 47 / 25 | idénticos | **Sí** | — | — |
| eTLD+1 privados: ph / leg / en ambas (sitios); grupos ≥ 2 (sitios) | 3 891 / 4 658 / 12 (369); 465 (2 323) | idénticos | **Sí** | — | — |
| eTLD+1 solo ICANN en ambas clases (sitios) | 27 (921) | 27 (921) | **Sí** | — | — |
| Más poblados: weeblysite.com 205, 000webhostapp.com 160, weebly.com 139, windows.net 66 | — | idénticos | **Sí** | — | — |
| Hosting gratuito ph/leg: ipfs 276/0, weebly 224/120, 000webhostapp 159/1, workers.dev 138/0, glitch.me 96/0, web.app 87/1, repl.co 67/1, square.site 55/0, r2.dev 44/0 | — | idénticos | **Sí** | — | PROPUESTA E4 |
| URL repetidas dentro de ph / dentro de leg / entre clases | 1 / 3 / 0 | 1 / 3 / 0 | **Sí** | — | — |
| URL que apunta a la raíz, ph / leg | 2 357 / 2 847 | 2 357 / 2 847 | **Sí** | Raíz = ruta «» o «/» y sin query | — |
| Inglés: phishing / legítimos | 66,3 / 64,8 % | 66,3 / 64,8 % | **Sí** | — | — |
| Idiomas: phishing / legítimos | 29 / 42 | 29 / 42 | **Sí** | El 42 cuenta el valor nulo como idioma; sin él, son 41 | — |

### 2.6 Datos personales (OE1, CR1c)

| Cifra | 02/11 | Hoy | ¿Coincide? | Explicación | Se usa en |
|---|---|---|---|---|---|
| Correo en la URL, phishing: en claro + base64 | 31 = 27 + 4 | 31 = 27 + 4 | **Sí** | Base64: token [A-Za-z0-9+/_-]{8,} con hasta dos «=» al final. Con «=» dentro del token salían 2 | Lab 4 CR1c (estratos), prerregistro §4 |
| Correo en la URL, legítimos | 12 | 12 | **Sí** | — | — |
| Correo en el texto, phishing (todos de terceros) | 77 (1,5 %), 77 | 77 (1,5 %), 77 | **Sí** | Tercero = eTLD+1 ICANN del correo distinto del del sitio | — |
| Correo en el texto, legítimos / solo de terceros | 902 (17,2 %) / 376 | 902 (17,2 %) / 376 | **Sí** | — | — |
| whois con correo, ph / leg | 4 184 / 4 109 | 4 184 / 4 109 | **Sí** | — | prerregistro §4 (no se distribuye `whois_raw_text`) |
| whois con teléfono, ph / leg | 4 035 / 3 809 | 4 035 / 3 800 | **No** (−9 en leg) | Regex reconstruida: «…phone:» con ≥ 6 dígitos | — |
| whois con nombre u organización del registrante visibles | 1 593 / 1 719 | 1 867 / 1 942 | **No** (+17 %) | La lista de valores «no visibles» (redactado, privado, proxy…) del 02/11 no consta, y la cifra depende mucho de ella: de 1 853 a 2 627 en phishing según la lista. No decide nada, porque `whois_raw_text` no se distribuye en ningún caso | — |

## 3. Qué cambia en los documentos (propuestas; aquí no se edita ninguno)

1. **Lab 6, K7:** «3 539 de los 5 151 sitios de phishing» → «3 455 de los 5 151 sitios de phishing (3 539
   contando los 84 legítimos)». **Lab 2 C2 y PROPUESTA C2:** aclarar que 3 539 cuenta las dos clases.
2. **PROPUESTA C2 y §6:** el «componente de 1 508 sitios en 984 eTLD+1» no se reproduce exactamente. Hoy da
   1 741 en 1 037, y entre 1 574 y 1 761 según el vectorizador. Conviene redactarlo así: «un único
   componente de unos 1 500-1 750 sitios (≈ 15-17 % del corpus) formado por encadenamiento». El tamaño
   definitivo lo dará `particiones.py` con la regla del prerregistro §3.1.
3. **PROPUESTA E2:** quitar «0 en coinbase» (hoy 0,508) o decir que depende del modelo. «Paypal 0,05» se
   sostiene (0,025).
4. **PROPUESTA C1:** el pendiente «su independencia no está demostrada» tiene ya un indicio. La AUC
   intra-día del `_id` es 0,992 en los 179 días con las dos clases (7 528 sitios): `_id` separa las clases
   aunque se fije el día de captura.
5. **Lab 4 C1 / Lab 2 / Lab 11:** «`_id` con AUC 0,992» puede quedarse; hoy da 0,993. «`scan_date` con
   0,897-0,902» también: hoy da 0,902 estratificada y 0,899-0,901 agrupada.
6. **Las 0,974 / 0,967 / 0,951 / 0,865** del Lab 2 §5 y del Lab 3 se reproducen con diferencias de −0,007 a
   +0,006 y el mismo orden: aleatoria > eTLD+1 > temporal > kit. Sirve como indicio exploratorio, que es lo
   que dicen esos labs. Para dar el rango en vez del valor suelto: F1 por kit de 0,70 a 0,91 en 29 sales
   (mediana 0,86).
7. **Nombres cruzados** de `05-Material/PHISHING-borrador/frente-*.md`: siguen sin renombrar, como ya
   anota el Lab 2.

## 4. Referencias

Bravo Roldán, L. A. (2026c). *Semana 03: Planteamiento y formulación del problema de investigación*
[Diapositivas de clase]. Seminario de Investigación, Maestría en Inteligencia Artificial, UNMSM.

Kapoor, S., & Narayanan, A. (2023). Leakage and the reproducibility crisis in machine-learning-based
science. *Patterns, 4*(9), 100804. https://doi.org/10.1016/j.patter.2023.100804

Putra, I. K. A. A. (2023). *Phishing website dataset* (Versión 1) [Conjunto de datos]. Zenodo.
https://doi.org/10.5281/zenodo.8041387

## Discrepancias por resolver antes del tag

**Verificación independiente del 03/11/2026.** Se volvieron a correr, con
`systemd-run --user --scope -p MemoryMax=2G python3 -I` y una carpeta de salida aparte, cinco scripts:
`ph01_kits.py` (180 s), `ph01_marcas.py` (72 s), `ph01_pii.py` (8 s), `ph01_estructura.py` (4 s) y
`ph01_particiones.py` (1 312 s). Los cinco JSON y `grupos_kit_0211.csv` salen **idénticos byte a byte** a
los de esta carpeta. Un script independiente, que no importa `ph01_comun.py`, da los mismos valores:
AUC monótona del `_id` 0,9764; AUC intra-día 0,9919 (179 días, 7 528 sitios); 1 868 / 5 148 textos
distintos; y 3 539 sitios con texto de otro eTLD+1, de los que 3 455 son phishing y 84 legítimos. No se
reejecutó `ph01_atajos.py`. Para la PII se comprobó lo siguiente: ningún JSON tiene «@» ni «http»; los
únicos dominios que aparecen son plataformas de hosting públicas (weeblysite.com, 000webhostapp.com…), y
el CSV solo tiene `_id` de 24 hexadecimales, `y` ∈ {0, 1} y el grupo. No se encontró PII.

**Cómo se lee la tabla.** «Contradicha» significa que la reproducción da otra cifra y que el documento la
presenta como verificada (V). Ninguna es umbral (prerregistro §7). La matriz del Lab 4 no cambia, pero
el texto sí debe corregirse o anotarse. Los números de línea corresponden al estado del 03/11 a las 23:10.

### A. Contradicciones materiales

Cambian la lectura de la cifra o no la reproduce ningún modelo razonable.

| Documento | Línea | Cifra antigua | Cifra reproducida | Nota |
|---|---|---|---|---|
| Lab06-Revision-PRISMA.md (K7) | 367 | «3 539 de los 5 151 sitios de phishing» | 3 455 de 5 151 (3 539 contando los 84 legítimos) | Error de atribución, verificado de forma independiente |
| PROPUESTA.md (C2) | 99 | Componente mayor de 1 508 sitios en 984 eTLD+1 | 1 741 / 1 037. Entre 1 574 y 1 761 sitios en 8 vectorizadores; con la regla del prerregistro §3.1 antes de la ruptura, 1 736 | Solo se sostiene el hecho cualitativo: hay un único componente de más de 520 sitios |
| PROPUESTA.md (§3, grupos G) | 330 | «el componente encadenado de 1 508 sitios» | ≈ 1 736-1 741 | Ídem |
| PROPUESTA.md (E2) | 109 | «0 en coinbase» con la marca retenida | 0,508 | No es robusto. Paypal 0,05 → 0,025 sigue cerca de 0 |
| Lab02-Propuesta-preliminar.md (§5, cautela 1) | 148 | Test por kit: 1 206 de 2 797 (43,1 % de phishing) | 892 de 2 496 (35,7 %) | Grupos reconstruidos y otra clave de hash. El argumento de prevalencia se mantiene, pero el número no |
| PROPUESTA.md (§5.3, 6c) | 368 | Exactitud de marca por kit 0,933 frente a 0,987 aleatoria | 0,941 frente a 0,983. Por eTLD+1 da 0,985, no 0,972 | La caída por kit se sostiene (−0,04). Cualquier frase que diga que cae también por eTLD+1 no se sostiene |

### B. Diferencias numéricas menores

El modelo es reconstruido y la conclusión no cambia, pero la cifra citada como V ya no es la que se
obtiene.

| Documento | Línea | Cifra antigua | Cifra reproducida | Nota |
|---|---|---|---|---|
| Lab04-Matriz-de-consistencia.md (C1) | 71 | `_id` AUC 0,992 | 0,993 en CV estratificada, por eTLD+1 y por kit (HGB); 0,992 intra-día | Se puede dejar 0,992 indicando que es del 02/11, o cambiarlo a 0,993. `scan_date` 0,897-0,902 sí cubre el 0,899-0,902 de hoy |
| Lab02-Propuesta-preliminar.md (C1) | 56 | `_id` AUC 0,992 | 0,993 | Ídem |
| Lab03-Posicionamiento-paradigmatico.md | 143 y 461 | `_id` AUC 0,992 | 0,993 | Ídem |
| Lab11-Metodologia.md | 223 | `_id` AUC 0,992 | 0,993 | Ídem |
| PROPUESTA.md (C1) | 98 | `_id` 0,992 en CV; `whois_raw_text` 0,983 | 0,993; 0,987 (por eTLD+1 0,978) | El 0,976 monótono se reproduce exactamente |
| PROPUESTA.md (§5.3, bloque infra) | 363 | whois 0,853-0,983; `assets_downloaded` 0,723 | 0,863-0,987; `assets_downloaded` 0,740 (eTLD+1 0,699, kit 0,648) | **Omitida en la tabla §2.1**: el 0,723 / 0,685 sale de `revision-metodologia.md` y no se había comparado. Huecos: 0,604 → 0,606 |
| PROPUESTA.md (C2) | 99 | F1 0,967 por dominio frente a 0,865 por kit | 0,966 frente a 0,871 | Por kit, 0,699-0,914 en 29 sales |
| PROPUESTA.md (C5) | 102 | Recall 0,119 con marcas retenidas | 0,146 | Mismo test (766 + 1 654) |
| Lab02-Propuesta-preliminar.md (C5) | 60 | Recall 0,119 | 0,146 | Ídem |
| PROPUESTA.md (E1) | 108 | 0,974 aleatoria frente a 0,865 por kit | 0,972 frente a 0,871 | — |
| Lab02-Propuesta-preliminar.md (§5) | 146 | 0,974 / 0,967 / 0,951 / 0,865 | 0,972 / 0,966 / 0,944 / 0,871 | Se mantiene el orden aleatoria > eTLD+1 > temporal > kit |
| Lab02-Propuesta-preliminar.md (§5, cautela 1) | 148 | Temporal por clase: 1 546 de 3 119 | 1 545 de 3 118 (49,6 %, igual) | Empate en el p70. El 1 476 de 3 130 por eTLD+1 se reproduce exactamente |
| Lab03-Posicionamiento-paradigmatico.md | 141 | 0,974 frente a 0,865 | 0,972 frente a 0,871 | — |
| PROPUESTA.md (§4, F1₀.₅) | 353 | Prevalencia por kit de 0,334 a 0,645 entre sales | 0,348 a 0,658 | El argumento se sostiene |
| Lab02-Propuesta-preliminar.md (C2) y PROPUESTA.md (C2) | 57 y 99 | «3 539 sitios repiten el texto de otro eTLD+1», al lado de «5 151 sitios de phishing» | 3 539 en total = 3 455 de phishing + 84 legítimos | No es falso, pero es ambiguo: conviene decir que cuenta las dos clases |

### C. Sin contradicción

- **PRERREGISTRO-v1.md:** se comprobaron 5 151 × 30 y 5 244 × 29 (l. 51), las 12 marcas comunes (l. 67),
  los 520 sitios = 5 % de 10 395 (l. 86), las 57 marcas con ≥ 20 sitios de una sola marca (l. 104) y los
  179 días con las dos clases (l. 233). Todo se reproduce y **no hay discrepancias**.
- **Lab04:** se reproducen 1 868 / 5 151 (l. 72), las 86 etiquetas (l. 75 y 131) y los 179 días /
  7 528 sitios (l. 128).
- **PROPUESTA:** 35 % / 4,3 % (l. 100 y 364), 856 / 0 en W17-W19 (l. 364), 57 marcas (l. 342), 73,2 % y
  0 % en genericemail (l. 368), y desfase de 1 / 33 días (l. 98).
- **Lab 11:** 0,897-0,902 (l. 222), 73,2 % (l. 398) y 1 868 / 5 151 (l. 430).
- **No comprobado en esta verificación:** las cifras de `reloj_scan_date.py` (1 465 legítimos, 97,5 %,
  14,1 %; PROPUESTA l. 98, Lab 11 l. 173), porque ese script no se reejecutó, y el 0,980 / 0,955 / 0,947
  del piloto del 31/10 (Lab 3, l. 138-139), que queda fuera de PH01.

### D. Observaciones sobre este documento

- §1: `ph01_kits.py` tarda unos 3 min, no «~1 min», y `ph01_particiones.py` unos 22 min.
- §2.1: añadir la fila de `assets_downloaded` (02/11: 0,723 / 0,685; hoy: 0,740 / 0,699).
- La AUC de §2.1 se calcula con HistGradientBoosting y la semilla 20261102. Lab 4 (l. 128) y el
  prerregistro (§CR1a, l. 233) fijan para la medición confirmatoria una **LR** con StratifiedGroupKFold
  por **G** y la semilla **20261106**. Las cifras de PH01 no sustituyen a CR1a: `particiones.py` las
  tendrá que volver a medir con la regla del prerregistro.

**Aplicado el 03/11/2026 en:** `03-Laboratorios/Lab02-Propuesta-preliminar.md`, `03-Laboratorios/Lab03-Posicionamiento-paradigmatico.md`, `03-Laboratorios/Lab04-Matriz-de-consistencia.md`, `03-Laboratorios/Lab06-Revision-PRISMA.md`, `03-Laboratorios/Lab11-Metodologia.md`, `04-Proyecto/PROPUESTA.md`, `02-Lecturas/Ficha-L05.md`, `03-Laboratorios/gen_lab02_resumen.py` y la lámina regenerada `03-Laboratorios/Lab02-resumen-grafico.svg` / `.png` / `.pdf`. El prerregistro no se tocó.
