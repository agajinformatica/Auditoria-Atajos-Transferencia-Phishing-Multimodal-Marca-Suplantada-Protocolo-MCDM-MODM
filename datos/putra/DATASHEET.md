# Ficha de datos del corpus auditado de Putra

Ficha de datos (*datasheet*) según las preguntas de Gebru et al. (2021), para el corpus derivado que usa la tesis: el subconjunto congelado del *Phishing Website Dataset* de Putra (2023) con sus grupos de kit. Las cifras salen del prerregistro ([`PRERREGISTRO-v1.md`](../../prerregistro/PRERREGISTRO-v1.md), §2 a §5), de [`CONGELADO.md`](CONGELADO.md) y de los JSON del piloto exploratorio PH01 ([`../../experimentos/ph01-auditoria-putra/`](../../experimentos/ph01-auditoria-putra/)).

**Estado (11/12/2026).** El corpus está congelado y auditado de forma exploratoria. Las particiones prerregistradas (`particiones.csv`), la auditoría confirmatoria del criterio CR1 y el enmascarado auditado de la información personal están pendientes; esta ficha se actualizará con ellos.

---

## 1. Motivación

- **Para qué se creó.** Para medir en qué medida el desempeño de la detección de phishing web y de la identificación de la marca suplantada estimado en Putra se sostiene al controlar los atajos de metadatos, la fuga por kit, el tiempo y la procedencia de los datos (objetivo general de la tesis). El corpus derivado es el producto del objetivo específico OE1.
- **Quién lo creó.** Arnold Jonatan Alvarado Giron, tesista de la Maestría en Inteligencia Artificial de la Universidad Nacional Mayor de San Marcos (UNMSM). El corpus original es de I Kadek Agus Ariesta Putra.
- **Financiamiento.** Ninguno; trabajo de tesis con recursos propios.

## 2. Composición

- **Qué es una instancia.** Un sitio web: su fila de metadatos y texto en los CSV, su HTML (`index.html.txt`) y su captura sin JavaScript (`shot_js_off.jpg`, de 1920 × 995).
- **Cuántas hay.**

| Clase | Sitios | Columnas | Capturas | HTML |
|---|---:|---:|---:|---:|
| Phishing | 5 151 | 30 | 5 151 | 5 142 |
| Legítimos | 5 244 | 29 | 5 244 | 5 243 |
| **Total** | **10 395** | | **10 395** | **10 385** |

- **Es un censo, no una muestra.** Se usa el corpus publicado completo. No es una muestra probabilística de la web: es un conjunto dado.
- **Etiquetas.** La clase (phishing o legítimo) viene del archivo de origen. La marca suplantada viene de la columna `brands`, que solo existe en phishing: 86 etiquetas distintas y 5 186 asignaciones (5 118 sitios con una marca, 31 con dos y 2 con tres). Hay 57 marcas con 20 sitios o más de una sola marca. Las etiquetas son las del autor original; su ruido no se estima.
- **Periodo.** `scan_date` va del 27/01/2022 al 17/04/2023 en phishing y del 08/12/2018 al 08/05/2023 en legítimos. El 35,0 % de los legítimos y el 4,3 % del phishing son anteriores a 2023. Solo 179 de los 580 días con datos tienen las dos clases (7 528 sitios).
- **Datos que faltan.** 10 sitios no traen `index.html` en el ZIP original (9 de phishing y 1 legítimo); no es un fallo de la descarga. Los campos TLS faltan en 1 273 sitios de phishing y 857 legítimos, y las fechas de whois, en 674 y 843.
- **Relaciones entre instancias.** Muchos sitios son copias de un mismo kit: los 5 151 sitios de phishing tienen solo 1 868 textos distintos, y 3 455 repiten el texto de un sitio de otro dominio registrable. Por eso el corpus se acompaña de **grupos de kit** (ver el apartado 4).
- **Particiones recomendadas.** Las del prerregistro (§3): P0, aleatoria, solo como referencia; P1, por grupo de kit con purga; P2′, temporal por clase con purga de kit; P5, de marcas retenidas. No se recomienda ninguna partición aleatoria para estimar desempeño.
- **Errores, ruido y redundancias conocidos.** El instante de inserción codificado en el `_id` separa las clases casi por completo (AUC exploratoria de 0,993) y `scan_date` también las separa (0,902): son artefactos de la recolección, no rasgos de los sitios. La lista de columnas prohibidas está en el prerregistro (§5).
- **Autocontenido.** No. Depende del registro de Zenodo 10.5281/zenodo.8041387 (versión 1), del que se descarga con [`descargar_subconjunto.py`](descargar_subconjunto.py).
- **Datos confidenciales o personales.** Sí, de terceros: hay correos en la URL de 31 sitios de phishing (27 en claro y 4 en base64) y de 12 legítimos; correos en el texto visible de 77 sitios de phishing y 902 legítimos, y datos de registrantes en `whois_raw_text`. Son conteos del piloto PH01; ningún valor se publica aquí.
- **Contenido que puede resultar ofensivo o dañino.** Los HTML son kits de phishing reales. Se tratan como contenido no confiable.

## 3. Recolección

- **Cómo se obtuvieron los datos originales.** Los recogió y etiquetó el autor original; su procedimiento está descrito en el registro de Zenodo. Aquí no se recolectó ningún sitio nuevo ni se visitó ninguna URL.
- **Cómo se obtuvo el subconjunto.** Por peticiones HTTP Range sobre los ZIP de Zenodo, sin descargar los 38,5 GB completos: dos miembros por sitio (`index.html` y `screenshots/index_js_off.jpg`) y los tres CSV (`phishing.csv`, `not-phishing.csv` y `brands.csv`). Consulta del 03/11/2026; 20 780 miembros, 0 errores.
- **Verificación.** Cada miembro, contra el CRC-32 del directorio central del ZIP; los CSV, contra el MD5 de la API de Zenodo. [`MANIFIESTO.csv`](MANIFIESTO.csv) registra ZIP, miembro, CRC-32, bytes y SHA-256 de cada archivo, y [`SHA256SUMS`](SHA256SUMS), los SHA-256 de los tres CSV.
- **Revisión ética.** No intervienen sujetos humanos. Es un análisis secundario de un corpus con licencia abierta.

## 4. Preprocesamiento, limpieza y etiquetado

- **Grupos de kit.** Componentes conexos entre sitios que comparten dominio registrable (eTLD+1, lista de sufijos públicos con sección privada) o cuyo texto tiene un coseno TF-IDF ≥ 0,95 o el mismo hash; los componentes de más de 520 sitios (5 % del corpus) se reagrupan por enlace completo (prerregistro, §3.1). La versión exploratoria, sin ruptura del componente mayor, está en [`grupos_kit_0211.csv`](../../experimentos/ph01-auditoria-putra/grupos_kit_0211.csv) (`_id`, clase y grupo): 5 528 grupos, con un único componente de más de 520 sitios (1 741 sitios en 1 037 dominios registrables). La versión definitiva saldrá con `particiones.csv`.
- **Purga.** Sale de la prueba todo sitio con un vecino de coseno ≥ 0,95 en el entrenamiento de esa partición (prerregistro, §3.2).
- **Enmascarado de información personal.** Correos → `<EMAIL>`, también tras una doble decodificación de la URL; base64 que decodifica a un correo → `<EMAIL_B64>`; URL → `<URL>`; se quitan la query y el fragmento de la URL (prerregistro, §4). El recall del enmascarado se auditará en 200 instancias revisadas a mano (criterio CR1c). **Pendiente.**
- **Lectura segura.** El HTML se guarda con sufijo `.txt` y se lee como bytes y texto, sin red y sin JavaScript. Nunca se abre en un navegador, no se extraen los `.js` y no se visita ninguna URL.
- **Datos crudos.** Se conservan fuera del repositorio, en la carpeta local de datos (3,7 GB descomprimidos).

## 5. Usos

- **Para qué se ha usado.** Para el piloto exploratorio PH01 (noviembre de 2026), que leyó solo los CSV.
- **Para qué se usará.** Para la auditoría (CR1), la hipótesis general HG (como partición P0), la hipótesis de marca H1 (entrenamiento de la sonda y marcas retenidas) y la prueba interna de la cascada (PP1).
- **Usos desaconsejados.** Estimar el desempeño de un detector con una partición aleatoria; usar como rasgo `_id`, `folder_path`, `scan_date`, `brands`, el orden o el número de ZIP o el nombre de archivo; generar phishing o estudiar técnicas de evasión; inferir algo sobre marcas peruanas, que el corpus no contiene.
- **Límites.** Cerca de dos tercios del texto está en inglés (66,3 % en phishing y 64,8 % en legítimos). La distribución de marcas es muy desigual: la primera reúne el 21,4 % de las asignaciones, y las diez primeras, el 56,5 %.

## 6. Distribución

- **Qué se distribuye aquí.** Identificadores (`_id`), huellas (CRC-32 y SHA-256), asignaciones de grupo y scripts que transforman el original. **No** se redistribuyen textos, HTML, capturas ni `whois_raw_text`, aunque estén enmascarados.
- **Licencia.** El corpus original tiene licencia CC BY 4.0, que cubre la compilación y no el contenido de terceros. Los archivos derivados de este repositorio la conservan, con atribución a Putra (2023). El código es MIT.
- **Marcas de terceros.** Los nombres de las marcas se usan solo como etiquetas de clase.

## 7. Mantenimiento

- **Quién lo mantiene.** El autor de la tesis, mediante las incidencias (*issues*) de este repositorio.
- **Versiones.** Esta ficha describe el congelado del 03/11/2026. Los cambios se harán en commits fechados; las particiones definitivas se publicarán con la etiqueta `prerreg-v1.1`.
- **Retiro.** Quien tenga derechos sobre un sitio del corpus o figure en él puede pedir que su identificador salga de los archivos derivados abriendo una incidencia. El retiro del corpus original corresponde a su autor, en Zenodo.

---

## Referencias

Gebru, T., Morgenstern, J., Vecchione, B., Vaughan, J. W., Wallach, H., Daumé III, H., & Crawford, K. (2021). Datasheets for datasets. *Communications of the ACM, 64*(12), 86-92. https://doi.org/10.1145/3458723

Putra, I. K. A. A. (2023). *Phishing website dataset* (Versión 1) [Conjunto de datos]. Zenodo. https://doi.org/10.5281/zenodo.8041387
