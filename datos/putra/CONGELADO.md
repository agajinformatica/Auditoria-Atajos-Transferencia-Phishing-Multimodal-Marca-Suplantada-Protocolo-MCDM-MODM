# Congelado del dataset de Putra (subconjunto útil)

- **Fuente:** Phishing Website Dataset, Zenodo DOI 10.5281/zenodo.8041387, licencia CC BY 4.0, consultado 2026-11-03T20:28:31-0500.
- **Qué se congeló:** por cada sitio, `index.html` (guardado como `index.html.txt`) y `screenshots/index_js_off.jpg` (como `shot_js_off.jpg`), más los tres CSV. Cada miembro se verificó contra el CRC-32 del directorio central del ZIP de Zenodo; los CSV, contra el MD5 de la API.
- **Terminado:** 03/11/2026, 21:44 (-05), **20 780 miembros, 0 errores**. Script: `descargar_subconjunto.py`.
- **Dónde está:** `~/datos/phishing-putra-zenodo-8041387/` en el portátil personal (3,7 GB descomprimidos). No va al repositorio.
- **Huella del manifiesto:** `sha256 4cd07ad40d426e489ef1d9a620cbba712acb3c0e843507b684806348bd79ca1d` de `MANIFIESTO.csv` (aquí, con zip, miembro, CRC-32, bytes y SHA-256 de cada archivo).

| Clase | Sitios | Capturas | HTML |
|---|---|---|---|
| phishing | 5151 | 5151 | 5142 |
| not-phishing | 5244 | 5244 | 5243 |

Los sitios sin `index.html` en el ZIP original no tienen HTML aquí; no es un fallo de la descarga.

**Verificar la copia:** `cd ~/datos/phishing-putra-zenodo-8041387 && python3 -I -c "import csv,hashlib;bad=[r['miembro'] for r in csv.DictReader(open('MANIFIESTO.csv')) if hashlib.sha256(open(r['zip'].split('_')[0]+'/'+r['miembro'].split('/')[0]+'/'+('shot_js_off.jpg' if r['miembro'].endswith('.jpg') else 'index.html.txt'),'rb').read()).hexdigest()!=r['sha256']];print(len(bad),'distintos')"`

**Seguridad:** los HTML son kits de phishing. Solo se leen como texto; nunca se abren en un navegador.
