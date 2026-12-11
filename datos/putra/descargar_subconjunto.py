#!/usr/bin/env python3
"""Congela el subconjunto útil del Phishing Website Dataset (Putra, Zenodo 10.5281/zenodo.8041387, CC BY 4.0).

Baja, por peticiones HTTP Range y sin descargar los 38,5 GB de ZIP, solo dos miembros por sitio:
  <id>/index.html                      -> se guarda como index.html.txt (nunca se abre en un navegador)
  <id>/screenshots/index_js_off.jpg    -> se guarda como shot_js_off.jpg
Cada miembro se verifica contra el CRC-32 del directorio central del ZIP de Zenodo. Además baja los tres CSV
(phishing.csv, not-phishing.csv, brands.csv) y verifica su MD5 contra la API.

Es reanudable: un archivo ya presente con el tamaño correcto no se vuelve a pedir. Al terminar escribe
MANIFIESTO.csv (zip, miembro, crc32, tamaño, sha256) y SHA256SUMS de los CSV.

Seguridad: los ZIP contienen kits de phishing. No se extrae ningún .js ni otro miembro; el HTML se guarda con
sufijo .txt y solo se lee como texto.

Uso:  python3 -I descargar_subconjunto.py <carpeta_destino> [hilos]
"""
import concurrent.futures as cf
import csv
import hashlib
import io
import json
import os
import struct
import sys
import time
import urllib.error
import urllib.request
import zipfile
import zlib

REC = "https://zenodo.org/api/records/8041387"
QUIERO = {"index.html": "index.html.txt", "index_js_off.jpg": "shot_js_off.jpg"}
UA = {"User-Agent": "seminario-unmsm-descarga/1.0"}
RITMO = float(os.environ.get("PETICIONES_POR_SEG", "0.9"))  # Zenodo devuelve 429 si se le pide más
_candado, _ultima = __import__("threading").Lock(), [0.0]


def esperar_turno():
    with _candado:
        espera = _ultima[0] + 1 / RITMO - time.time()
        if espera > 0:
            time.sleep(espera)
        _ultima[0] = time.time()


def pedir(url, a=None, b=None, intentos=10):
    for k in range(intentos):
        esperar_turno()
        try:
            h = dict(UA)
            if a is not None:
                h["Range"] = f"bytes={a}-{b}"
            with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=180) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            espera = int(e.headers.get("Retry-After", 0) or 0) or 30 * (k + 1)
            print(f"reintento {k + 1} {url[-40:]} {a}: {e} · espero {espera} s", file=sys.stderr)
            time.sleep(espera)
        except Exception as e:  # red inestable: reintento con espera creciente
            print(f"reintento {k + 1} {url[-40:]} {a}: {e}", file=sys.stderr)
            time.sleep(10 * (k + 1))
    raise RuntimeError(f"falló {url} {a}-{b}")


class RangoZip(io.RawIOBase):
    """Archivo de solo lectura sobre HTTP Range; solo se usa para leer el directorio central."""

    def __init__(self, url, size, cola=8 * 1024 * 1024):
        self.url, self.size, self.pos = url, size, 0
        self.ini = max(0, size - cola)
        self.cache = pedir(url, self.ini, size - 1)

    def seekable(self): return True
    def readable(self): return True
    def tell(self): return self.pos

    def seek(self, o, w=0):
        self.pos = o if w == 0 else (self.pos + o if w == 1 else self.size + o)
        return self.pos

    def read(self, n=-1):
        n = self.size - self.pos if n < 0 else n
        a, b = self.pos, min(self.size, self.pos + n)
        d = self.cache[a - self.ini:b - self.ini] if a >= self.ini else pedir(self.url, a, b - 1)
        self.pos = b
        return d


def extraer(blob, base, info, destino):
    """Descomprime un miembro desde un bloque ya descargado que empieza en el byte `base` y verifica el CRC."""
    blob = blob[info.header_offset - base:]
    firma, *_ = struct.unpack("<I", blob[:4])
    if firma != 0x04034B50:
        raise ValueError(f"encabezado local inválido en {info.filename}")
    n_nombre, n_extra = struct.unpack("<HH", blob[26:30])
    ini = 30 + n_nombre + n_extra
    comp = blob[ini:ini + info.compress_size]
    if info.compress_type == zipfile.ZIP_STORED:
        datos = comp
    elif info.compress_type == zipfile.ZIP_DEFLATED:
        datos = zlib.decompress(comp, -15)
    else:
        raise ValueError(f"compresión no soportada {info.compress_type} en {info.filename}")
    if zlib.crc32(datos) & 0xFFFFFFFF != info.CRC or len(datos) != info.file_size:
        raise ValueError(f"CRC o tamaño no coinciden en {info.filename}")
    tmp = destino + ".part"
    with open(tmp, "wb") as f:
        f.write(datos)
    os.replace(tmp, destino)
    return hashlib.sha256(datos).hexdigest()


def fin_miembro(info):
    return info.header_offset + 30 + len(info.filename.encode()) + 1024 + info.compress_size


def bajar_sitio(url, grupo):
    """grupo = [(info, destino), ...] de un mismo sitio. Una petición si los miembros están cerca; si no, una cada uno."""
    a = min(i.header_offset for i, _ in grupo)
    b = max(fin_miembro(i) for i, _ in grupo)
    utiles = sum(i.compress_size for i, _ in grupo)
    if len(grupo) > 1 and (b - a) <= 3 * utiles + 2_000_000:
        blob = pedir(url, a, b)
        return [(i, extraer(blob, a, i, d)) for i, d in grupo]
    salida = []
    for i, d in grupo:
        blob = pedir(url, i.header_offset, fin_miembro(i))
        salida.append((i, extraer(blob, i.header_offset, i, d)))
    return salida


def main(dest, hilos=4):
    os.makedirs(dest, exist_ok=True)
    rec = json.loads(pedir(REC))
    meta = {"doi": rec.get("doi"), "licencia": rec["metadata"].get("license"), "version": rec["metadata"].get("version"),
            "consultado": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    json.dump(meta, open(os.path.join(dest, "ORIGEN.json"), "w"), indent=1)

    # 1) CSV con verificación MD5
    sums = []
    for f in rec["files"]:
        if not f["key"].endswith(".csv"):
            continue
        ruta = os.path.join(dest, f["key"])
        md5_api = f["checksum"].split(":", 1)[1]
        if not (os.path.exists(ruta) and hashlib.md5(open(ruta, "rb").read()).hexdigest() == md5_api):
            datos = pedir(f["links"]["self"])
            if hashlib.md5(datos).hexdigest() != md5_api:
                raise ValueError(f"MD5 no coincide en {f['key']}")
            open(ruta, "wb").write(datos)
        sums.append(f"{hashlib.sha256(open(ruta, 'rb').read()).hexdigest()}  {f['key']}")
    open(os.path.join(dest, "SHA256SUMS"), "w").write("\n".join(sums) + "\n")
    print("CSV verificados por MD5:", len(sums), flush=True)

    # 2) Miembros de cada ZIP por Range
    filas, t0, n_ok, n_salt, errores = [], time.time(), 0, 0, []
    for f in sorted(rec["files"], key=lambda x: x["key"]):
        if not f["key"].endswith(".zip"):
            continue
        url, clase = f["links"]["self"], f["key"].split("_")[0]
        z = zipfile.ZipFile(RangoZip(url, f["size"]))
        tareas = []
        for info in z.infolist():
            partes = info.filename.split("/")
            nombre = partes[-1]
            es_html = len(partes) == 2 and nombre == "index.html"
            es_jpg = len(partes) == 3 and partes[1] == "screenshots" and nombre == "index_js_off.jpg"
            if not (es_html or es_jpg):
                continue
            carpeta = os.path.join(dest, clase, partes[0])
            os.makedirs(carpeta, exist_ok=True)
            destino = os.path.join(carpeta, QUIERO[nombre])
            tareas.append((info, destino))
        por_sitio = {}
        for info, destino in tareas:
            if os.path.exists(destino) and os.path.getsize(destino) == info.file_size:
                sha = hashlib.sha256(open(destino, "rb").read()).hexdigest()
                filas.append((f["key"], info.filename, f"{info.CRC:08x}", info.file_size, sha))
                n_salt += 1
            else:
                por_sitio.setdefault(info.filename.split("/")[0], []).append((info, destino))
        with cf.ThreadPoolExecutor(hilos) as ex:
            futuros = {ex.submit(bajar_sitio, url, g): s for s, g in por_sitio.items()}
            for fu in cf.as_completed(futuros):
                try:
                    for info, sha in fu.result():
                        filas.append((f["key"], info.filename, f"{info.CRC:08x}", info.file_size, sha))
                        n_ok += 1
                except Exception as e:
                    errores.append((f["key"], futuros[fu], str(e)))
        print(f"{f['key']}: {len(tareas)} miembros · nuevos {n_ok} · ya estaban {n_salt} · errores {len(errores)} · "
              f"{(time.time() - t0) / 60:.1f} min", flush=True)

    with open(os.path.join(dest, "MANIFIESTO.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["zip", "miembro", "crc32", "bytes", "sha256"])
        w.writerows(sorted(filas))
    if errores:
        with open(os.path.join(dest, "ERRORES.csv"), "w", newline="") as fh:
            csv.writer(fh).writerows(errores)
    print(f"FIN · {len(filas)} miembros en el manifiesto · {len(errores)} errores · {(time.time() - t0) / 60:.1f} min")


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) == 3 else 4)
