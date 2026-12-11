"""PH01 · Funciones comunes de la reproducción de la auditoría del 02/11/2026.

No es un script: lo importan los ph01_*.py de esta carpeta. Como se ejecutan con `python3 -I`
(que no añade la carpeta del script a sys.path), cada script inserta su propia carpeta a mano.

Decisiones fijadas aquí (valen para todos los bloques):
- Clase: y = 1 phishing (phishing.csv), y = 0 legítimo (not-phishing.csv).
- eTLD+1: libpsl del sistema por ctypes (lista integrada del 06/03/2024, la misma que usó la
  auditoría del 02/11). Con sección privada = psl_registrable_domain; solo ICANN = recorrido de
  etiquetas con psl_is_public_suffix2(PSL_TYPE_ICANN). Las IP se toman literales.
- Texto normalizado: NFKC, minúsculas, correos -> <EMAIL>, espacios colapsados (prerregistro §3.1).
- Instante del _id: primeros 4 bytes del ObjectId (segundos Unix, UTC).
- Las salidas JSON nunca llevan correos, URL ni textos de los sitios: solo conteos y métricas.
"""
import ctypes
import hashlib
import ipaddress
import json
import platform
import re
import sys
import unicodedata
from pathlib import Path

import numpy as np
import pandas as pd

ARCHIVOS = {1: "phishing.csv", 0: "not-phishing.csv"}

# --------------------------------------------------------------------------- lectura

def cargar(D, cols):
    """Lee solo `cols` de los dos CSV (dtype str, sin convertir "null"). Añade y."""
    partes = []
    for y, nombre in ARCHIVOS.items():
        ruta = Path(D) / nombre
        cab = pd.read_csv(ruta, nrows=0).columns
        usar = [c for c in cols if c in cab]
        df = pd.read_csv(ruta, usecols=usar, dtype=str, keep_default_na=False)
        for c in cols:
            if c not in df.columns:
                df[c] = ""
        df["y"] = y
        partes.append(df[list(cols) + ["y"]])
    return pd.concat(partes, ignore_index=True)


def es_nulo(s):
    return s.isin(["null", "", "None", "nan"])


def sha256_archivo(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def procedencia(D, script):
    import sklearn
    import scipy
    return {
        "script": Path(script).name,
        "sha256_script": sha256_archivo(script),
        "sha256_ph01_comun": sha256_archivo(__file__),
        "sha256_csv": {n: sha256_archivo(Path(D) / n) for n in
                       ["phishing.csv", "not-phishing.csv", "brands.csv"]},
        "python": sys.version.split()[0],
        "pandas": pd.__version__, "numpy": np.__version__,
        "sklearn": sklearn.__version__, "scipy": scipy.__version__,
        "plataforma": platform.platform(),
        "psl_lista": psl_fecha(),
    }


def guardar(obj, ruta):
    def conv(o):
        if isinstance(o, (np.integer,)):
            return int(o)
        if isinstance(o, (np.floating,)):
            return float(o)
        if isinstance(o, np.ndarray):
            return o.tolist()
        if isinstance(o, (pd.Timestamp,)):
            return o.isoformat()
        raise TypeError(type(o))
    Path(ruta).write_text(json.dumps(obj, ensure_ascii=False, indent=1, default=conv) + "\n",
                          encoding="utf-8")

# --------------------------------------------------------------------------- PSL

_L = ctypes.CDLL("libpsl.so.5")
_L.psl_builtin.restype = ctypes.c_void_p
_L.psl_registrable_domain.restype = ctypes.c_char_p
_L.psl_registrable_domain.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
_L.psl_is_public_suffix2.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
_L.psl_is_public_suffix2.restype = ctypes.c_int
_L.psl_builtin_file_time.restype = ctypes.c_long
_PSL = _L.psl_builtin()
PSL_TYPE_ICANN = 1


def psl_fecha():
    return pd.Timestamp(_L.psl_builtin_file_time(), unit="s", tz="UTC").isoformat()


def host_de(dominio):
    h = str(dominio).strip().lower().rstrip(".")
    h = re.sub(r"^[a-z][a-z0-9+.-]*://", "", h).split("/")[0].split("?")[0]
    if h.startswith("[") and "]" in h:
        return h[1:h.index("]")]
    if h.count(":") == 1:
        h = h.split(":")[0]
    return h


def es_ip(h):
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def etld1(host, privada=True):
    h = host_de(host)
    if not h or es_ip(h):
        return h
    try:
        hb = h.encode("idna").decode("ascii") if any(ord(c) > 127 for c in h) else h
    except Exception:
        hb = h
    if privada:
        r = _L.psl_registrable_domain(_PSL, hb.encode())
        return r.decode() if r else hb
    et = hb.split(".")
    for i in range(len(et)):
        suf = ".".join(et[i:])
        if _L.psl_is_public_suffix2(_PSL, suf.encode(), PSL_TYPE_ICANN):
            return ".".join(et[max(i - 1, 0):]) if i > 0 else hb
    return hb

# --------------------------------------------------------------------------- texto

RE_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
RE_ESP = re.compile(r"\s+")


def norm_texto(s):
    s = unicodedata.normalize("NFKC", str(s)).lower()
    s = RE_EMAIL.sub("<EMAIL>", s)
    return RE_ESP.sub(" ", s).strip()

# --------------------------------------------------------------------------- tiempo

def instante_id(ids):
    return pd.to_datetime(ids.str[:8].map(lambda h: int(h, 16)), unit="s", utc=True)


def a_segundos(t):
    """Segundos Unix (float, NaN si falta) de una serie de fechas, sea cual sea su resolución."""
    t = pd.Series(t)
    if t.dt.tz is not None:
        t = t.dt.tz_convert(None)
    t = t.dt.as_unit("s")          # en segundos no hay desbordamiento (hay fechas whois del año 1)
    x = t.astype("int64").to_numpy(dtype=float)
    x[t.isna().to_numpy()] = np.nan
    return x


def fecha(s):
    return pd.to_datetime(s.where(~es_nulo(s)), errors="coerce", utc=True, format="ISO8601")

# --------------------------------------------------------------------------- hash de partición

SAL_0211 = "putra-8041387-2026-11-06:"


def cubeta(clave, sal=SAL_0211):
    """Entero 0..99 a partir de SHA-256(sal + clave)."""
    return int(hashlib.sha256((sal + str(clave)).encode("utf-8")).hexdigest(), 16) % 100
