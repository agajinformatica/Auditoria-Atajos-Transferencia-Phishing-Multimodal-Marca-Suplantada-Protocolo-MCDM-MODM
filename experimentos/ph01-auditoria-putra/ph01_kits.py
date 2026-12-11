"""PH01 · Bloque «dominios, duplicados y grupos de kit» (frente B del 02/11/2026, §4).

Uso (desde ~, nunca desde la carpeta de datos):
  systemd-run --user --scope -p MemoryMax=2G python3 -I ph01_kits.py \
      ~/datos/phishing-putra-zenodo-8041387 [carpeta_salida]

Lee solo `_id`, `domain`, `url`, `features.text` y `brands`. Salidas (sin URL, textos ni correos):
  ph01_kits.json        conteos de hosts, eTLD+1, hosting gratuito, URL, texto repetido, casi
                        duplicados, grupos de kit y sensibilidad del componente mayor.
  grupos_kit_0211.csv   _id, y, grupo (reconstrucción de los grupos del 02/11; lo usan
                        ph01_atajos.py, ph01_particiones.py y ph01_marcas.py).

Reconstrucción (los scripts del 02/11 se perdieron en /tmp):
- Texto «normalizado» de la auditoría del 02/11: minúsculas, cada dígito ASCII -> "0" y espacios
  colapsados. Es la única de 20 variantes probadas que da exactamente 1 868 textos distintos en
  phishing y 5 148 en legítimos. OJO: no es la normalización del prerregistro §3.1 (NFKC + correos).
- Casi duplicados: TfidfVectorizer(sublinear_tf=True, min_df=2) sobre `features.text` sin normalizar,
  coseno exacto por bloques de 500 filas. Es la variante (de 32) que más se acerca a la tabla del 02/11.
- Grupo de kit (regla del 02/11): componentes conexos de «mismo eTLD+1 (con sección privada) o
  coseno >= 0,95», sin ruptura de encadenamiento (la ruptura es del prerregistro §3.1, punto 5).
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ph01_comun import (cargar, etld1, es_ip, guardar, host_de, procedencia, RE_ESP, norm_texto)  # noqa: E402

import json  # noqa: E402
from urllib.parse import urlsplit  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
import scipy.sparse as sp  # noqa: E402
from scipy.sparse.csgraph import connected_components  # noqa: E402
from sklearn.feature_extraction.text import TfidfVectorizer  # noqa: E402

D = sys.argv[1]
OUT = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).resolve().parent
UMBRAL = 0.95
EPS = 1e-9


def norm_0211(s):
    return RE_ESP.sub(" ", re.sub(r"[0-9]", "0", str(s).lower())).strip()


df = cargar(D, ["_id", "domain", "url", "features.text", "brands"])
y = df["y"].to_numpy()
ph = y == 1
n = len(df)
df["host"] = df["domain"].map(host_de)
df["e1"] = df["host"].map(etld1)
df["e1_icann"] = df["host"].map(lambda h: etld1(h, privada=False))
R = {"procedencia": procedencia(D, __file__)}

# ------------------------------------------------------------------ hosts y eTLD+1
def compartidos(col):
    a, b = set(df.loc[ph, col]), set(df.loc[~ph, col])
    inter = a & b
    return {"phishing": len(a), "legitimos": len(b), "en_ambas_clases": len(inter),
            "sitios_en_compartidos": int(df[col].isin(inter).sum())}

vc = df["e1"].value_counts()
R["hosts"] = {**compartidos("host"),
              "hosts_ip": {"phishing": int(df.loc[ph, "host"].map(es_ip).sum()),
                           "legitimos": int(df.loc[~ph, "host"].map(es_ip).sum())},
              "domain_igual_host_de_url": float((df["url"].map(host_de) == df["host"]).mean())}
R["etld1_privada"] = {**compartidos("e1"),
                      "grupos_con_2_o_mas_sitios": int((vc >= 2).sum()),
                      "sitios_en_esos_grupos": int(vc[vc >= 2].sum()),
                      "mas_poblados": {k: int(v) for k, v in vc.head(4).items()}}
R["etld1_solo_icann"] = compartidos("e1_icann")

HOSTING = ["ipfs", "weebly", "000webhostapp", "workers.dev", "glitch.me", "web.app", "repl.co",
           "square.site", "r2.dev"]
R["hosting_gratuito_sitios_ph_leg"] = {
    k: [int((df["host"].str.contains(k, regex=False) & ph).sum()),
        int((df["host"].str.contains(k, regex=False) & ~ph).sum())] for k in HOSTING}

# ------------------------------------------------------------------ URL
def url_raiz(u):
    s = urlsplit(str(u).strip())
    return s.path in ("", "/") and not s.query

df["raiz"] = df["url"].map(url_raiz)
urls = df.groupby("url")["y"].agg(["size", "nunique", "first"])
R["url"] = {
    "url_repetidas_dentro_de_phishing": int(((urls["size"] > 1) & (urls["nunique"] == 1) & (urls["first"] == 1)).sum()),
    "url_repetidas_dentro_de_legitimos": int(((urls["size"] > 1) & (urls["nunique"] == 1) & (urls["first"] == 0)).sum()),
    "url_en_ambas_clases": int((urls["nunique"] > 1).sum()),
    "url_raiz": {"phishing": int((df["raiz"] & ph).sum()), "legitimos": int((df["raiz"] & ~ph).sum())},
}

# ------------------------------------------------------------------ texto exactamente repetido
df["t"] = df["features.text"].map(norm_0211)
ex = {}
for nombre, m in [("phishing", ph), ("legitimos", ~ph)]:
    s = df.loc[m, "t"]
    c = s.map(s.value_counts())
    ex[nombre] = {"sitios": int(m.sum()), "textos_distintos": int(s.nunique()),
                  "sitios_que_comparten_texto": int((c > 1).sum())}
g_e1 = df.groupby("t")["e1"].nunique()
multi = df["t"].isin(set(g_e1[g_e1 > 1].index))
ex["sitios_con_texto_de_otro_etld1"] = {"total": int(multi.sum()), "phishing": int((multi & ph).sum()),
                                        "legitimos": int((multi & ~ph).sum())}
ex["grupo_de_texto_mas_grande_phishing"] = int(df.loc[ph, "t"].value_counts().iloc[0])
g_y = df.groupby("t")["y"].nunique()
ex["sitios_que_comparten_texto_entre_clases"] = int(df["t"].isin(set(g_y[g_y > 1].index)).sum())
# misma cuenta con la normalización del prerregistro §3.1 (NFKC + correos), para comparar
tp = df["features.text"].map(norm_texto)
ex["con_normalizacion_prerregistro_3_1"] = {
    "textos_distintos_phishing": int(tp[ph].nunique()), "textos_distintos_legitimos": int(tp[~ph].nunique())}
R["texto_exacto"] = ex
del tp

# ------------------------------------------------------------------ coseno y grupos
e1_cod = pd.factorize(df["e1"])[0]
B = sp.coo_matrix((np.ones(n), (np.arange(n), e1_cod)), shape=(n, e1_cod.max() + 1)).tocsr()
MISMO_E1 = (B @ B.T).tocsr()


def vecinos(X, tabla=False):
    """Aristas coseno >= 0,95 y, si tabla, máximo coseno con otro eTLD+1 (y con la otra clase)."""
    X = X.tocsr()
    filas, cols = [], []
    max_otro = np.zeros(n)
    max_otro_clase = np.zeros(n)
    for i in range(0, n, 500):
        idx = np.arange(i, min(i + 500, n))
        M = (X[idx] @ X.T).toarray()
        M[np.arange(len(idx)), idx] = 0
        if tabla:
            max_otro[idx] = np.where(e1_cod[idx][:, None] == e1_cod[None, :], 0, M).max(1)
            max_otro_clase[idx] = np.where(y[idx][:, None] != y[None, :], M, 0).max(1)
        r, c = np.nonzero(M >= UMBRAL - EPS)
        filas.append(idx[r])
        cols.append(c)
    A = sp.coo_matrix((np.ones(sum(map(len, filas))), (np.concatenate(filas), np.concatenate(cols))),
                      shape=(n, n)).tocsr()
    return A, max_otro, max_otro_clase


def grupos(A):
    k, lab = connected_components((A + MISMO_E1).tocsr(), directed=False)
    return lab


def resumen_grupos(lab, con_marcas=False):
    g = pd.DataFrame({"g": lab, "y": y, "e1": df["e1"].to_numpy()})
    agg = g.groupby("g").agg(n=("y", "size"), ph=("y", "sum"), n_e1=("e1", "nunique"))
    big = agg["n"].idxmax()
    mix = agg[(agg["ph"] > 0) & (agg["ph"] < agg["n"])]
    out = {"grupos": int(len(agg)), "grupos_con_phishing": int((agg["ph"] > 0).sum()),
           "grupos_con_legitimos": int((agg["ph"] < agg["n"]).sum()),
           "mayor_sitios": int(agg.loc[big, "n"]), "mayor_etld1": int(agg.loc[big, "n_e1"]),
           "mayor_fraccion_phishing": round(float(agg.loc[big, "ph"] / agg.loc[big, "n"]), 4),
           "grupos_mixtos": int(len(mix)), "sitios_en_grupos_mixtos": int(mix["n"].sum()),
           "grupos_de_mas_de_520_sitios": int((agg["n"] > 520).sum())}
    if con_marcas:
        m = (lab == big) & ph
        marcas = df.loc[m, "brands"].map(json.loads).explode().value_counts()
        out["mayor_marcas_top3"] = {k: int(v) for k, v in marcas.head(3).items()}
    return out


X = TfidfVectorizer(sublinear_tf=True, min_df=2).fit_transform(df["features.text"].tolist())
A, max_otro, max_otro_clase = vecinos(X, tabla=True)
casi = {}
for u in (0.90, 0.95, 0.99):
    casi[f">={u:.2f}"] = {
        "phishing_con_vecino_de_otro_etld1": int(((max_otro >= u - EPS) & ph).sum()),
        "legitimos_con_vecino_de_otro_etld1": int(((max_otro >= u - EPS) & ~ph).sum()),
        "phishing_con_vecino_de_la_otra_clase": int(((max_otro_clase >= u - EPS) & ph).sum()),
        "legitimos_con_vecino_de_la_otra_clase": int(((max_otro_clase >= u - EPS) & ~ph).sum())}
R["casi_duplicados"] = {"representacion": "TfidfVectorizer(sublinear_tf=True, min_df=2), features.text crudo",
                        "tabla": casi}
lab = grupos(A)
R["grupos_kit"] = {"regla": "mismo eTLD+1 (privada) o coseno >= 0,95; componentes conexos; sin ruptura",
                   **resumen_grupos(lab, con_marcas=True)}

# grupo estable: se numera por el _id mínimo del grupo (no depende del orden de lectura)
g = pd.DataFrame({"_id": df["_id"], "y": y, "lab": lab})
orden = g.groupby("lab")["_id"].min().sort_values()
g["grupo"] = g["lab"].map({l: i for i, l in enumerate(orden.index)})
g[["_id", "y", "grupo"]].to_csv(OUT / "grupos_kit_0211.csv", index=False)
del X, A

# ------------------------------------------------------------------ sensibilidad del componente mayor
sens = {}
crudo = df["features.text"].tolist()
norm = df["t"].tolist()
pre = df["features.text"].map(norm_texto).tolist()
CONF = [("crudo", crudo, 1, True, (1, 1)), ("crudo", crudo, 2, True, (1, 1)),
        ("crudo", crudo, 1, False, (1, 1)), ("crudo", crudo, 2, True, (1, 2)),
        ("norm_0211", norm, 1, True, (1, 1)), ("norm_0211", norm, 2, True, (1, 1)),
        ("norm_0211", norm, 2, True, (1, 2)), ("norm_prerregistro_3_1", pre, 1, True, (1, 1))]
for nombre, T, md, sub, ng in CONF:
    Xs = TfidfVectorizer(sublinear_tf=sub, min_df=md, ngram_range=ng).fit_transform(T)
    r = resumen_grupos(grupos(vecinos(Xs)[0]))
    sens[f"{nombre}|min_df={md}|sublinear={sub}|ngram={ng}"] = {
        k: r[k] for k in ["grupos", "mayor_sitios", "mayor_etld1", "grupos_de_mas_de_520_sitios"]}
R["sensibilidad_componente_mayor"] = sens

guardar(R, OUT / "ph01_kits.json")
print(json.dumps({k: R[k] for k in ["texto_exacto", "grupos_kit"]}, ensure_ascii=False, indent=1))
