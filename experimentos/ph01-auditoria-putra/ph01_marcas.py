"""PH01 · Bloque «marcas» (frente B del 02/11/2026, §2).

Uso (desde ~, nunca desde la carpeta de datos; antes hay que correr ph01_kits.py):
  systemd-run --user --scope -p MemoryMax=2G python3 -I ph01_marcas.py \
      ~/datos/phishing-putra-zenodo-8041387 [carpeta_salida]

Lee `_id`, `domain`, `url`, `features.text` y `brands`, más brands.csv y grupos_kit_0211.csv.
Salida: ph01_marcas.json (solo conteos y métricas; ninguna URL ni texto).

Reconstrucción:
- «Aparece literalmente»: el identificador o el nombre de brands.csv compactado (minúsculas, solo
  [0-9a-z]) es subcadena del texto (o de la URL) compactado del mismo modo. Un sitio cuenta si aparece
  alguna de sus marcas. Es la variante (de 6) que reproduce el 73,2 % y el 74,5 % del 02/11. La cifra por
  marca se calcula sobre los sitios de una sola marca.
- «Regla con límite de palabra»: \\b(identificador|nombre)\\b en texto + URL, para las 86 filas de brands.csv
  salvo las tres genéricas; se mira si la marca correcta está entre las coincidencias.
- Sitio oficial: legítimo cuyo eTLD+1 solo ICANN coincide con el de `website` en brands.csv.
- Clasificador de marca: sitios de una sola marca entre las marcas con >= 20 de ellos; TF-IDF de
  palabras 1-2 (sublinear, min_df=2) + LogisticRegression(lbfgs multinomial, C=10). Particiones: aleatoria 30 %
  estratificada (semilla 20261102) y por cubeta SHA-256(sal + clave) mod 100 < 30, con clave el
  eTLD+1 o el _id mínimo del grupo de kit (sal "putra-8041387-2026-11-06:").
"""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ph01_comun import cargar, cubeta, etld1, guardar, procedencia  # noqa: E402

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.feature_extraction.text import TfidfVectorizer  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import accuracy_score, f1_score  # noqa: E402
from sklearn.model_selection import train_test_split  # noqa: E402
from sklearn.pipeline import make_pipeline  # noqa: E402

D = sys.argv[1]
AQUI = Path(__file__).resolve().parent
OUT = Path(sys.argv[2]) if len(sys.argv) > 2 else AQUI
SEMILLA = 20261102
R = {"procedencia": procedencia(D, __file__)}

df = cargar(D, ["_id", "domain", "url", "features.text", "brands"])
gk = pd.read_csv(OUT / "grupos_kit_0211.csv", dtype={"_id": str})
gk["clave_kit"] = gk.groupby("grupo")["_id"].transform("min")  # _id mínimo del grupo (global)
df = df.merge(gk[["_id", "grupo", "clave_kit"]], on="_id", how="left")
ph = df["y"] == 1
P = df[ph].copy()
P["marcas"] = P["brands"].map(json.loads)
B = pd.read_csv(Path(D) / "brands.csv", dtype=str, keep_default_na=False)

# ------------------------------------------------------------------ cobertura
ex = P["marcas"].explode()
ids_ph, ids_b = set(ex), set(B["identifier"])
cnt = ex.value_counts()
una = P[P["marcas"].map(len) == 1]
cnt1 = una["marcas"].str[0].value_counts()
R["cobertura"] = {
    "brands_existe_solo_en_phishing": "brands" in pd.read_csv(Path(D) / "phishing.csv", nrows=0).columns
                                      and "brands" not in pd.read_csv(Path(D) / "not-phishing.csv", nrows=0).columns,
    "identificadores_en_phishing": len(ids_ph), "filas_brands_csv": len(B),
    "en_phishing_sin_fila_en_brands_csv": {m: int(cnt[m]) for m in sorted(ids_ph - ids_b)},
    "en_brands_csv_sin_sitios": sorted(ids_b - ids_ph),
    "asignaciones_de_marca": int(len(ex)),
    "sitios_por_numero_de_marcas": {int(k): int(v) for k, v in P["marcas"].map(len).value_counts().sort_index().items()},
}
R["umbrales_sitios_por_marca"] = {f">={k}": {"marcas": int((cnt >= k).sum()),
                                            "marcas_con_k_sitios_de_una_sola_marca": int((cnt1 >= k).sum())}
                                  for k in (5, 10, 20, 50, 100)}
tot = cnt.sum()
R["distribucion"] = {"top10": {k: int(v) for k, v in cnt.head(10).items()},
                     "cuota_primera": round(float(cnt.iloc[0] / tot), 4),
                     "cuota_top5": round(float(cnt.head(5).sum() / tot), 4),
                     "cuota_top10": round(float(cnt.head(10).sum() / tot), 4),
                     "genericas": {k: int(cnt.get(k, 0)) for k in ("genericemail", "genericcrypto", "generic")}}

# 12 marcas comunes con Phish-IRIS (lista del prerregistro §2; boa = bankofamerica)
IRIS = ["adobe", "amazon", "apple", "bankofamerica", "chase", "dhl", "facebook", "linkedin",
        "microsoft", "paypal", "wellsfargo", "yahoo"]
R["phish_iris_12_comunes"] = {"con_sitios_en_putra": [m for m in IRIS if m in cnt.index],
                              "etiquetas_cubiertas": int(cnt.reindex(IRIS).fillna(0).sum()),
                              "fraccion_de_etiquetas": round(float(cnt.reindex(IRIS).fillna(0).sum() / tot), 4),
                              "dropbox_en_putra": "dropbox" in cnt.index}

# sitio oficial de una marca
web = B.loc[B["website"].str.startswith("http"), "website"].map(lambda u: etld1(u, privada=False))
L = df[~ph]
R["legitimos_que_son_sitio_oficial_de_una_marca"] = int(L["domain"].map(lambda h: etld1(h, privada=False)).isin(set(web)).sum())

# ------------------------------------------------------------------ ¿etiquetado por palabras clave?
nombre = dict(zip(B["identifier"], B["name"].str.lower()))
texto = P["features.text"].str.lower()
url = P["url"].str.lower()


def compacta(s):
    return re.sub(r"[^0-9a-z]", "", s)


def literal(campo):
    campo = campo.map(compacta)
    return np.array([any((m in s) or (compacta(nombre.get(m, m)) in s) for m in ms)
                     for s, ms in zip(campo, P["marcas"])])


en_t, en_u = literal(texto), literal(url)
GEN = {"genericemail", "genericcrypto", "generic"}
pat = {m: re.compile(r"\b(" + re.escape(m) + "|" + re.escape(nombre[m]) + r")\b")
       for m in B["identifier"] if m not in GEN}
coinc = [{m for m, p in pat.items() if p.search(t + " " + u)} for t, u in zip(texto, url)]
correcta = np.array([bool(set(ms) & c) for ms, c in zip(P["marcas"], coinc)])
unica = np.array([len(c) == 1 and bool(set(ms) & c) for ms, c in zip(P["marcas"], coinc)])
ninguna = np.array([len(c) == 0 for c in coinc])
por_marca = {m: round(float(en_t[(P["marcas"].map(lambda x: x == [m])).to_numpy()].mean()), 4)
             for m in ("genericemail", "genericcrypto", "microsoft")}
R["palabras_clave"] = {"literal_en_texto": round(float(en_t.mean()), 4),
                       "literal_en_url": round(float(en_u.mean()), 4),
                       "literal_en_texto_o_url": round(float((en_t | en_u).mean()), 4),
                       "limite_de_palabra_correcta_entre_coincidencias": round(float(correcta.mean()), 4),
                       "limite_de_palabra_unica_y_correcta": round(float(unica.mean()), 4),
                       "limite_de_palabra_sin_coincidencias": round(float(ninguna.mean()), 4),
                       "literal_en_texto_por_marca": por_marca}

# ------------------------------------------------------------------ clasificador de marca
M57 = cnt1[cnt1 >= 20].index
S = una[una["marcas"].str[0].isin(M57)].copy()
S["m"] = S["marcas"].str[0]
S["e1"] = S["domain"].map(etld1)


def modelo():
    return make_pipeline(TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, min_df=2, max_features=200_000),
                         LogisticRegression(C=10.0, max_iter=3000))


def evaluar(test_mask):
    tr, te = S[~test_mask], S[test_mask]
    te = te[te["m"].isin(set(tr["m"]))]
    clf = modelo().fit(tr["features.text"], tr["m"])
    p = clf.predict(te["features.text"])
    return {"n_train": len(tr), "n_test": len(te), "exactitud": round(float(accuracy_score(te["m"], p)), 4),
            "f1_macro": round(float(f1_score(te["m"], p, average="macro")), 4)}


itr, ite = train_test_split(np.arange(len(S)), test_size=0.3, stratify=S["m"], random_state=SEMILLA)
mask_al = np.zeros(len(S), bool)
mask_al[ite] = True
R["clasificador_de_marca"] = {
    "marcas": int(len(M57)), "sitios": int(len(S)),
    "aleatoria_30": evaluar(mask_al),
    "por_etld1": evaluar((S["e1"].map(cubeta) < 30).to_numpy()),
    "por_kit": evaluar((S["clave_kit"].map(cubeta) < 30).to_numpy()),
}

guardar(R, OUT / "ph01_marcas.json")
print(json.dumps({k: v for k, v in R.items() if k != "procedencia"}, ensure_ascii=False, indent=1))
