"""PH01 · Bloque «particiones y F1 de la línea base de cordura» (frente B del 02/11/2026, §8;
y revisión de metodología del 02/11, punto 5, sobre las 29 sales).

Uso (desde ~, nunca desde la carpeta de datos; antes hay que correr ph01_kits.py):
  systemd-run --user --scope -p MemoryMax=2G python3 -I ph01_particiones.py \
      ~/datos/phishing-putra-zenodo-8041387 [carpeta_salida]

Lee `_id`, `domain`, `scan_date`, `features.text` y `brands`, más grupos_kit_0211.csv.
Salida: ph01_particiones.json (tamaños, prevalencias y métricas; ningún texto ni URL).

Estas NO son las particiones del prerregistro (§3: P0, P1, P2′...), que genera `particiones.py`. Son las
del 02/11, reconstruidas para comprobar sus cifras:
- Modelo: TF-IDF de palabras 1-2 (sublinear_tf, min_df=2, max_features=200 000) + LogisticRegression
  (liblinear, class_weight="balanced", C=1) sobre `features.text`; umbral 0,5. Es el modelo primario del
  prerregistro §6 sin la búsqueda de C ni de umbral (la configuración exacta del 02/11 se perdió).
- Aleatoria: 30 % estratificado, semilla 20261102; además, rango en las semillas 20261106 + r, r = 0…28.
- A temporal global: train = scan_date <= p70 global. B temporal por clase: p70 de cada clase.
- C ventana común 2023-01-01 a 2023-04-17 (inclusive), corte en el p70 de la ventana.
- D por eTLD+1 (sección privada) y D′ por grupo de kit: test si SHA-256(sal + clave) mod 100 < 30, con
  sal "putra-8041387-2026-11-06:"; la clave de D es el eTLD+1 (reproduce exactamente [1 476, 1 654]) y
  la de D′ el _id mínimo del grupo (la clave del 02/11 no se pudo recuperar).
- D′ con 29 sales: sal + str(i), i = 0…28 (prevalencia, tamaño del test y F1).
- E marca retenida: las 11 marcas que lista el informe; test = sus sitios de phishing + legítimos de test
  de D; se quitan del train los phishing que comparten eTLD+1 con el test.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ph01_comun import SAL_0211, cargar, cubeta, etld1, fecha, guardar, procedencia  # noqa: E402

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.feature_extraction.text import TfidfVectorizer  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import f1_score, recall_score, roc_auc_score  # noqa: E402
from sklearn.model_selection import StratifiedGroupKFold, train_test_split  # noqa: E402
from sklearn.pipeline import make_pipeline  # noqa: E402

D = sys.argv[1]
AQUI = Path(__file__).resolve().parent
OUT = Path(sys.argv[2]) if len(sys.argv) > 2 else AQUI
SEMILLA = 20261102
S_PRERREG = 20261106
RETENIDAS = ["aol", "bperbanca", "coinbase", "dkb", "genericcrypto", "metamask", "paypal", "postbank",
             "sbbch", "xfinity", "yahoo"]
R = {"procedencia": procedencia(D, __file__)}

df = cargar(D, ["_id", "domain", "scan_date", "features.text", "brands"])
gk = pd.read_csv(OUT / "grupos_kit_0211.csv", dtype={"_id": str})
gk["clave_kit"] = gk.groupby("grupo")["_id"].transform("min")
df = df.merge(gk[["_id", "grupo", "clave_kit"]], on="_id", how="left", validate="1:1")
y = df["y"].to_numpy()
X = df["features.text"].to_numpy()
df["e1"] = df["domain"].map(etld1)
sd = fecha(df["scan_date"])
gigante = df["grupo"].value_counts().index[0]


def modelo():
    return make_pipeline(
        TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, min_df=2, max_features=200_000),
        LogisticRegression(solver="liblinear", class_weight="balanced", C=1.0))


def cuenta(m):
    return [int((y[m] == 1).sum()), int((y[m] == 0).sum())]


def evaluar(tr, te, extra=False):
    clf = modelo().fit(X[tr], y[tr])
    p = clf.predict_proba(X[te])[:, 1]
    yh = (p >= 0.5).astype(int)
    out = {"train_ph_leg": cuenta(tr), "test_ph_leg": cuenta(te),
           "prevalencia_test": round(float(y[te].mean()), 3),
           "F1": round(float(f1_score(y[te], yh)), 4), "AUC": round(float(roc_auc_score(y[te], p)), 4)}
    if extra:
        out["_p"] = p
    return out


def mascara(idx):
    m = np.zeros(len(y), bool)
    m[idx] = True
    return m


P = {}
# aleatoria
tr, te = train_test_split(np.arange(len(y)), test_size=0.3, stratify=y, random_state=SEMILLA)
P["aleatoria_30"] = evaluar(mascara(tr), mascara(te))
f1s = []
for r in range(29):
    tr, te = train_test_split(np.arange(len(y)), test_size=0.3, stratify=y, random_state=S_PRERREG + r)
    f1s.append(evaluar(mascara(tr), mascara(te))["F1"])
P["aleatoria_30"]["F1_29_semillas_min_mediana_max"] = [min(f1s), float(np.median(f1s)), max(f1s)]

# temporales
corte = sd.quantile(0.7)
trA = (sd <= corte).to_numpy()
P["A_temporal_global"] = {"corte_p70": corte.isoformat(), **evaluar(trA, ~trA)}
trB = np.zeros(len(y), bool)
cortes = {}
for c in (0, 1):
    m = y == c
    q = sd[m].quantile(0.7)
    cortes["phishing" if c else "legitimos"] = q.isoformat()
    trB |= (m & (sd <= q).to_numpy())
P["B_temporal_por_clase"] = {"cortes_p70": cortes, **evaluar(trB, ~trB)}
ven = ((sd >= pd.Timestamp("2023-01-01", tz="UTC")) & (sd < pd.Timestamp("2023-04-18", tz="UTC"))).to_numpy()
qC = sd[ven].quantile(0.7)
trC = ven & (sd <= qC).to_numpy()
teC = ven & ~trC
P["C_ventana_comun"] = {"corte_p70": qC.isoformat(), "fuera_de_ventana": int((~ven).sum()), **evaluar(trC, teC)}

# por eTLD+1 y por kit
teD = (df["e1"].map(cubeta) < 30).to_numpy()
P["D_por_etld1"] = evaluar(~teD, teD)
teK = (df["clave_kit"].map(cubeta) < 30).to_numpy()
P["Dprima_por_kit"] = {**evaluar(~teK, teK), "grupo_gigante_en_test": bool(teK[df["grupo"].to_numpy() == gigante][0])}

# D′ con validación cruzada por kit
cv = StratifiedGroupKFold(5, shuffle=True, random_state=SEMILLA)
a, f = [], []
for tr, te in cv.split(X, y, df["grupo"].to_numpy()):
    e = evaluar(mascara(tr), mascara(te))
    a.append(e["AUC"])
    f.append(e["F1"])
P["Dprima_cv5_por_kit"] = {"AUC_media": round(float(np.mean(a)), 4), "F1_media": round(float(np.mean(f)), 4)}

# D′ con 29 sales
sales = []
for i in range(29):
    te = (df["clave_kit"].map(lambda k: cubeta(k, SAL_0211 + str(i))) < 30).to_numpy()
    e = evaluar(~te, te)
    sales.append({"i": i, "n_test": int(te.sum()), "prevalencia": e["prevalencia_test"], "F1": e["F1"],
                  "gigante_en_test": bool(te[df["grupo"].to_numpy() == gigante][0])})
S = pd.DataFrame(sales)
P["Dprima_29_sales"] = {
    "prevalencia_min_max": [float(S["prevalencia"].min()), float(S["prevalencia"].max())],
    "n_test_min_max": [int(S["n_test"].min()), int(S["n_test"].max())],
    "gigante_en_test_veces": int(S["gigante_en_test"].sum()),
    "F1_min_mediana_max": [float(S["F1"].min()), float(S["F1"].median()), float(S["F1"].max())],
    "F1_con_gigante_en_test_mediana": float(S.loc[S["gigante_en_test"], "F1"].median()) if S["gigante_en_test"].any() else None,
    "F1_con_gigante_en_train_mediana": float(S.loc[~S["gigante_en_test"], "F1"].median()),
}

# E marca retenida
marcas = df["brands"].map(lambda s: json.loads(s) if s else [])
ret = marcas.map(lambda ms: any(m in RETENIDAS for m in ms)).to_numpy()
teE = (ret & (y == 1)) | ((y == 0) & teD)
e1_test = set(df.loc[teE, "e1"])
fuera = (y == 1) & ~ret & df["e1"].isin(e1_test).to_numpy()
trE = (~teE) & ~fuera & ~((y == 0) & teD)
e = evaluar(trE, teE, extra=True)
p = e.pop("_p")
yh = (p >= 0.5).astype(int)
yte = y[teE]
rec_marca = {}
mte = marcas[teE].reset_index(drop=True)
for mname in RETENIDAS:
    sel = mte.map(lambda ms: mname in ms).to_numpy() & (yte == 1)
    if sel.any():
        rec_marca[mname] = round(float(yh[sel].mean()), 3)
P["E_marca_retenida"] = {**e, "fuera_por_compartir_etld1_con_test": int(fuera.sum()),
                         "recall_umbral_0.5": round(float(recall_score(yte, yh)), 4),
                         "FPR_umbral_0.5": round(float(yh[yte == 0].mean()), 4),
                         "recall_por_marca": rec_marca}
# recall de esos mismos sitios cuando la partición es D (sus kits pueden estar en train)
clf = modelo().fit(X[~teD], y[~teD])
selD = teD & ret & (y == 1)
P["E_marca_retenida"]["recall_de_esas_marcas_en_el_test_de_D"] = round(float((clf.predict_proba(X[selD])[:, 1] >= 0.5).mean()), 4)
P["E_marca_retenida"]["recall_global_en_el_test_de_D"] = round(float((clf.predict_proba(X[teD & (y == 1)])[:, 1] >= 0.5).mean()), 4)

R["particiones"] = P
R["detalle_29_sales"] = sales
guardar(R, OUT / "ph01_particiones.json")
print(json.dumps(P, ensure_ascii=False, indent=1))
