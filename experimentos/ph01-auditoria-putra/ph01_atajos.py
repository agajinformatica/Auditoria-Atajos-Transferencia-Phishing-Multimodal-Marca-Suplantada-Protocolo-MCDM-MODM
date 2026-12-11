"""PH01 · Bloque «AUC de cada columna por sí sola» (frente B del 02/11/2026, §1 huecos, §5 idioma, §7).

Uso (desde ~, nunca desde la carpeta de datos; antes hay que correr ph01_kits.py):
  systemd-run --user --scope -p MemoryMax=2G python3 -I ph01_atajos.py \
      ~/datos/phishing-putra-zenodo-8041387 [carpeta_salida]

Salida: ph01_atajos.json. Solo métricas; ningún valor de las columnas.

Protocolo (reconstruido; el del 02/11 se perdió en /tmp):
- AUC = media de las AUC de los 5 pliegues. Tres esquemas, semilla 20261102 (la del 02/11):
  StratifiedKFold(5, shuffle) | StratifiedGroupKFold(5, shuffle) por eTLD+1 con sección privada |
  StratifiedGroupKFold(5, shuffle) por grupo de kit (grupos_kit_0211.csv).
- Codificación según el tipo de columna:
  * numérica o fecha (segundos Unix): HistGradientBoostingClassifier(random_state=0) con NaN nativos.
    Es la que reproduce a la vez el 0,992 del _id y el 0,897 de scan_date; una LR sobre el valor crudo
    da la AUC monótona (0,976 en _id), que se informa aparte.
  * categórica: OneHotEncoder(min_frequency=2, handle_unknown="infrequent_if_exist") + LR.
  * texto: TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, min_df=2, max_features=200 000)
    + LR(liblinear, C=10); `url` y `domain` con n-gramas de caracteres 2-5 (char_wb), misma LR.
    Con C=1 y unigramas las AUC de texto salen 0,01-0,06 más bajas (features.html 0,917 frente a 0,979);
    C=10 con bigramas es la variante que reproduce el 0,979 de features.html y el 0,950 de url.
  * huecos: matriz binaria «la columna es null o vacía» de las 29 columnas comunes + LR.
- Extra (no es cifra del 02/11; diagnóstico del prerregistro §7.1): AUC intra-día del instante del
  `_id`, media ponderada por sitios en los días de scan_date con las dos clases, con la orientación
  global (phishing insertado antes).
"""
import json
import re
import sys
import warnings
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ph01_comun import a_segundos, cargar, es_nulo, etld1, fecha, guardar, instante_id, procedencia  # noqa: E402

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.ensemble import HistGradientBoostingClassifier  # noqa: E402
from sklearn.feature_extraction.text import TfidfVectorizer  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import roc_auc_score  # noqa: E402
from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold  # noqa: E402
from sklearn.pipeline import make_pipeline  # noqa: E402
from sklearn.preprocessing import OneHotEncoder  # noqa: E402

warnings.filterwarnings("ignore")
D = sys.argv[1]
AQUI = Path(__file__).resolve().parent
OUT = Path(sys.argv[2]) if len(sys.argv) > 2 else AQUI
SEMILLA = 20261102
R = {"procedencia": procedencia(D, __file__)}

COMUNES = list(pd.read_csv(Path(D) / "not-phishing.csv", nrows=0).columns)
LARGAS = ["features.text", "features.css", "features.html", "whois_raw_text"]
cortas = [c for c in COMUNES if c not in LARGAS]
df = cargar(D, cortas)
y = df["y"].to_numpy()
gk = pd.read_csv(OUT / "grupos_kit_0211.csv", dtype={"_id": str}).set_index("_id")["grupo"]
G = {"estratificada": None,
     "por_etld1": pd.factorize(df["domain"].map(etld1))[0],
     "por_kit": df["_id"].map(gk).to_numpy()}
assert not pd.isna(G["por_kit"]).any()


def cv_auc(modelo, X):
    out = {}
    for nombre, grupos in G.items():
        if grupos is None:
            cv = StratifiedKFold(5, shuffle=True, random_state=SEMILLA)
            it = cv.split(np.zeros(len(y)), y)
        else:
            cv = StratifiedGroupKFold(5, shuffle=True, random_state=SEMILLA)
            it = cv.split(np.zeros(len(y)), y, grupos)
        aucs = []
        for tr, te in it:
            Xtr = X.iloc[tr] if hasattr(X, "iloc") else X[tr]
            Xte = X.iloc[te] if hasattr(X, "iloc") else X[te]
            m = modelo().fit(Xtr, y[tr])
            aucs.append(roc_auc_score(y[te], m.predict_proba(Xte)[:, 1]))
        out[nombre] = round(float(np.mean(aucs)), 3)
    return out


def num(s):
    return pd.to_numeric(s.where(~es_nulo(s)), errors="coerce").to_numpy(dtype=float)


def segundos(s):
    return a_segundos(fecha(s))


HGB = lambda: HistGradientBoostingClassifier(random_state=0)  # noqa: E731
CAT = lambda: make_pipeline(OneHotEncoder(min_frequency=2, handle_unknown="infrequent_if_exist"),  # noqa: E731
                            LogisticRegression(max_iter=2000))
TXT = lambda: make_pipeline(TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, min_df=2,  # noqa: E731
                                            max_features=200_000),
                            LogisticRegression(solver="liblinear", C=10.0))
CHR = lambda: make_pipeline(TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), sublinear_tf=True,  # noqa: E731
                                            min_df=2, max_features=200_000),
                            LogisticRegression(solver="liblinear", C=10.0))
LR = lambda: LogisticRegression(max_iter=2000)  # noqa: E731

auc = {}
t_id = a_segundos(instante_id(df["_id"]))
t_sd = segundos(df["scan_date"])
auc["_id (instante del ObjectId)"] = cv_auc(HGB, t_id.reshape(-1, 1))
auc["scan_date"] = cv_auc(HGB, t_sd.reshape(-1, 1))
for c in ["whois_registry_created_at", "whois_registry_updated_at", "whois_registry_expired_at",
          "security_valid_from", "security_valid_to"]:
    auc[c] = cv_auc(HGB, segundos(df[c]).reshape(-1, 1))
for c in ["whois_domain_age", "assets_downloaded"]:
    auc[c] = cv_auc(HGB, num(df[c]).reshape(-1, 1))
host = df["domain"].str.lower()
tld = host.str.rsplit(".", n=1).str[-1]
esquema = df["url"].str.extract(r"^([A-Za-z][A-Za-z0-9+.-]*):", expand=False).fillna("").str.lower()
raiz = df["url"].map(lambda u: urlsplit(u.strip())).map(lambda s: s.path in ("", "/") and not s.query)
CATS = {c: df[c] for c in ["language", "remote_ip_country", "protocol", "security_state", "security_issuer",
                           "security_protocol", "remote_ip_asn", "remote_ip_isp", "remote_ip_isp_org",
                           "remote_ip_domain", "whois_registrar_url", "remote_ip_address"]}
CATS["tld"] = tld
CATS["esquema_url"] = esquema
CATS["url_es_raiz"] = raiz.astype(str)
for c, s in CATS.items():
    auc[c] = cv_auc(CAT, s.to_frame())
auc["url (n-gramas de caracteres)"] = cv_auc(CHR, df["url"].to_numpy())
auc["domain (n-gramas de caracteres)"] = cv_auc(CHR, df["domain"].to_numpy())
huecos = {c: es_nulo(df[c]).to_numpy() for c in cortas}

# columnas largas, de una en una para no pasar de 2 GiB
for c in LARGAS:
    s = cargar(D, [c])[c]
    huecos[c] = es_nulo(s).to_numpy()
    auc[c] = cv_auc(TXT, s.to_numpy())
    if c == "features.text":
        auc["longitud del texto"] = cv_auc(HGB, s.str.len().to_numpy(dtype=float).reshape(-1, 1))
    if c == "features.html":
        auc["número de etiquetas HTML"] = cv_auc(HGB, s.str.split().str.len().to_numpy(dtype=float).reshape(-1, 1))
    del s
assert len(huecos) == len(COMUNES) == 29
auc["solo_huecos (29 indicadores null/vacío)"] = cv_auc(LR, np.column_stack([huecos[c] for c in COMUNES]).astype(float))
R["auc_por_columna"] = dict(sorted(auc.items(), key=lambda kv: -kv[1]["estratificada"]))

# ------------------------------------------------------------------ AUC monótonas y diagnóstico intra-día
ok = ~np.isnan(t_sd)
R["auc_monotona"] = {
    "_id: phishing insertado antes (puntuación = -instante)": round(float(roc_auc_score(y, -t_id)), 4),
    "scan_date: puntuación = -scan_date": round(float(roc_auc_score(y[ok], -t_sd[ok])), 4),
}
dia = pd.to_datetime(t_sd, unit="s", utc=True).strftime("%Y-%m-%d")
num_, den = 0.0, 0
nd = 0
for d_, idx in pd.Series(np.arange(len(y))).groupby(dia).groups.items():
    idx = np.asarray(idx)
    if len(set(y[idx])) == 2:
        num_ += roc_auc_score(y[idx], -t_id[idx]) * len(idx)
        den += len(idx)
        nd += 1
R["extra_auc_intra_dia_id"] = {"dias": nd, "sitios": den, "auc_ponderada": round(num_ / den, 4),
                               "nota": "nuevo (03/11/2026), no es cifra del 02/11"}

guardar(R, OUT / "ph01_atajos.json")
print(json.dumps({k: v for k, v in R.items() if k != "procedencia"}, ensure_ascii=False, indent=1))
