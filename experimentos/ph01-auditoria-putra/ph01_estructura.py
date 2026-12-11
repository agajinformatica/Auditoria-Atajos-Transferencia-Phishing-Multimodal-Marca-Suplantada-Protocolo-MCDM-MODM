"""PH01 · Bloque «estructura, fechas e idiomas» (frente B del 02/11/2026, §1, §3 y §5).

Uso (desde ~, nunca desde la carpeta de datos):
  systemd-run --user --scope -p MemoryMax=2G python3 -I ph01_estructura.py \
      ~/datos/phishing-putra-zenodo-8041387 [carpeta_salida]

Lee todas las columnas salvo las de texto largo (features.*, whois_raw_text, url). Salida:
ph01_estructura.json (solo conteos y fechas agregadas).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ph01_comun import ARCHIVOS, cargar, es_nulo, fecha, guardar, instante_id, procedencia  # noqa: E402

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

D = sys.argv[1]
OUT = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).resolve().parent
R = {"procedencia": procedencia(D, __file__)}

# ------------------------------------------------------------------ estructura
cab = {y: list(pd.read_csv(Path(D) / f, nrows=0).columns) for y, f in ARCHIVOS.items()}
LARGAS = {"features.text", "features.html", "features.css", "whois_raw_text", "url"}
cols = [c for c in cab[1] if c not in LARGAS]
df = cargar(D, cols)
ph = df["y"] == 1
R["estructura"] = {
    "filas": {"phishing": int(ph.sum()), "legitimos": int((~ph).sum()), "total": len(df)},
    "columnas": {"phishing": len(cab[1]), "legitimos": len(cab[0]),
                 "solo_en_phishing": sorted(set(cab[1]) - set(cab[0]))},
    "_id_repetidos_entre_clases": int(len(set(df.loc[ph, "_id"]) & set(df.loc[~ph, "_id"]))),
    "_id_repetidos_total": int(df["_id"].duplicated().sum()),
    "folder_path_es_phishing/<_id>": float((df["folder_path"] == "phishing/" + df["_id"]).mean()),
    "whois_registrar_nulo": float(es_nulo(df["whois_registrar"]).mean()),
}

def huecos(c):
    return [int((es_nulo(df[c]) & ph).sum()), int((es_nulo(df[c]) & ~ph).sum())]

R["huecos_ph_leg"] = {
    "campos_TLS(security_valid_from)": huecos("security_valid_from"),
    "security_protocol": huecos("security_protocol"),
    "security_issuer": huecos("security_issuer"),
    "fechas_whois(whois_registry_created_at)": huecos("whois_registry_created_at"),
    "whois_domain_age": huecos("whois_domain_age"),
    "remote_ip_isp_org": huecos("remote_ip_isp_org"),
}

# ------------------------------------------------------------------ fechas
sd = fecha(df["scan_date"])
tid = instante_id(df["_id"])

def rango(s, m):
    s = s[m]
    return {"min": str(s.min().date()), "p5": str(s.quantile(0.05).date()),
            "mediana": str(s.median().date()), "max": str(s.max().date())}

R["scan_date"] = {"phishing": rango(sd, ph), "legitimos": rango(sd, ~ph),
                  "fraccion_antes_de_2023": {"phishing": round(float((sd[ph] < "2023-01-01").mean()), 4),
                                             "legitimos": round(float((sd[~ph] < "2023-01-01").mean()), 4)}}
mes = sd.dt.strftime("%Y-%m")
tab = pd.crosstab(mes, df["y"]).rename(columns={0: "leg", 1: "ph"})
R["scan_date_por_mes_leg_ph"] = {m: [int(r["leg"]), int(r["ph"])] for m, r in tab.iterrows()}
ago_ene = tab.loc[(tab.index >= "2021-08") & (tab.index <= "2022-01")].sum()
R["scan_date_2021-08_a_2022-01_leg_ph"] = [int(ago_ene["leg"]), int(ago_ene["ph"])]
iso = sd.dt.isocalendar()
sem = (iso["year"].astype(str) + "-W" + iso["week"].astype(str).str.zfill(2))
w = df[sem.between("2023-W17", "2023-W19")]
R["semanas_ISO_2023-W17_a_W19_leg_ph"] = [int((w["y"] == 0).sum()), int((w["y"] == 1).sum())]
dia = sd.dt.strftime("%Y-%m-%d")
td = pd.crosstab(dia, df["y"])
ambas = td[(td[0] > 0) & (td[1] > 0)]
R["dias"] = {"dias_con_datos": int(len(td)), "dias_con_las_dos_clases": int(len(ambas)),
             "sitios_en_esos_dias": int(ambas.values.sum())}
R["instante_id"] = {
    "phishing": {"min": str(tid[ph].min().date()), "max": str(tid[ph].max().date())},
    "legitimos": {"min": str(tid[~ph].min().date()), "max": str(tid[~ph].max().date())},
    "por_mes_leg_ph": {m: [int(r.get(0, 0)), int(r.get(1, 0))] for m, r in
                       pd.crosstab(tid.dt.strftime("%Y-%m"), df["y"]).iterrows()},
    "mismo_dia_que_scan_date": int((tid.dt.date == sd.dt.date).sum()),
    "desfase_mediano_dias_id_menos_scan": {
        "phishing": float(np.nanmedian((tid - sd)[ph].dt.days)),
        "legitimos": float(np.nanmedian((tid - sd)[~ph].dt.days))},
}

# ------------------------------------------------------------------ idiomas
lang = df["language"].where(~es_nulo(df["language"]), "<nulo>")
R["idiomas"] = {
    "fraccion_en": {"phishing": round(float((lang[ph] == "en").mean()), 4),
                    "legitimos": round(float((lang[~ph] == "en").mean()), 4)},
    "top5_no_en": {"phishing": {k: int(v) for k, v in lang[ph & (lang != "en")].value_counts().head(5).items()},
                   "legitimos": {k: int(v) for k, v in lang[~ph & (lang != "en")].value_counts().head(5).items()}},
    "n_idiomas": {"phishing": int(lang[ph & (lang != "<nulo>")].nunique()),
                  "legitimos": int(lang[~ph & (lang != "<nulo>")].nunique())},
    "n_idiomas_contando_nulo_como_valor": {"phishing": int(lang[ph].nunique()), "legitimos": int(lang[~ph].nunique())},
}

guardar(R, OUT / "ph01_estructura.json")
import json  # noqa: E402
print(json.dumps({k: v for k, v in R.items() if k not in ("procedencia", "scan_date_por_mes_leg_ph")},
                 ensure_ascii=False, indent=1))
