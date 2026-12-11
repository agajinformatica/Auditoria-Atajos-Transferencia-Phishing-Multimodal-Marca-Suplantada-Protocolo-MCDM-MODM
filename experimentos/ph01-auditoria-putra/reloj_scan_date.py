"""PH01 · ¿Qué fecha es scan_date? Contraste con el ObjectId y con la vigencia del certificado TLS.

Uso (desde ~, nunca desde la carpeta de datos):
  systemd-run --user --scope -p MemoryMax=1G python3 -I reloj_scan_date.py ~/datos/phishing-putra-zenodo-8041387

Lee solo cinco columnas de cada CSV. Resultado del 03/11/2026: en los 1 465 legítimos con scan_date
anterior a 2023 y certificado completo, el 97,5 % de los certificados estaba vigente en su scan_date y
solo el 14,1 % lo habría estado el 15/04/2023 (época de inserción del _id). Lectura: los campos TLS se
capturaron en scan_date, así que scan_date es el instante real de captura y _id el de carga en la base.
"""
import sys
import numpy as np
import pandas as pd

D = sys.argv[1]
COLS = ["_id", "scan_date", "security_valid_from", "security_valid_to"]
REF = pd.Timestamp("2023-04-15", tz="UTC")

for nombre in ["phishing", "not-phishing"]:
    df = pd.read_csv(f"{D}/{nombre}.csv", usecols=COLS, dtype=str)
    t_id = pd.to_datetime(df["_id"].str[:8].apply(lambda h: int(h, 16)), unit="s", utc=True)
    sd = pd.to_datetime(df["scan_date"], errors="coerce", utc=True)
    vf = pd.to_datetime(df["security_valid_from"].replace("null", np.nan), errors="coerce", utc=True)
    vt = pd.to_datetime(df["security_valid_to"].replace("null", np.nan), errors="coerce", utc=True)
    lag = (t_id - sd).dt.days
    print(f"{nombre}: n={len(df)}")
    print("  scan_date min/mediana/max:", sd.min(), sd.median(), sd.max())
    print("  _id       min/mediana/max:", t_id.min(), t_id.median(), t_id.max())
    print("  días _id - scan_date p5/p50/p95:", np.nanpercentile(lag, [5, 50, 95]))
    print("  fracción scan_date < 2023-01-01:", round((sd < "2023-01-01").mean(), 3))
    m = (sd < "2023-01-01") & vf.notna() & vt.notna()
    if m.sum():
        print("  n antiguos con certificado:", int(m.sum()))
        print("  vigente en scan_date:", round(((vf <= sd) & (sd <= vt))[m].mean(), 3))
        print("  vigente el 15/04/2023:", round(((vf <= REF) & (REF <= vt))[m].mean(), 3))
