"""PH01 · Bloque «datos personales» (frente B del 02/11/2026, §6).

Uso (desde ~, nunca desde la carpeta de datos):
  systemd-run --user --scope -p MemoryMax=2G python3 -I ph01_pii.py \
      ~/datos/phishing-putra-zenodo-8041387 [carpeta_salida]

Lee `domain`, `url`, `features.text` y `whois_raw_text`. Salida: ph01_pii.json con SOLO conteos de
sitios; ningún correo, nombre, teléfono ni URL sale del proceso.

Reglas (expresiones regulares; los nombres en el texto visible no se miden):
- Correo: [A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}.
- Correo en la URL «en claro»: tras decodificar la URL dos veces (unquote ∘ unquote).
- Correo en la URL «en base64»: algún token [A-Za-z0-9+/_-]{8,} (con hasta dos «=» finales) de la URL que, decodificado como base64
  (estándar o urlsafe, con relleno), contiene un correo, y el sitio no lo tiene ya en claro.
- Correo de terceros: el eTLD+1 (solo ICANN) del dominio del correo difiere del del sitio.
- whois: correo; «registrante visible» = línea Registrant Name|Organization con valor que no es
  redactado, privado, proxy ni vacío; teléfono = línea «…Phone:» con >= 6 dígitos.
"""
import base64
import binascii
import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ph01_comun import RE_EMAIL, cargar, es_nulo, etld1, guardar, procedencia  # noqa: E402

import numpy as np  # noqa: E402

D = sys.argv[1]
OUT = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).resolve().parent
R = {"procedencia": procedencia(D, __file__)}

df = cargar(D, ["domain", "url", "features.text", "whois_raw_text"])
ph = (df["y"] == 1).to_numpy()
sitio = df["domain"].map(lambda h: etld1(h, privada=False)).to_numpy()
RE_B64 = re.compile(r"[A-Za-z0-9+/_\-]{8,}={0,2}")


def b64_correo(u):
    for tok in RE_B64.findall(u):
        t = tok.rstrip("=")
        for dec in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                s = dec(t + "=" * (-len(t) % 4)).decode("utf-8", "ignore")
            except (binascii.Error, ValueError):
                continue
            if RE_EMAIL.search(s):
                return True
    return False


url2 = df["url"].map(lambda u: unquote(unquote(u)))
claro = url2.map(lambda u: bool(RE_EMAIL.search(u))).to_numpy()
b64 = np.array([(not c) and b64_correo(u) for c, u in zip(claro, url2)])


def ph_leg(m):
    return {"phishing": int((m & ph).sum()), "legitimos": int((m & ~ph).sum())}


R["correo_en_url"] = {"en_claro": ph_leg(claro), "en_base64": ph_leg(b64), "total": ph_leg(claro | b64)}

# correo en el texto visible
con, solo_terceros = [], []
for t, s in zip(df["features.text"], sitio):
    dom = {etld1(e.split("@")[1], privada=False) for e in RE_EMAIL.findall(t)}
    con.append(bool(dom))
    solo_terceros.append(bool(dom) and s not in dom)
con, solo_terceros = np.array(con), np.array(solo_terceros)
R["correo_en_texto"] = {"sitios": ph_leg(con), "fraccion": {"phishing": round(float(con[ph].mean()), 4),
                                                            "legitimos": round(float(con[~ph].mean()), 4)},
                        "solo_de_terceros": ph_leg(solo_terceros)}

# whois
w = df["whois_raw_text"].where(~es_nulo(df["whois_raw_text"]), "")
NO_VISIBLE = re.compile(r"redact|privacy|private|proxy|withheld|not disclosed|data protected|gdpr|"
                        r"statutory masking|contact privacy|whoisguard|domains by proxy|n/a|^none$|^null$", re.I)
RE_REG = re.compile(r"^\s*registrant\s+(?:name|organi[sz]ation)\s*:\s*(.*)$", re.I | re.M)


def registrante_visible(s):
    return any(v.strip() and not NO_VISIBLE.search(v.strip()) for v in RE_REG.findall(s))


RE_TEL = re.compile(r"phone(?:\s*number)?\s*:\s*([^\n]*)", re.I)
tel = w.map(lambda s: any(len(re.sub(r"\D", "", v)) >= 6 for v in RE_TEL.findall(s))).to_numpy()
R["whois"] = {"con_correo": ph_leg(w.map(lambda s: bool(RE_EMAIL.search(s))).to_numpy()),
              "registrante_nombre_u_organizacion_visible": ph_leg(w.map(registrante_visible).to_numpy()),
              "con_telefono": ph_leg(tel)}

guardar(R, OUT / "ph01_pii.json")
print(json.dumps({k: v for k, v in R.items() if k != "procedencia"}, ensure_ascii=False, indent=1))
