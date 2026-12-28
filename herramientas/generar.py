"""Arma la base de protección de Angus Security con fuentes públicas.

Uso: python herramientas/generar.py CARPETA_DE_FUENTES
La carpeta contiene clones de las fuentes (echap, zimperium, eset, mvt, amnesty)
y el índice de F-Droid (fdroid.json).
Escribe proteccion/base.json y proteccion/muestras.bin, que la app descarga.
"""

import csv
import datetime
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path

import yaml

RAIZ = Path(__file__).resolve().parent.parent
SALIDA = RAIZ / "proteccion"
HUELLA = re.compile(r"(?<![0-9a-zA-Z])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{32})(?![0-9a-zA-Z])")
PAQUETE = re.compile(r"^[A-Za-z]\w*(\.\w+)+$")
SHA1 = re.compile(r"^[0-9A-F]{40}$")
# Claves de prueba de Android: su parte privada es pública y las usa cualquiera.
CLAVES_PUBLICAS = {
    # testkey, platform, shared, media y networkstack, en SHA-1 y en SHA-256
    "61ED377E85D386A8DFEE6B864BD85B0BFAA5AF81",
    "27196E386B875E76ADF700E7EA84E4C6EEE33DFA",
    "5B368CFF2DA2686996BC95EAC190EAA4F5630FE5",
    "B79DF4A82E90B57EA76525AB7037AB238A42F5D3",
    "7C8BDABD21F953A1B18CCBE7B91393D9FDF94830",
    "A40DA80A59D170CAA950CF15C18C454D47A39B26989D8B640ECD745BA71BF5DC",
    "C8A2E9BCCF597C2FB6DC66BEE293FC13F2FC47EC77BC6B2B0D52C11F51192AB8",
    "28BBFE4A7B97E74681DC55C2FBB6CCB8D6C74963733F6AF6AE74D8C3A6E879FD",
    "465983F7791F2ABEB43EA2CBDC7F21A8260B72BC08A55C839FC1A43BC741A81E",
    "E1DBADCE60DC080D15B58A014B0DCF9400E24DE23FA00B287A5A982BFEBDA2EE",
}
# Archivos que no son muestras de Android o que mezclan apps legítimas.
NO_SON_MUESTRAS = re.compile(r"pdf|ipas|native|using-virtualization|CorunaDarkSword|mimicked", re.I)

FUENTES = [
    "Zimperium zLabs, repositorio IOC",
    "F-Droid, firmas del catálogo",
    "Echap, stalkerware-indicators (CC BY 4.0)",
    "ESET, malware-ioc (BSD 2-Clause)",
    "MVT, mvt-indicators (MIT)",
    "Amnistía Internacional, investigations (CC BY)",
]


class Base:
    def __init__(self):
        self.familias = []
        self._indice = {}
        self.paquetes, self.certificados = {}, {}
        self.sha256, self.md5 = {}, {}

    def familia(self, nombre, clase):
        # Cada fuente escribe a su manera el mismo virus: GodFather, Godfather.
        clave = (re.sub(r"\W", "", nombre).lower(), clase)
        if clave not in self._indice:
            self._indice[clave] = len(self.familias)
            self.familias.append([nombre, clase])
        return self._indice[clave]

    def huella(self, valor, familia):
        valor = valor.lower()
        (self.sha256 if len(valor) == 64 else self.md5).setdefault(valor, familia)


def leer(ruta):
    return ruta.read_text(encoding="utf-8", errors="replace")


def echap(b, raiz):
    for archivo, clase in (("ioc.yaml", "espia"), ("watchware.yaml", "vigilancia")):
        for f in yaml.safe_load(leer(raiz / archivo)):
            i = b.familia(f["name"], clase)
            for p in f.get("packages") or []:
                if PAQUETE.match(str(p).strip()):
                    b.paquetes.setdefault(str(p).strip(), i)
            for c in f.get("certificates") or []:
                c = str(c).strip().upper().replace(":", "")
                if SHA1.match(c) and c not in CLAVES_PUBLICAS:
                    b.certificados.setdefault(c, i)
    vigilancia = {n for n, c in b.familias if c == "vigilancia"}
    with open(raiz / "samples.csv", encoding="utf-8") as f:
        for fila in csv.DictReader(f):
            if re.fullmatch(r"[0-9a-fA-F]{64}", fila["SHA256"].strip()):
                n = fila["App"].strip()
                clase = "vigilancia" if n in vigilancia else "espia"
                b.huella(fila["SHA256"].strip(), b.familia(n, clase))


def nombre_zimperium(ruta):
    carpeta, archivo = ruta.parts[0], ruta.stem
    if re.search(r"Heist|InfoStealers|Multiple", carpeta):
        nombre = re.sub(r"[-_ ]?apks?$", "", archivo, flags=re.I)
    else:
        nombre = re.sub(r"^\d{4}-(\d{2}-)?", "", carpeta)
    nombre = nombre.replace("-", " ").replace("_", " ").strip()
    return nombre[:1].upper() + nombre[1:]


def zimperium(b, raiz):
    for f in sorted(raiz.rglob("*"), key=Path.as_posix):
        rel = f.relative_to(raiz)
        if f.suffix not in (".csv", ".txt") or len(rel.parts) < 2 or ".git" in rel.parts:
            continue
        if NO_SON_MUESTRAS.search(rel.as_posix()):
            continue
        i = None
        for linea in leer(f).splitlines():
            h = HUELLA.findall(linea)
            # Si la línea trae las dos huellas de una muestra, basta la fuerte.
            for v in [x for x in h if len(x) == 64] or h:
                if i is None:
                    i = b.familia(nombre_zimperium(rel), "virus")
                b.huella(v, i)


def eset(b, raiz):
    for readme in sorted(raiz.rglob("README.adoc"), key=Path.as_posix):
        muestras = readme.parent / "samples.sha256"
        if "quarterly" in readme.as_posix() or not muestras.exists():
            continue
        if re.search(r"android", leer(readme), re.I):
            nombre = readme.parent.name.replace("_", " ").title()
            i = b.familia(nombre, "virus")
            for v in HUELLA.findall(leer(muestras)):
                b.huella(v, i)


def con_paquetes(b, raiz):
    """MVT y Amnistía: solo las campañas que traen paquetes de Android."""
    for f in sorted(raiz.rglob("package_names.txt"), key=Path.as_posix):
        nombre = re.sub(r"^[\d_-]+", "", f.parent.name).replace("_", " ").title()
        i = b.familia(nombre, "espia")
        for p in leer(f).split():
            if PAQUETE.match(p):
                b.paquetes.setdefault(p, i)
        for hermano in sorted(f.parent.glob("sha256.*")):
            for v in HUELLA.findall(leer(hermano)):
                b.huella(v, i)
    for f in sorted(raiz.glob("*btmob*/sha256.txt"), key=Path.as_posix):
        i = b.familia("BTMOB", "virus")
        for v in HUELLA.findall(leer(f)):
            b.huella(v, i)


def firmas_oficiales(marca, previas):
    """Cada empresa publica la firma de sus apps en su dominio (assetlinks)."""
    firmas = {p: set(previas.get(p, [])) for p in marca["paquetes"]}
    for sitio in marca["sitios"]:
        url = f"https://digitalassetlinks.googleapis.com/v1/statements:list?source.web.site=https://{sitio}"
        try:
            with urllib.request.urlopen(url, timeout=30) as r:
                declaradas = json.load(r).get("statements", [])
        except Exception as e:  # Un sitio caído no borra lo que ya se sabía.
            print(f"aviso: {sitio}: {e}")
            continue
        for s in declaradas:
            a = s["target"].get("androidApp")
            if a and a["packageName"] in firmas:
                firmas[a["packageName"]].add(
                    a["certificate"]["sha256Fingerprint"].replace(":", "").lower()
                )
    return {p: sorted(f) for p, f in firmas.items()}


def firmas_abiertas(archivo):
    """Quién firma cada app de F-Droid, que revisa el código antes de publicarla.

    Se guardan 16 bytes: con menos, alguien podría fabricar una firma parecida.
    """
    with open(archivo, encoding="utf-8") as f:
        paquetes = json.load(f)["packages"]
    firmas = set()
    for p in paquetes.values():
        for v in p["versions"].values():
            for h in (v["manifest"].get("signer") or {}).get("sha256", []):
                if h.upper() not in CLAVES_PUBLICAS:
                    firmas.add(h.lower()[:32])
    return sorted(firmas)


def empaquetar(tabla):
    """Registros ordenados: 8 bytes de la huella y 2 con el número de familia."""
    return b"".join(
        bytes.fromhex(h[:16]) + i.to_bytes(2, "big") for h, i in sorted(tabla.items())
    )


def main():
    fuentes = Path(sys.argv[1])
    archivo = SALIDA / "base.json"
    previa = json.loads(leer(archivo)) if archivo.exists() else {}
    b = Base()
    echap(b, fuentes / "echap")
    zimperium(b, fuentes / "zimperium")
    eset(b, fuentes / "eset")
    con_paquetes(b, fuentes / "mvt")
    con_paquetes(b, fuentes / "amnesty")

    marcas = json.loads(leer(RAIZ / "herramientas" / "marcas.json"))
    previas = {p: f for m in previa.get("marcas", []) for p, f in m["paquetes"].items()}
    for m in marcas:
        m["paquetes"] = firmas_oficiales(m, previas)
        del m["sitios"]
    oficiales = {p for m in marcas for p in m["paquetes"]}

    # Una fuente alterada no debe convertir una app conocida en amenaza.
    colados = oficiales & b.paquetes.keys()
    assert not colados, f"paquetes legítimos en la lista: {colados}"
    conocidas = firmas_abiertas(fuentes / "fdroid.json")
    muestras = empaquetar(b.sha256) + empaquetar(b.md5)
    antes = previa.get("muestras", {})
    for nombre, hay, habia in (
        ("paquetes", len(b.paquetes), len(previa.get("paquetes", {}))),
        ("certificados", len(b.certificados), len(previa.get("certificados", {}))),
        ("firmas conocidas", len(conocidas), len(previa.get("conocidas", []))),
        ("muestras", len(b.sha256) + len(b.md5), antes.get("sha256", 0) + antes.get("md5", 0)),
    ):
        print(f"{nombre}: {hay} (antes {habia})")
        assert hay >= habia * 0.8, f"{nombre}: la lista encogió demasiado"

    nueva = {
        "formato": 1,
        "fecha": previa.get("fecha"),
        "fuentes": FUENTES,
        "familias": b.familias,
        "paquetes": b.paquetes,
        "certificados": b.certificados,
        "muestras": {
            "sha256": len(b.sha256),
            "md5": len(b.md5),
            "huella": hashlib.sha256(muestras).hexdigest(),
        },
        "marcas": marcas,
        "conocidas": conocidas,
    }
    if nueva == previa:
        print("sin cambios")
        return
    nueva["fecha"] = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    SALIDA.mkdir(exist_ok=True)
    (SALIDA / "muestras.bin").write_bytes(muestras)
    archivo.write_text(
        json.dumps(nueva, ensure_ascii=False, separators=(",", ":")) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"base del {nueva['fecha']}: {len(b.familias)} familias")


if __name__ == "__main__":
    main()
