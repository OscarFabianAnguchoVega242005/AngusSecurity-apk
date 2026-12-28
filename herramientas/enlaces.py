"""Arma la base de enlaces de estafa que descarga Angus Security.

Uso: python herramientas/enlaces.py CARPETA_DE_FUENTES
La carpeta contiene dominios.txt y enlaces.txt (Phishing.Database),
estafas.txt (durablenapkin), gaso.txt (Global Anti-Scam Org) y majestic.csv.

Escribe en proteccion/:
  enlaces.json         marcas, sitios que cualquiera puede usar y las huellas
  enlaces.bin          la lista completa; se rehace cada semana
  enlaces-nuevos.bin   lo aparecido desde entonces, para que lo diario pese poco

Cada registro son los 5 primeros bytes del SHA-256 del dominio, o de
dominio/ruta cuando el sitio es de todos (sites.google.com/view/...).
"""

import datetime
import hashlib
import json
import re
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
SALIDA = RAIZ / "proteccion"
BYTES = 5
# Los sitios más enlazados del mundo: no se marcan aunque una lista se equivoque.
CONOCIDOS = 100_000
DOMINIO = re.compile(r"^(?=.{4,253}$)([a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)+[a-z][a-z0-9-]*[a-z0-9]$")


def lineas(ruta):
    with open(ruta, encoding="utf-8", errors="replace") as f:
        for linea in f:
            linea = linea.split("#")[0].strip()
            if linea:
                yield linea.split()[-1]


def dominios(ruta):
    return {d for d in (x.lower().strip(".") for x in lineas(ruta)) if DOMINIO.match(d)}


def con_ruta(ruta, compartidos):
    """Páginas de estafa dentro de sitios legítimos: solo se marca la página."""
    r = set()
    for u in lineas(ruta):
        m = re.match(r"https?://([^/?#:@]+)(?::\d+)?(/[^?#]*)", u, re.I)
        if not m:
            continue
        host = m[1].lower().removeprefix("www.")
        camino = m[2].rstrip("/")
        if camino and any(p in compartidos for p in padres(host)):
            r.add(host + camino)
    return r


def padres(host):
    partes = host.split(".")
    return [".".join(partes[i:]) for i in range(len(partes) - 1)]


def huella(texto):
    return hashlib.sha256(texto.encode()).digest()[:BYTES]


def partir(b):
    return {b[i : i + BYTES] for i in range(0, len(b), BYTES)}


def main():
    fuentes = Path(sys.argv[1])
    sitios = json.loads((RAIZ / "herramientas" / "sitios.json").read_text(encoding="utf-8"))
    archivo = SALIDA / "enlaces.json"
    previa = json.loads(archivo.read_text(encoding="utf-8")) if archivo.exists() else {}

    conocidos = []
    with open(fuentes / "majestic.csv", encoding="utf-8") as f:
        next(f)
        for linea in f:
            conocidos.append(linea.split(",")[2].lower())
    assert len(conocidos) > 900_000, "la lista de sitios conocidos vino incompleta"
    populares = set(conocidos)

    oficiales = {d for m in sitios["marcas"] for d in m["dominios"]}
    compartidos = set(sitios["alojamientos"]) | set(sitios["acortadores"])
    malos = set()
    for nombre in ("dominios.txt", "estafas.txt", "gaso.txt"):
        hay = dominios(fuentes / nombre)
        print(f"{nombre}: {len(hay)}")
        assert len(hay) > 1000, f"{nombre}: vino incompleta"
        malos |= hay
    # Un sitio muy visitado en una lista de estafas casi siempre es un error, y
    # una marca o un servicio de páginas nunca se marca entero.
    malos = {
        d.removeprefix("www.")
        for d in malos
        if d.removeprefix("www.") not in populares
        and d.removeprefix("www.") not in compartidos
        and not any(p in oficiales for p in padres(d))
    }
    paginas = con_ruta(fuentes / "enlaces.txt", compartidos | populares)
    paginas = {p for p in paginas if not any(o in oficiales for o in padres(p.split("/")[0]))}
    print(f"dominios: {len(malos)}, páginas: {len(paginas)}")
    todos = {huella(x) for x in malos | paginas}
    sanos = {huella(d) for d in conocidos[:CONOCIDOS] if d not in malos} - todos

    hoy = datetime.datetime.now(datetime.timezone.utc).date()
    completa = previa.get("completa", {})
    base = partir((SALIDA / "enlaces.bin").read_bytes()[: completa["malos"] * BYTES]) if completa else set()
    assert len(todos) > len(base) * 0.6, "la lista encogió demasiado"
    edad = (hoy - datetime.date.fromisoformat(completa["fecha"])).days if completa else 99
    nuevos = sorted(todos - base)
    if edad >= 7 or len(nuevos) > len(base) * 0.2:
        cuerpo = b"".join(sorted(todos)) + b"".join(sorted(sanos))
        (SALIDA / "enlaces.bin").write_bytes(cuerpo)
        completa = {
            "fecha": hoy.isoformat(),
            "malos": len(todos),
            "conocidos": len(sanos),
            "huella": hashlib.sha256(cuerpo).hexdigest(),
        }
        nuevos = []
    diario = b"".join(nuevos)
    actual = {
        "formato": 1,
        "fecha": previa.get("fecha"),
        "completa": completa,
        "nuevos": {"cuantos": len(nuevos), "huella": hashlib.sha256(diario).hexdigest()},
        **sitios,
    }
    if actual == previa:
        print("enlaces sin cambios")
        return
    actual["fecha"] = hoy.isoformat()
    (SALIDA / "enlaces-nuevos.bin").write_bytes(diario)
    archivo.write_text(
        json.dumps(actual, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8", newline="\n"
    )
    print(f"enlaces del {actual['fecha']}: {completa['malos']} y {len(nuevos)} nuevos")


if __name__ == "__main__":
    main()
