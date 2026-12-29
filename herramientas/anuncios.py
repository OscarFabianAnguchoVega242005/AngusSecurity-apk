"""Arma la lista de redes de publicidad que Angus Security puede frenar.

Uso: python herramientas/anuncios.py HOSTS
HOSTS es el archivo «hosts» de StevenBlack (licencia MIT). A eso se le suman las
redes de publicidad de apps de publicidad.json y se le quita lo que no es un
anuncio: enlaces de correos, cupones y páginas que la gente visita.

Escribe proteccion/anuncios.json y proteccion/anuncios.bin. Cada registro son los
5 primeros bytes del SHA-256 de un dominio; cuenta también para sus subdominios.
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
DOMINIO = re.compile(r"^(?=.{4,253}$)([a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)+[a-z][a-z0-9-]*[a-z0-9]$")


def padres(host):
    partes = host.split(".")
    return [".".join(partes[i:]) for i in range(len(partes) - 1)]


def main():
    propias = json.loads((RAIZ / "herramientas/publicidad.json").read_text(encoding="utf-8"))
    marcas = json.loads((SALIDA / "enlaces.json").read_text(encoding="utf-8"))["marcas"]
    # Nada puede dejar sin abrir la página de un banco o de una marca conocida.
    intocables = {d for m in marcas for d in m["dominios"]}
    permitidos = set(propias["permitidos"])
    lista = set()
    for linea in Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace").splitlines():
        partes = linea.split("#")[0].split()
        if len(partes) == 2 and partes[0] == "0.0.0.0" and DOMINIO.match(partes[1].lower()):
            lista.add(partes[1].lower())
    assert len(lista) > 40_000, f"la lista llegó incompleta: {len(lista)}"
    lista |= set(propias["redes"])
    lista = {d for d in lista if d not in intocables and not permitidos & set(padres(d))}
    # Si ya está el dominio, sobran sus subdominios.
    lista = {d for d in lista if not lista & set(padres(d)[1:])}
    datos = b"".join(sorted({hashlib.sha256(d.encode()).digest()[:BYTES] for d in lista}))
    huella = hashlib.sha256(datos).hexdigest()
    actual = SALIDA / "anuncios.json"
    if actual.exists() and json.loads(actual.read_text(encoding="utf-8"))["huella"] == huella:
        print("Sin cambios")
        return
    (SALIDA / "anuncios.bin").write_bytes(datos)
    actual.write_text(
        json.dumps(
            {"formato": 1, "fecha": datetime.date.today().isoformat(), "cuantos": len(datos) // BYTES, "huella": huella},
            separators=(",", ":"),
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"{len(datos) // BYTES} redes de publicidad, {len(datos) / 1024:.0f} KB")


if __name__ == "__main__":
    main()
