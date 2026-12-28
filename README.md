# Angus Security para Android

Descargas oficiales de **Angus Security**, la app que revisa cada app de tu
celular, te avisa si es peligrosa y la deja sin internet.

Descarga siempre el archivo `AngusSecurity.apk` desde
[la última versión](https://github.com/OscarFabianAnguchoVega242005/AngusSecurity-apk/releases/latest)
o desde [angussecurity.pages.dev](https://angussecurity.pages.dev).
La app avisa sola cuando hay una versión nueva.

Huella SHA-256 del certificado con el que se firma cada versión:

```
37b5322c97c1f83f64be13c1ea31682a42f78007d94d0a22e37115cca33e61bd
```

## Base de protección

La carpeta `proteccion` es la base que la app descarga por su cuenta: huellas de
virus de Android, apps espía y las firmas oficiales de las apps que más se
suplantan. Una tarea diaria (`herramientas/generar.py`) la arma con el trabajo
público de:

- [Zimperium zLabs, IOC](https://github.com/Zimperium/IOC)
- [Echap, stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators), licencia CC BY 4.0
- [ESET, malware-ioc](https://github.com/eset/malware-ioc), licencia BSD 2-Clause, Copyright (c) ESET
- [MVT, mvt-indicators](https://github.com/mvt-project/mvt-indicators), licencia MIT
- [Amnistía Internacional, investigations](https://github.com/AmnestyTech/investigations), licencia CC BY
- [F-Droid](https://f-droid.org): las firmas de su catálogo de apps libres
- Las firmas que cada empresa publica en su dominio (Digital Asset Links)

Solo contiene huellas y nombres, nunca archivos dañinos. Los datos se
reorganizaron para que la app los consulte rápido.
