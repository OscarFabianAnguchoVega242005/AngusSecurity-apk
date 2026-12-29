# Angus Security para Android

Descargas oficiales de **Angus Security**, la app que vigila las apps, los
enlaces y las llamadas de tu celular y frena lo peligroso por su cuenta.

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

Los enlaces de estafa (`herramientas/enlaces.py`) vienen de:

- [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database), licencia MIT
- [durablenapkin, scamblocklist](https://github.com/durablenapkin/scamblocklist), licencia MIT
- [Global Anti-Scam Org, lista de elliotwutingfeng](https://github.com/elliotwutingfeng/GlobalAntiScamOrg-blocklist), licencia BSD 3-Clause
- [Majestic Million](https://majestic.com/reports/majestic-million), licencia CC BY 3.0: los
  sitios más enlazados del mundo, para no confundir uno conocido con una estafa

Las redes de publicidad que la app puede frenar (`herramientas/anuncios.py`) vienen de
[StevenBlack, hosts](https://github.com/StevenBlack/hosts), licencia MIT, y de
`herramientas/publicidad.json`.

Los sitios oficiales de cada marca están en `herramientas/sitios.json`.

Solo contiene huellas y nombres, nunca archivos dañinos. Los datos se
reorganizaron para que la app los consulte rápido.
