# Visor de credenciales de red

Aplicación Flask que lista los perfiles Wi-Fi guardados en Windows (`netsh wlan`) y permite ver su contraseña.

> **AVISO: herramienta solo para uso local.** Muestra contraseñas Wi-Fi del equipo.
> **Nunca la despliegues** en un servidor, contenedor o servicio en la nube, ni la expongas a la red
> (no cambies `host='127.0.0.1'` ni actives `debug`).

## Uso

```bash
pip install flask
python app.py
```

Al arrancar, la consola muestra un **token aleatorio** (cambia en cada ejecución) y una URL del tipo
`http://127.0.0.1:5000/#token=...`. Ábrela en el navegador: la lista muestra solo los nombres de red y
cada contraseña se revela con el botón **Mostrar** (si abres la página sin el token, el botón lo pedirá).

## Medidas de seguridad

- Escucha solo en `127.0.0.1`, con `debug=False`.
- Solo acepta la cabecera `Host` `127.0.0.1:5000` o `localhost:5000` (protección contra DNS rebinding).
- Las contraseñas requieren el token (cabecera `X-Access-Token`) y solo se consultan perfiles existentes.
- Cabeceras: CSP con nonce, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `nosniff`, `Referrer-Policy: no-referrer`.
