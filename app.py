from flask import Flask, abort, g, jsonify, render_template, request
import hmac
import re
import secrets
import subprocess

# Herramienta SOLO para uso local: nunca desplegar en un servidor ni exponer a la red.
HOST = '127.0.0.1'
PORT = 5000
ALLOWED_HOSTS = {f'127.0.0.1:{PORT}', f'localhost:{PORT}'}

# Token aleatorio por arranque: se muestra en consola y se exige para ver contraseñas.
ACCESS_TOKEN = secrets.token_urlsafe(32)

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 4 * 1024


def ejecutar_netsh(args):
    return subprocess.run(
        ['netsh', 'wlan', *args],
        capture_output=True, text=True, encoding='cp1252', errors='ignore', timeout=15,
    )


def obtener_ssids():
    """Devuelve los nombres de los perfiles Wi-Fi guardados (sin contraseñas)."""
    try:
        resultado_perfiles = ejecutar_netsh(['show', 'profiles'])
    except Exception as e:
        print(f"Error procesando comandos netsh: {e}")
        return []
    ssids = re.findall(r"(?:Perfil de todos los usuarios|All User Profile)\s*:\s*(.*)", resultado_perfiles.stdout)
    return [s.strip() for s in ssids if s.strip()]


def obtener_clave(ssid):
    """Consulta la contraseña de un perfil concreto. Devuelve None si no hay clave."""
    try:
        resultado_clave = ejecutar_netsh(['show', 'profile', f'name={ssid}', 'key=clear'])
    except Exception as e:
        print(f"Error procesando comandos netsh: {e}")
        return None
    for linea in resultado_clave.stdout.split('\n'):
        if "Contenido de la clave" in linea or "Key Content" in linea:
            partes = linea.split(':', 1)
            if len(partes) > 1:
                return partes[1].strip() or None
    return None


def token_valido(token):
    return bool(token) and hmac.compare_digest(token.encode(), ACCESS_TOKEN.encode())


@app.before_request
def validar_host():
    # Protección contra DNS rebinding: solo se aceptan Host locales con el puerto correcto.
    if (request.host or '').lower() not in ALLOWED_HOSTS:
        abort(421)
    g.csp_nonce = secrets.token_urlsafe(16)


@app.after_request
def cabeceras_seguridad(response):
    nonce = getattr(g, 'csp_nonce', '')
    response.headers['Content-Security-Policy'] = (
        "default-src 'none'; "
        f"script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
        "connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Cache-Control'] = 'no-store'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
    response.headers['Cross-Origin-Resource-Policy'] = 'same-origin'
    return response


@app.route('/')
def index():
    # La página solo lista los SSID; las contraseñas se piden una a una con el token.
    return render_template('index.html', lista_redes=obtener_ssids(), csp_nonce=g.csp_nonce)


@app.route('/api/clave', methods=['POST'])
def ver_clave():
    token = request.headers.get('X-Access-Token') or request.args.get('token', '')
    if not token_valido(token):
        return jsonify(error='Token inválido o ausente.'), 401

    datos = request.get_json(silent=True) or {}
    ssid = datos.get('ssid')
    # Solo se consultan perfiles que existen realmente en el equipo.
    if not isinstance(ssid, str) or ssid not in obtener_ssids():
        return jsonify(error='Red no encontrada.'), 404

    return jsonify(ssid=ssid, password=obtener_clave(ssid))


if __name__ == '__main__':
    print('=' * 60)
    print('Visor de credenciales de red - SOLO USO LOCAL')
    print(f'Abre: http://{HOST}:{PORT}/#token={ACCESS_TOKEN}')
    print(f'Token de acceso (cambia en cada arranque): {ACCESS_TOKEN}')
    print('=' * 60)
    app.run(host=HOST, port=PORT, debug=False)
