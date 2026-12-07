"""
Aplicación corregida - Auditoría de seguridad SecureDev (EFT - OCY1102)

Correcciones aplicadas (referencia OWASP Top 10 2021):
  H1  SQL Injection (A03): consultas parametrizadas en todas las rutas
  H2  CSRF (A01): token anti-CSRF obligatorio en /login y /submit_comment
  H3  Credenciales por defecto y fuerza bruta (A07): sin cuentas de prueba,
      límite de intentos fallidos
  H4  Modo debug activo (A05): debug=False
  H5  Hash sin sal (A02): scrypt mediante werkzeug.security
  H6  Sin cabeceras de seguridad (A05): X-Content-Type-Options, X-Frame-Options,
      CSP, Permissions-Policy
  H7  Fuga de versión del servidor (A05): se documenta que la corrección definitiva
      se aplica en el servidor WSGI de producción / proxy inverso (ver informe),
      ya que el servidor de desarrollo de Werkzeug fija su propia cabecera Server
  H8  Recursos externos sin integridad (A08): atributo integrity/crossorigin en Bootstrap
  H9  Contenido cacheable con datos de sesión (A05): Cache-Control: no-store
  H10 Sin registro de eventos (A09): logging de accesos y fallos
  H11 Entrada de comentarios sin validar (A03): validación de longitud y saneo
"""
import os
import re
import hmac
import time
import secrets
import sqlite3
import logging
from flask import Flask, request, render_template_string, session, redirect, url_for, abort
from werkzeug.security import check_password_hash

app = Flask(__name__)

# H4: clave de sesión aleatoria (no se incluye debug=True en ningún punto)
app.secret_key = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
# H6/H9: cookie de sesión endurecida
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
)

logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')
log = logging.getLogger('auditoria')

USERNAME_RE = re.compile(r'^[A-Za-z0-9_.-]{1,30}$')
COMMENT_RE = re.compile(r"^[\w .,;:!?¿¡()\-/@#%+='\"&\n]{1,300}$", re.UNICODE)
MAX_PASSWORD_LEN = 128

# H3: protección básica contra fuerza bruta (en memoria; en producción usar Redis u otro almacén compartido)
MAX_FALLOS = 5
BLOQUEO_SEG = 300
FALLOS_LOGIN = {}


def get_db_connection():
    conn = sqlite3.connect('example.db')
    conn.row_factory = sqlite3.Row
    return conn


def csrf_token():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(16)
    return session['csrf_token']


def csrf_valido():
    enviado = request.form.get('csrf_token', '')
    return bool(session.get('csrf_token')) and hmac.compare_digest(enviado, session['csrf_token'])


def ip_cliente():
    return request.remote_addr or 'desconocida'


# H6: cabeceras de seguridad HTTP en toda respuesta
@app.after_request
def cabeceras_seguridad(resp):
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['Content-Security-Policy'] = (
        "default-src 'self'; style-src 'self' https://maxcdn.bootstrapcdn.com; "
        "frame-ancestors 'none'; form-action 'self'"
    )
    resp.headers['Permissions-Policy'] = 'geolocation=(), camera=(), microphone=()'
    # H9: evita que el navegador o un proxy guarde en caché páginas con datos de sesión
    resp.headers['Cache-Control'] = 'no-store'
    return resp


BASE_HTML = '''
    <!doctype html>
    <html lang="es">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
        <!-- H8: integridad verificada (SRI) para el recurso externo -->
        <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet"
              integrity="sha384-Gn5384xqQ1aoWXA+058RXPxPg6fy4IWvTNh0E263XmFcJlSAwiGgFAW/dAiS6JXm"
              crossorigin="anonymous">
        <title>{{ titulo }}</title>
    </head>
    <body>
        <div class="container">{{ cuerpo | safe }}</div>
    </body>
    </html>
'''


def pagina(titulo, cuerpo_html):
    return render_template_string(BASE_HTML, titulo=titulo, cuerpo=cuerpo_html)


@app.route('/')
def index():
    return pagina('Welcome', '''
        <h1 class="mt-5">Welcome to the Example Application!</h1>
        <p class="lead">This is the home page. Please <a href="/login">login</a>.</p>
    ''')


LOGIN_BODY = '''
    <h1 class="mt-5">Login</h1>
    {% if error %}<div class="alert alert-danger" role="alert">{{ error }}</div>{% endif %}
    <form method="post">
        <input type="hidden" name="csrf_token" value="{{ token }}">
        <div class="form-group">
            <label for="username">Username</label>
            <input type="text" class="form-control" id="username" name="username" maxlength="30" required>
        </div>
        <div class="form-group">
            <label for="password">Password</label>
            <input type="password" class="form-control" id="password" name="password" maxlength="128" required>
        </div>
        <button type="submit" class="btn btn-primary">Login</button>
    </form>
'''


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        # H2: token anti-CSRF obligatorio también en el propio login (evita "login CSRF")
        if not csrf_valido():
            log.warning("CSRF invalido en /login desde %s", ip_cliente())
            abort(403)

        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        # H1/H11: validacion de entrada por lista blanca antes de tocar la base de datos
        if not USERNAME_RE.match(username) or not (0 < len(password) <= MAX_PASSWORD_LEN):
            log.warning("Login rechazado por formato invalido desde %s", ip_cliente())
            return pagina('Login', render_template_string(LOGIN_BODY, error='Invalid credentials!', token=csrf_token())), 401

        # H3: bloqueo temporal tras varios intentos fallidos
        clave = (username.lower(), ip_cliente())
        estado = FALLOS_LOGIN.get(clave, {'n': 0, 'hasta': 0})
        if estado['hasta'] > time.time():
            log.warning("Cuenta bloqueada temporalmente: %s desde %s", username, ip_cliente())
            return 'Demasiados intentos fallidos. Intente nuevamente en unos minutos.', 429

        conn = get_db_connection()
        # H1: consulta parametrizada (el dato nunca se concatena a la sentencia SQL)
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        conn.close()

        if user and check_password_hash(user['password'], password):
            FALLOS_LOGIN.pop(clave, None)
            session.clear()
            session['user_id'] = user['id']
            session['role'] = user['role']
            csrf_token()
            log.info("Login correcto: %s", username)
            return redirect(url_for('dashboard'))

        estado['n'] += 1
        if estado['n'] >= MAX_FALLOS:
            estado = {'n': 0, 'hasta': time.time() + BLOQUEO_SEG}
        FALLOS_LOGIN[clave] = estado
        log.warning("Login fallido para '%s' desde %s", username, ip_cliente())
        return pagina('Login', render_template_string(LOGIN_BODY, error='Invalid credentials!', token=csrf_token())), 401

    return pagina('Login', render_template_string(LOGIN_BODY, error=None, token=csrf_token()))


DASHBOARD_BODY = '''
    <h1 class="mt-5">Welcome, user {{ user_id }}!</h1>
    <form action="/submit_comment" method="post">
        <input type="hidden" name="csrf_token" value="{{ token }}">
        <div class="form-group">
            <label for="comment">Comment</label>
            <textarea class="form-control" id="comment" name="comment" rows="3" maxlength="300"></textarea>
        </div>
        <button type="submit" class="btn btn-primary">Submit Comment</button>
    </form>
    {% if error %}<p class="text-danger">{{ error }}</p>{% endif %}
    <h2 class="mt-5">Your Comments</h2>
    <ul class="list-group">
    {% for comment in comments %}
        <!-- Jinja2 escapa el valor automáticamente: protección contra XSS almacenado (H11) -->
        <li class="list-group-item">{{ comment['comment'] }}</li>
    {% endfor %}
    </ul>
    <form action="/logout" method="post" class="mt-3">
        <input type="hidden" name="csrf_token" value="{{ token }}">
        <button type="submit" class="btn btn-secondary">Cerrar sesión</button>
    </form>
'''


@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    user_id = session['user_id']
    conn = get_db_connection()
    comments = conn.execute("SELECT comment FROM comments WHERE user_id = ?", (user_id,)).fetchall()
    conn.close()

    return pagina('Dashboard', render_template_string(
        DASHBOARD_BODY, user_id=user_id, comments=comments, token=csrf_token(), error=None))


@app.route('/submit_comment', methods=['POST'])
def submit_comment():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    # H2: validacion del token anti-CSRF
    if not csrf_valido():
        log.warning("CSRF invalido en /submit_comment (user_id=%s) desde %s", session['user_id'], ip_cliente())
        abort(403)

    comment = request.form.get('comment', '')
    # H11: saneo y validación de longitud/caracteres antes de guardar
    comment = ''.join(c for c in comment if c.isprintable() or c == '\n').strip()
    if not comment or not COMMENT_RE.match(comment):
        conn = get_db_connection()
        comments = conn.execute("SELECT comment FROM comments WHERE user_id = ?", (session['user_id'],)).fetchall()
        conn.close()
        return pagina('Dashboard', render_template_string(
            DASHBOARD_BODY, user_id=session['user_id'], comments=comments, token=csrf_token(),
            error='Comentario inválido: use hasta 300 caracteres de texto, sin símbolos especiales.')), 400

    user_id = session['user_id']
    conn = get_db_connection()
    # H1: consulta parametrizada
    conn.execute("INSERT INTO comments (user_id, comment) VALUES (?, ?)", (user_id, comment))
    conn.commit()
    conn.close()
    return redirect(url_for('dashboard'))


@app.route('/admin')
def admin():
    if 'user_id' not in session or session.get('role') != 'admin':
        log.warning("Acceso no autorizado a /admin desde %s", ip_cliente())
        return redirect(url_for('login'))

    return pagina('Admin Panel', '<h1 class="mt-5">Welcome to the admin panel!</h1>')


@app.route('/logout', methods=['POST'])
def logout():
    # H2: tambien protegido contra CSRF, y ya no es accesible por GET
    if csrf_valido():
        session.clear()
    return redirect(url_for('login'))


if __name__ == '__main__':
    # H4: nunca debug=True en una aplicacion expuesta
    app.run(debug=False, host='127.0.0.1', port=5000)
