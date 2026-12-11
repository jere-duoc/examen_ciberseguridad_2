"""
SecureDev - versión corregida (EFT OCY1102)

Controles aplicados (ver informe, secciones 4 y 5):
  V-01 SQL Injection        -> consultas parametrizadas siempre, sin rama insegura
  V-02 Hash débil           -> werkzeug generate/check_password_hash (scrypt/PBKDF2 con sal)
  V-03 CSRF                 -> Flask-WTF CSRFProtect + token en cada formulario + SameSite
  V-04 Debug / secretos     -> debug solo por variable de entorno, SECRET_KEY desde entorno
  V-05 Cabeceras / cookies  -> CSP, X-Frame-Options, nosniff, Referrer-Policy, SRI, flags de cookie
  V-06 Fuerza bruta         -> Flask-Limiter en /login + registro y métrica de intentos
  V-07 Dependencias         -> Pipfile actualizado (Flask 3.x), pip-audit en el pipeline
  V-08 XSS                  -> autoescape de Jinja + validación de entrada + CSP
"""
import logging
import os
import sqlite3
from functools import wraps

from flask import Flask, abort, redirect, render_template_string, request, session, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFError, CSRFProtect
from prometheus_client import Counter
from prometheus_flask_exporter import PrometheusMetrics
from werkzeug.security import check_password_hash

DB_PATH = os.environ.get("DB_PATH", "example.db")
MAX_USERNAME = 50
MAX_PASSWORD = 128
MAX_COMMENT = 500

app = Flask(__name__)

# --- V-04: secretos desde el entorno (en Jenkins: Credentials -> variable SECRET_KEY) ---
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or os.urandom(32)

# --- V-05 / V-03: cookie de sesión endurecida ---
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    # En producción (HTTPS) debe ser True. En el staging local sin TLS se deja configurable.
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=1800,  # 30 min
)

# --- V-03: protección CSRF global ---
csrf = CSRFProtect(app)

# --- V-06: limitación de intentos ---
limiter = Limiter(get_remote_address, app=app, storage_uri="memory://", default_limits=[])

# --- Monitoreo (igual que en la versión vulnerable, para comparar en Grafana) ---
metrics = PrometheusMetrics(app)
metrics.info("app_info", "Aplicación auditada SecureDev", version="2.0-segura")
LOGIN_ATTEMPTS = Counter("securedev_login_attempts_total", "Intentos de login", ["result"])
ADMIN_DENIED = Counter("securedev_admin_access_denied_total", "Accesos denegados a /admin")
BLOCKED_REQUESTS = Counter("securedev_blocked_requests_total", "Peticiones bloqueadas por controles", ["control"])

logging.basicConfig(
    filename="security_events.log", level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s")
security_log = logging.getLogger("security")


def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


# --- V-05: cabeceras de seguridad en todas las respuestas ---
@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' https://maxcdn.bootstrapcdn.com; "
        "script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    )
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    resp.headers["Cache-Control"] = "no-store"
    return resp


# --- Manejo de errores sin filtrar detalles internos ---
@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    BLOCKED_REQUESTS.labels(control="csrf").inc()
    security_log.warning("CSRF_BLOCKED path=%s ip=%s", request.path, request.remote_addr)
    return render_page("Error", '<div class="alert alert-danger">Solicitud inválida (token CSRF).</div>'), 400


@app.errorhandler(429)
def handle_rate_limit(e):
    BLOCKED_REQUESTS.labels(control="rate_limit").inc()
    security_log.warning("RATE_LIMIT path=%s ip=%s", request.path, request.remote_addr)
    return render_page("Demasiados intentos",
                       '<div class="alert alert-warning">Demasiados intentos. Espere un minuto.</div>'), 429


@app.errorhandler(400)
def handle_bad_request(e):
    BLOCKED_REQUESTS.labels(control="validation").inc()
    return render_page("Error", '<div class="alert alert-danger">Solicitud inválida.</div>'), 400


@app.errorhandler(404)
def handle_not_found(e):
    return render_page("No encontrado", "<p>Página no encontrada.</p>"), 404


@app.errorhandler(500)
def handle_server_error(e):
    security_log.error("SERVER_ERROR path=%s ip=%s", request.path, request.remote_addr)
    return render_page("Error", "<p>Error interno.</p>"), 500


# Plantilla base: el contenido de usuario nunca se inserta aquí, solo HTML fijo del servidor.
BASE = """<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
  <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet"
        integrity="sha384-Gn5384xqQ1aoWXA+058RXPxPg6fy4IWvTNh0E263XmFcJlSAwiGgFAW/dAiS6JXm" crossorigin="anonymous">
  <title>{{ title }}</title>
</head>
<body><div class="container"><h1 class="mt-5">{{ title }}</h1>{{ body|safe }}</div></body>
</html>"""


def render_page(title, body_html):
    # body_html es siempre HTML fijo definido en este archivo, nunca datos del usuario.
    return render_template_string(BASE, title=title, body=body_html)


LOGIN_FORM = """<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
  <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet"
        integrity="sha384-Gn5384xqQ1aoWXA+058RXPxPg6fy4IWvTNh0E263XmFcJlSAwiGgFAW/dAiS6JXm" crossorigin="anonymous">
  <title>Login</title>
</head>
<body>
  <div class="container">
    <h1 class="mt-5">Login</h1>
    {% if error %}<div class="alert alert-danger" role="alert">Credenciales inválidas</div>{% endif %}
    <form method="post" autocomplete="off">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <div class="form-group">
        <label for="username">Username</label>
        <input type="text" class="form-control" id="username" name="username" maxlength="50" required>
      </div>
      <div class="form-group">
        <label for="password">Password</label>
        <input type="password" class="form-control" id="password" name="password" maxlength="128" required>
      </div>
      <button type="submit" class="btn btn-primary">Login</button>
    </form>
  </div>
</body>
</html>"""

DASHBOARD = """<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
  <link href="https://maxcdn.bootstrapcdn.com/bootstrap/4.0.0/css/bootstrap.min.css" rel="stylesheet"
        integrity="sha384-Gn5384xqQ1aoWXA+058RXPxPg6fy4IWvTNh0E263XmFcJlSAwiGgFAW/dAiS6JXm" crossorigin="anonymous">
  <title>Dashboard</title>
</head>
<body>
  <div class="container">
    <h1 class="mt-5">Welcome, {{ username }}!</h1>
    <form action="{{ url_for('submit_comment') }}" method="post">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <div class="form-group">
        <label for="comment">Comment</label>
        <textarea class="form-control" id="comment" name="comment" rows="3" maxlength="500" required></textarea>
      </div>
      <button type="submit" class="btn btn-primary">Submit Comment</button>
    </form>
    <form action="{{ url_for('logout') }}" method="post" class="mt-2">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <button type="submit" class="btn btn-secondary">Logout</button>
    </form>
    <h2 class="mt-5">Your Comments</h2>
    <ul class="list-group">
      {% for comment in comments %}
        {# Autoescape de Jinja activo: el comentario se muestra como texto, nunca como HTML #}
        <li class="list-group-item">{{ comment['comment'] }}</li>
      {% endfor %}
    </ul>
  </div>
</body>
</html>"""


@app.route("/")
def index():
    return render_page("Welcome to the Example Application!",
                       '<p class="lead">This is the home page. Please <a href="/login">login</a>.</p>')


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])  # V-06
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # Validación de entrada: tipo y largo (lista blanca de tamaño)
        if not username or not password or len(username) > MAX_USERNAME or len(password) > MAX_PASSWORD:
            LOGIN_ATTEMPTS.labels(result="failure").inc()
            security_log.warning("LOGIN_INVALID_INPUT ip=%s", request.remote_addr)
            return render_template_string(LOGIN_FORM, error=True), 400

        # V-01: consulta parametrizada; el input nunca forma parte del texto SQL
        conn = get_db_connection()
        user = conn.execute(
            "SELECT id, username, password, role FROM users WHERE username = ?", (username,)
        ).fetchone()
        conn.close()

        # V-02: verificación con hash lento y con sal
        if user and check_password_hash(user["password"], password):
            session.clear()  # evita fijación de sesión
            session.permanent = True
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            LOGIN_ATTEMPTS.labels(result="success").inc()
            security_log.info("LOGIN_OK user=%s ip=%s", user["username"], request.remote_addr)
            return redirect(url_for("dashboard"))

        LOGIN_ATTEMPTS.labels(result="failure").inc()
        security_log.warning("LOGIN_FAIL user=%s ip=%s", username[:MAX_USERNAME], request.remote_addr)
        # Mensaje genérico: no revela si el usuario existe
        return render_template_string(LOGIN_FORM, error=True), 401

    return render_template_string(LOGIN_FORM, error=False)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    security_log.info("LOGOUT user_id=%s ip=%s", session.get("user_id"), request.remote_addr)
    session.clear()
    return redirect(url_for("index"))


@app.route("/dashboard")
@login_required
def dashboard():
    conn = get_db_connection()
    comments = conn.execute(
        "SELECT comment FROM comments WHERE user_id = ? ORDER BY id DESC", (session["user_id"],)
    ).fetchall()
    conn.close()
    return render_template_string(DASHBOARD, username=session.get("username"), comments=comments)


@app.route("/submit_comment", methods=["POST"])
@login_required
def submit_comment():
    comment = request.form.get("comment", "").strip()
    # V-08: validación de entrada (no vacío, largo máximo)
    if not comment or len(comment) > MAX_COMMENT:
        abort(400)
    conn = get_db_connection()
    conn.execute("INSERT INTO comments (user_id, comment) VALUES (?, ?)", (session["user_id"], comment))
    conn.commit()
    conn.close()
    return redirect(url_for("dashboard"))


@app.route("/admin")
def admin():
    # Control de acceso verificado en el servidor en cada petición
    if "user_id" not in session or session.get("role") != "admin":
        ADMIN_DENIED.inc()
        security_log.warning("ADMIN_DENIED user_id=%s ip=%s", session.get("user_id"), request.remote_addr)
        if "user_id" in session:
            abort(403)
        return redirect(url_for("login"))
    return render_page("Welcome to the admin panel!", "")


@app.route("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    # V-04: debug solo si se pide explícitamente (nunca en staging/producción)
    app.run(host="0.0.0.0", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1")  # nosec B104
