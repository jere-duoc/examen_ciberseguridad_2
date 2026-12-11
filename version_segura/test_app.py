import re

import pytest

import create_db
import app as app_module
from app import app, limiter


@pytest.fixture
def client(tmp_path, monkeypatch):
    db = tmp_path / "test.db"
    create_db.init_db(str(db), admin_password="Adm1n-Segura!", user_password="Us3r-Segura!")
    monkeypatch.setattr(app_module, "DB_PATH", str(db))
    app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    limiter.reset()
    yield app.test_client()
    app.config["WTF_CSRF_ENABLED"] = True


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.get_json()["status"] == "ok"


def test_security_headers(client):
    r = client.get("/")
    for h in ["Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"]:
        assert h in r.headers


def test_login_ok_y_logout(client):
    r = client.post("/login", data={"username": "admin", "password": "Adm1n-Segura!"})
    assert r.status_code == 302 and r.location.endswith("/dashboard")
    assert client.get("/admin").status_code == 200


def test_login_credenciales_invalidas(client):
    r = client.post("/login", data={"username": "admin", "password": "password"})
    assert r.status_code == 401  # la clave por defecto ya no existe


def test_login_entrada_demasiado_larga(client):
    r = client.post("/login", data={"username": "a" * 51, "password": "x"})
    assert r.status_code == 400


def test_password_guardada_con_hash_lento(tmp_path):
    db = tmp_path / "h.db"
    create_db.init_db(str(db), "Adm1n-Segura!", "Us3r-Segura!")
    import sqlite3
    h = sqlite3.connect(db).execute("SELECT password FROM users WHERE username='admin'").fetchone()[0]
    assert h.startswith(("scrypt:", "pbkdf2:"))


def test_rate_limit_login(client):
    for _ in range(5):
        client.post("/login", data={"username": "admin", "password": "mala"})
    r = client.post("/login", data={"username": "admin", "password": "mala"})
    assert r.status_code == 429


def test_usuario_normal_no_entra_a_admin(client):
    client.post("/login", data={"username": "user", "password": "Us3r-Segura!"})
    assert client.get("/admin").status_code == 403


def test_comentario_se_escapa(client):
    client.post("/login", data={"username": "user", "password": "Us3r-Segura!"})
    client.post("/submit_comment", data={"comment": "<b>hola</b>"})
    r = client.get("/dashboard")
    assert b"&lt;b&gt;hola&lt;/b&gt;" in r.data


def test_comentario_vacio_rechazado(client):
    client.post("/login", data={"username": "user", "password": "Us3r-Segura!"})
    assert client.post("/submit_comment", data={"comment": "   "}).status_code == 400


def test_csrf_activo_rechaza_post_sin_token(client):
    app.config["WTF_CSRF_ENABLED"] = True
    r = client.post("/login", data={"username": "admin", "password": "x"})
    assert r.status_code == 400


def test_formulario_incluye_token_csrf(client):
    app.config["WTF_CSRF_ENABLED"] = True
    r = client.get("/login")
    assert re.search(rb'name="csrf_token" value="[^"]+"', r.data)
