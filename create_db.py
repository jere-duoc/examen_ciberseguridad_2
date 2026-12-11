"""Crea la base de datos de la versión segura.

V-02: contraseñas con hash lento y sal (werkzeug: scrypt/PBKDF2) y SIN credenciales por defecto.
Las contraseñas iniciales se leen de variables de entorno (en Jenkins: Credentials).
Si no existen, se generan aleatorias y se muestran UNA vez para el laboratorio.
"""
import os
import secrets
import sqlite3

from werkzeug.security import generate_password_hash

DB_PATH = os.environ.get("DB_PATH", "example.db")


def init_db(path=DB_PATH, admin_password=None, user_password=None):
    admin_password = admin_password or os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(12)
    user_password = user_password or os.environ.get("USER_PASSWORD") or secrets.token_urlsafe(12)

    conn = sqlite3.connect(path)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('admin', 'user'))
        )""")
    c.execute("""
        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            comment TEXT NOT NULL CHECK (length(comment) <= 500),
            FOREIGN KEY (user_id) REFERENCES users (id)
        )""")
    c.executemany(
        "INSERT OR IGNORE INTO users (username, password, role) VALUES (?, ?, ?)",
        [("admin", generate_password_hash(admin_password), "admin"),
         ("user", generate_password_hash(user_password), "user")])
    conn.commit()
    conn.close()
    return admin_password, user_password


if __name__ == "__main__":
    a, u = init_db()
    print("Base de datos y tablas creadas con éxito.")
    if not os.environ.get("ADMIN_PASSWORD"):
        print("Clave inicial generada para 'admin' (solo laboratorio, cámbiela):", a)
    if not os.environ.get("USER_PASSWORD"):
        print("Clave inicial generada para 'user' (solo laboratorio, cámbiela):", u)
