import sqlite3
from werkzeug.security import generate_password_hash


def crear_base_de_datos():
    conn = sqlite3.connect('example.db')
    c = conn.cursor()

    c.execute('DROP TABLE IF EXISTS comments')
    c.execute('DROP TABLE IF EXISTS users')
    c.execute('''
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            role TEXT NOT NULL
        )
    ''')

    # CORRECCION (H3, H5): sin cuentas de prueba con contrasena trivial;
    # hash con sal (scrypt) en lugar de SHA-256 sin sal
    usuarios = [
        ('admin', generate_password_hash('C4mbiar-Esta-Clave!2026'), 'admin'),
        ('alumno', generate_password_hash('Otra-Clave-Segura#2026'), 'user'),
    ]
    c.executemany('INSERT INTO users (username, password, role) VALUES (?, ?, ?)', usuarios)

    c.execute('''
        CREATE TABLE comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            comment TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')
    conn.commit()
    conn.close()
    print("Base de datos inicializada con contraseñas hasheadas (scrypt) y sin cuentas de prueba triviales.")


if __name__ == "__main__":
    crear_base_de_datos()
