"""
Pruebas de seguridad automatizadas - Auditoría EFT (OCY1102)
Cada prueba ataca un hallazgo: si el ataque funciona, la prueba FALLA (vulnerable);
si la aplicación lo bloquea, PASA.
"""
import os
import re
import requests

BASE = os.environ.get("APP_URL", "http://127.0.0.1:5000")
USER, PASSWORD = "alumno", "Otra-Clave-Segura#2026"


def token_csrf(html):
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    return m.group(1) if m else ""


def login_valido():
    s = requests.Session()
    pagina = s.get(f"{BASE}/login", timeout=10).text
    datos = {"username": USER, "password": PASSWORD, "csrf_token": token_csrf(pagina)}
    s.post(f"{BASE}/login", data=datos, allow_redirects=False, timeout=10)
    return s


def test_login_funciona_con_credenciales_validas():
    """Control: un usuario legítimo debe poder entrar."""
    s = login_valido()
    assert "Welcome, user" in s.get(f"{BASE}/dashboard", timeout=10).text


def test_sqli_en_login_no_permite_saltar_la_clave():
    """H1 SQLi (OWASP A03): ' OR '1'='1 no debe autenticar."""
    s = requests.Session()
    pagina = s.get(f"{BASE}/login", timeout=10).text
    datos = {"username": "admin", "password": "' OR '1'='1", "csrf_token": token_csrf(pagina)}
    r = s.post(f"{BASE}/login", data=datos, allow_redirects=False, timeout=10)
    assert not (r.status_code == 302 and "dashboard" in r.headers.get("Location", ""))


def test_credenciales_por_defecto_no_funcionan():
    """H3: las credenciales de prueba admin/password no deben existir en la version corregida."""
    s = requests.Session()
    pagina = s.get(f"{BASE}/login", timeout=10).text
    datos = {"username": "admin", "password": "password", "csrf_token": token_csrf(pagina)}
    r = s.post(f"{BASE}/login", data=datos, allow_redirects=False, timeout=10)
    assert r.status_code != 302


def test_csrf_submit_comment_exige_token():
    """H2 CSRF (OWASP A01): una peticion sin token no debe insertar el comentario."""
    s = login_valido()
    marca = "CSRF_PWNED_12345"
    s.post(f"{BASE}/submit_comment", data={"comment": marca},
           headers={"Origin": "http://sitio-malicioso.example"}, timeout=10)
    assert marca not in s.get(f"{BASE}/dashboard", timeout=10).text


def test_cabeceras_de_seguridad_presentes():
    """H6 (OWASP A05): deben existir cabeceras basicas de proteccion."""
    h = requests.get(f"{BASE}/login", timeout=10).headers
    assert h.get("X-Content-Type-Options", "").lower() == "nosniff"
    assert "X-Frame-Options" in h
    assert "Content-Security-Policy" in h


def test_contenido_autenticado_no_se_cachea():
    """H9 (OWASP A05): el dashboard no debe quedar marcado como cacheable."""
    s = login_valido()
    h = s.get(f"{BASE}/dashboard", timeout=10).headers
    assert "no-store" in h.get("Cache-Control", "").lower()
