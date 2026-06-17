"""
Gestor de Contraseñas Corporativo
Autenticación: Microsoft 365 (Entra ID) via MSAL
Base de datos: SQLite via SQLAlchemy
Cifrado: AES-256 via cryptography.Fernet
"""

import os
import json
import uuid
import base64
import secrets
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Flask, render_template, redirect, url_for, session,
    request, jsonify, flash, abort
)
from flask_sqlalchemy import SQLAlchemy
from cryptography.fernet import Fernet, InvalidToken
import msal
from dotenv import load_dotenv

# ---------------------------------------------------------------------------
# Configuración
# ---------------------------------------------------------------------------
load_dotenv()

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32))

# Base de datos SQLite
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "passwords.db")
app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{DB_PATH}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)

db = SQLAlchemy(app)

# ---------------------------------------------------------------------------
# Cifrado AES (Fernet = AES-128-CBC con HMAC-SHA256, clave de 32 bytes)
# ---------------------------------------------------------------------------
def get_fernet() -> Fernet:
    raw_key = os.environ.get("SECRET_KEY", "")
    if not raw_key:
        raise RuntimeError("SECRET_KEY no está definida en las variables de entorno.")
    # Derivamos una clave Fernet de 32 bytes a partir del valor de SECRET_KEY
    key_bytes = raw_key.encode("utf-8")[:32].ljust(32, b"\x00")
    fernet_key = base64.urlsafe_b64encode(key_bytes)
    return Fernet(fernet_key)


def encrypt_password(plain: str) -> str:
    return get_fernet().encrypt(plain.encode("utf-8")).decode("utf-8")


def decrypt_password(token: str) -> str:
    try:
        return get_fernet().decrypt(token.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        return "[ERROR: clave incorrecta]"


# ---------------------------------------------------------------------------
# Modelos de base de datos
# ---------------------------------------------------------------------------
class Service(db.Model):
    __tablename__ = "services"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False, unique=True)
    description = db.Column(db.String(500), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    credentials = db.relationship("Credential", back_populates="service",
                                  cascade="all, delete-orphan")


class Credential(db.Model):
    __tablename__ = "credentials"
    id = db.Column(db.Integer, primary_key=True)
    service_id = db.Column(db.Integer, db.ForeignKey("services.id"), nullable=False)
    username = db.Column(db.String(255), nullable=False)
    password_enc = db.Column(db.Text, nullable=False)   # cifrado AES
    notes = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    service = db.relationship("Service", back_populates="credentials")


# ---------------------------------------------------------------------------
# Configuración MSAL / Microsoft Entra ID
# ---------------------------------------------------------------------------
TENANT_ID = os.environ.get("AZURE_TENANT_ID", "")
CLIENT_ID = os.environ.get("AZURE_CLIENT_ID", "")
CLIENT_SECRET = os.environ.get("AZURE_CLIENT_SECRET", "")
REDIRECT_PATH = "/auth/callback"
AUTHORITY = f"https://login.microsoftonline.com/{TENANT_ID}"
SCOPES = ["User.Read"]

ADMIN_IDS_RAW = os.environ.get("ADMIN_IDS", "")
ADMIN_IDS = {oid.strip() for oid in ADMIN_IDS_RAW.split(",") if oid.strip()}


def _build_msal_app(cache=None):
    return msal.ConfidentialClientApplication(
        CLIENT_ID,
        authority=AUTHORITY,
        client_credential=CLIENT_SECRET,
        token_cache=cache,
    )


def _build_auth_url(state=None):
    app_instance = _build_msal_app()
    redirect_uri = os.environ.get("REDIRECT_URI", "http://localhost:5000" + REDIRECT_PATH)
    return app_instance.get_authorization_request_url(
        SCOPES,
        state=state or str(uuid.uuid4()),
        redirect_uri=redirect_uri,
    )


# ---------------------------------------------------------------------------
# Decoradores de autenticación y autorización
# ---------------------------------------------------------------------------
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        if not session.get("is_admin"):
            abort(403)
        return f(*args, **kwargs)
    return decorated


# ---------------------------------------------------------------------------
# Rutas de autenticación
# ---------------------------------------------------------------------------
@app.route("/login")
def login():
    if "user" in session:
        return redirect(url_for("index"))
    # Verificar que las variables de Azure están configuradas
    if not TENANT_ID or not CLIENT_ID or not CLIENT_SECRET:
        return render_template("setup_required.html"), 503
    state = str(uuid.uuid4())
    session["oauth_state"] = state
    try:
        auth_url = _build_auth_url(state=state)
    except Exception as e:
        return render_template("error.html",
                               error="Error de configuración de Azure AD",
                               description=str(e)), 500
    return render_template("login.html", auth_url=auth_url)


@app.route(REDIRECT_PATH)
def auth_callback():
    # Verificar state CSRF
    if request.args.get("state") != session.get("oauth_state"):
        return "Estado inválido (posible ataque CSRF).", 400

    if "error" in request.args:
        error = request.args.get("error")
        description = request.args.get("error_description", "")
        return render_template("error.html", error=error, description=description), 400

    code = request.args.get("code")
    if not code:
        return "Código de autorización no recibido.", 400

    redirect_uri = os.environ.get("REDIRECT_URI", "http://localhost:5000" + REDIRECT_PATH)
    result = _build_msal_app().acquire_token_by_authorization_code(
        code,
        scopes=SCOPES,
        redirect_uri=redirect_uri,
    )

    if "error" in result:
        return render_template("error.html",
                               error=result.get("error"),
                               description=result.get("error_description", "")), 400

    id_token_claims = result.get("id_token_claims", {})
    oid = id_token_claims.get("oid", "")
    name = id_token_claims.get("name", id_token_claims.get("preferred_username", "Usuario"))
    email = id_token_claims.get("preferred_username", "")

    session.permanent = True
    session["user"] = {"oid": oid, "name": name, "email": email}
    session["is_admin"] = oid in ADMIN_IDS

    return redirect(url_for("index"))


@app.route("/logout")
def logout():
    session.clear()
    logout_url = (
        f"https://login.microsoftonline.com/{TENANT_ID}/oauth2/v2.0/logout"
        f"?post_logout_redirect_uri={url_for('login', _external=True)}"
    )
    return redirect(logout_url)


# ---------------------------------------------------------------------------
# Rutas principales
# ---------------------------------------------------------------------------
@app.route("/")
@login_required
def index():
    services = Service.query.order_by(Service.name).all()
    return render_template("index.html",
                           services=services,
                           user=session["user"],
                           is_admin=session.get("is_admin", False))


# ---------------------------------------------------------------------------
# API: Servicios (solo admin)
# ---------------------------------------------------------------------------
@app.route("/api/services", methods=["POST"])
@admin_required
def api_create_service():
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    description = (data.get("description") or "").strip()
    if not name:
        return jsonify({"error": "El nombre del servicio es obligatorio."}), 400
    if Service.query.filter_by(name=name).first():
        return jsonify({"error": "Ya existe un servicio con ese nombre."}), 409
    svc = Service(name=name, description=description)
    db.session.add(svc)
    db.session.commit()
    return jsonify({"id": svc.id, "name": svc.name, "description": svc.description}), 201


@app.route("/api/services/<int:service_id>", methods=["PUT"])
@admin_required
def api_update_service(service_id):
    svc = Service.query.get_or_404(service_id)
    data = request.get_json(force=True)
    name = (data.get("name") or "").strip()
    description = (data.get("description") or "").strip()
    if not name:
        return jsonify({"error": "El nombre del servicio es obligatorio."}), 400
    existing = Service.query.filter_by(name=name).first()
    if existing and existing.id != service_id:
        return jsonify({"error": "Ya existe un servicio con ese nombre."}), 409
    svc.name = name
    svc.description = description
    db.session.commit()
    return jsonify({"id": svc.id, "name": svc.name, "description": svc.description})


@app.route("/api/services/<int:service_id>", methods=["DELETE"])
@admin_required
def api_delete_service(service_id):
    svc = Service.query.get_or_404(service_id)
    db.session.delete(svc)
    db.session.commit()
    return jsonify({"ok": True})


@app.route("/api/services/<int:service_id>", methods=["GET"])
@login_required
def api_get_service(service_id):
    svc = Service.query.get_or_404(service_id)
    creds = []
    for c in svc.credentials:
        creds.append({
            "id": c.id,
            "username": c.username,
            "notes": c.notes or "",
        })
    return jsonify({
        "id": svc.id,
        "name": svc.name,
        "description": svc.description or "",
        "credentials": creds,
    })


# ---------------------------------------------------------------------------
# API: Credenciales (solo admin para crear/editar/borrar)
# ---------------------------------------------------------------------------
@app.route("/api/credentials", methods=["POST"])
@admin_required
def api_create_credential():
    data = request.get_json(force=True)
    service_id = data.get("service_id")
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    notes = (data.get("notes") or "").strip()

    if not service_id or not username or not password:
        return jsonify({"error": "service_id, username y password son obligatorios."}), 400

    svc = Service.query.get_or_404(service_id)
    cred = Credential(
        service_id=svc.id,
        username=username,
        password_enc=encrypt_password(password),
        notes=notes,
    )
    db.session.add(cred)
    db.session.commit()
    return jsonify({"id": cred.id, "username": cred.username}), 201


@app.route("/api/credentials/<int:cred_id>", methods=["PUT"])
@admin_required
def api_update_credential(cred_id):
    cred = Credential.query.get_or_404(cred_id)
    data = request.get_json(force=True)
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    notes = (data.get("notes") or "").strip()

    if not username:
        return jsonify({"error": "El username es obligatorio."}), 400

    cred.username = username
    if password:
        cred.password_enc = encrypt_password(password)
    cred.notes = notes
    cred.updated_at = datetime.utcnow()
    db.session.commit()
    return jsonify({"id": cred.id, "username": cred.username})


@app.route("/api/credentials/<int:cred_id>", methods=["DELETE"])
@admin_required
def api_delete_credential(cred_id):
    cred = Credential.query.get_or_404(cred_id)
    db.session.delete(cred)
    db.session.commit()
    return jsonify({"ok": True})


@app.route("/api/credentials/<int:cred_id>/reveal", methods=["GET"])
@login_required
def api_reveal_password(cred_id):
    cred = Credential.query.get_or_404(cred_id)
    plain = decrypt_password(cred.password_enc)
    return jsonify({"password": plain})


# ---------------------------------------------------------------------------
# Manejo de errores
# ---------------------------------------------------------------------------
@app.errorhandler(403)
def forbidden(e):
    return render_template("error.html",
                           error="Acceso denegado",
                           description="No tienes permisos para realizar esta acción."), 403


@app.errorhandler(404)
def not_found(e):
    return render_template("error.html",
                           error="Página no encontrada",
                           description="El recurso solicitado no existe."), 404


# ---------------------------------------------------------------------------
# Inicialización de la base de datos y arranque
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="0.0.0.0", port=port, debug=debug)
