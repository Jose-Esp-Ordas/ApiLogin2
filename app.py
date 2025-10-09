import os
from datetime import timedelta , datetime
from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_jwt_extended import( JWTManager, create_access_token, create_refresh_token, get_jwt, get_jwt_identity , jwt_required, get_jwt, verify_jwt_in_request)
from models import User, db
from dotenv import load_dotenv
from email_validator import validate_email, EmailNotValidError
from functools import wraps

load_dotenv()
app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///app.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

acces_minutes = int(os.getenv('ACCESS_TOKEN_EXPIRES_MINUTES', 15))
refresh_days = int(os.getenv('REFRESH_TOKEN_EXPIRES_DAYS', 30))
app.config['JWT_SECRET_KEY'] = os.getenv('JWT_SECRET_KEY', 'your_jwt_secret_key')
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(minutes=acces_minutes)
app.config['JWT_REFRESH_TOKEN_EXPIRES'] = timedelta(days=refresh_days)
jwt = JWTManager(app)
jwt.init_app(app)

db.init_app(app)
migrate = Migrate(app, db)
with app.app_context():
    db.create_all()

#Validaciones
def _normalize_email(email: str) -> str:
    try:
        valid = validate_email(email, check_deliverability=False)
        return valid.normalized
    except EmailNotValidError as e:
        return ValueError(str(e))
    
def _required_json(keys):
    data = request.get_json()
    missing = [key for key in keys if key not in data or data[key] in [None, '']]
    if missing:
        return jsonify({"error": f"Campos faltantes{', '.join(missing)}"}), 400
    return data,None
@app.post('/auth/register')
def register():
    # verificar que la petición esté completa
    data, error = _required_json(['username', 'email', 'password', 'role'])
    if error:
        return error
    
    # validar email
    try:
        email = _normalize_email(data['email'])
    except ValueError as e:
        return jsonify({"error": f'Email inválido {str(e)}'}), 400

    # validar rol
    role = data['role']
    if role not in ['admin', 'user']:
        return jsonify({"error": "Rol inválido, debe ser 'admin' o 'user'"}), 400
    
    # validar contraseña
    password = data['password']
    if len(password) < 6:
        return jsonify({"error": "La contraseña debe tener al menos 6 caracteres"}), 400
    
    # verificar que el email no exista
    if User.query.filter_by(email=email).first():
        return jsonify({"error": "El email ya está registrado"}), 400

    # verificar que el usuario no exista
    if User.query.filter_by(username=data['username']).first():
        return jsonify({"error": "El nombre de usuario ya está registrado"}), 400

    user = User(username=data['username'], email=email, role=role)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()

    access_token = create_access_token(identity=user.id, additional_claims={"email": user.email, "role": user.role})
    refresh_token = create_refresh_token(identity=user.id)
    
    if not access_token or not refresh_token:
        return jsonify({"error": "No se pudo generar el token"}), 500
    
    return jsonify({
        "message": "Usuario registrado exitosamente",
        "user": user.to_dict(),
        "access_token": access_token,
        "refresh_token": refresh_token
    }), 201


@app.post('/auth/login')
def login():
    data, error = _required_json(['email', 'password'])
    if error:
        return error
    
    # validar email
    try:
        email = _normalize_email(data['email'])
    except ValueError as e:
        return jsonify({"error": f'Email inválido {str(e)}'}), 400
    

    user = User.query.filter_by(email=email).first()
    if not user or not user.check_password(data['password']):
        return jsonify({"error": "Credenciales inválidas"}), 401

    access_token = create_access_token(identity=user.id, additional_claims={"email": user.email, "role": user.role})
    refresh_token = create_refresh_token(identity=user.id)

    if not access_token or not refresh_token:
        return jsonify({"error": "No se pudo generar el token"}), 500
    
    return jsonify({
        "message": "Inicio de sesión exitoso",
        "user": user.to_dict(),
        "access_token": access_token,
        "refresh_token": refresh_token
    }), 200

@app.get("/refresh")
@jwt_required(refresh=True)
def refresh():
    user_id = get_jwt_identity()
    user = User.query.get(user_id)
    if not user:
        return jsonify({"error": "Usuario no encontrado"}), 404

    access_token = create_access_token(identity=user.id, additional_claims={"email": user.email, "role": user.role})
    if not access_token:
        return jsonify({"error": "No se pudo generar el token"}), 500

    return jsonify({
        "access_token": access_token
    }), 200

def procesar_admin():
    def wrapper(fn):
        @wraps(fn)
        @jwt_required()
        def decorator(*args, **kwargs):
            verify_jwt_in_request(optional=True)
            claims = get_jwt()
            if not claims:
                return jsonify({"error": "Token no proporcionado o inválido"}), 401
            user_id = claims["id"]
            user = User.query.get(user_id)
            if not user:
                return jsonify({"error": "Usuario no encontrado"}), 404

            if user.role != 'admin':
                return jsonify({"error": "Acceso denegado, se requiere rol de admin"}), 403

            return fn(*args, **kwargs)
        return decorator
    return wrapper


""" @app.route("/protected", methods=["GET"])
@procesar_admin()
def protected():
    return jsonify(foo="bar") """


@app.get('/profile')
@jwt_required()
def profile():
    claims = get_jwt_identity()
    user_id = claims["id"]
    user = User.query.get(user_id)
    if not user:
        return jsonify({"error": "Usuario no encontrado"}), 404
    return jsonify({"user": user.to_dict()}), 200


@app.get('/admin/stats')
@procesar_admin()
@jwt_required()
def admin_stats():
    user_count = db.session.query(User).filter_by(role='user').count()
    return jsonify({"stats": f"Total de usuarios en la plataforma: {user_count}"}), 200


@app.get('/health')
def regresar_health():
    return jsonify({"status_sistema": "activo", "Fecha y hora": datetime.now()}), 200


if __name__ == '__main__':
    app.run(debug=True)
