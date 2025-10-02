import os
from datetime import timedelta , datetime
from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_jwt_extended import( JWTManager, create_access_token, create_refresh_token , jwt_required, get_jwt_identity)
from models import User, db
from dotenv import load_dotenv
from email_validator import validate_email, EmailNotValidError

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
    data,error = _required_json(['username', 'email', 'password'])
    if error:
        return error
    
    try:
        email = _normalize_email(data['email'])
    except ValueError as e:
        return jsonify({"error": f'Email invalido{str(e)}'}), 400

    password = data['password']
    if len(password) < 6:
        return jsonify({"error": "La contraseña debe tener al menos 6 caracteres"}), 400
    
    if User.query.filter_by(email=email).first():
        return jsonify({"error": "El email ya está registrado"}), 400
    
    user = User(username=data['username'], email=email)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()

    access_token = create_access_token(identity=user.id, additional_claims={"email":user.email})
    refresh_token = create_refresh_token(identity=user.id)
    
    return jsonify({
        "message": "Usuario registrado exitosamente",
        "user": user.to_dict(),
        "access_token": access_token,
        "refresh_token": refresh_token
    }), 201



if __name__ == '__main__':
    app.run(debug=True)