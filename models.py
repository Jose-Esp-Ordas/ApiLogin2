from flask_sqlalchemy import SQLAlchemy
from flask import Flask
from flask_migrate import Migrate
from datetime import datetime
from werkzeug.security import generate_password_hash,check_password_hash
app = Flask(__name__)

db = SQLAlchemy()

class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.now())
    role = db.Column(db.String(10), default='user')  # roles validos 'admin', 'user'

    def set_password(self, rwa_password: str):
        self.password_hash = generate_password_hash(rwa_password)

    def check_password(self, rwa_password: str) -> bool:
        return check_password_hash(self.password_hash, rwa_password)    

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'created_at': self.created_at.isoformat() if hasattr(self, 'created_at') else None
        }
    
    def __repr__(self):
        return f'<User {self.username}>'