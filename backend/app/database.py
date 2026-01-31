
from sqlalchemy import create_engine, Column, Integer, String, DateTime, Boolean
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from datetime import datetime
import bcrypt
import jwt
from typing import Optional
import os
import pathlib

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./iac_scanner.db")

if DATABASE_URL.startswith("sqlite:///"):
    db_path = DATABASE_URL.replace("sqlite:///", "")
    if "/" in db_path:
        db_dir = pathlib.Path(db_path).parent
        db_dir.mkdir(parents=True, exist_ok=True)

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if "sqlite" in DATABASE_URL else {}
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

JWT_SECRET = os.getenv("JWT_SECRET", "your-secret-key-change-in-production")
JWT_ALGORITHM = "HS256"


class User(Base):
  
    __tablename__ = "users"
    
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    is_active = Column(Boolean, default=True)
    is_admin = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_login = Column(DateTime, nullable=True)
    
    def verify_password(self, password: str) -> bool:
        
        return bcrypt.checkpw(
            password.encode('utf-8'),
            self.hashed_password.encode('utf-8')
        )
    
    def generate_token(self) -> str:
        
        payload = {
            "user_id": self.id,
            "username": self.username,
            "is_admin": self.is_admin,
            "exp": datetime.utcnow().timestamp() + 86400
        }
        return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    
    @staticmethod
    def hash_password(password: str) -> str:
        
        return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    
    @staticmethod
    def verify_token(token: str) -> Optional[dict]:
       
        try:
            return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        except jwt.ExpiredSignatureError:
            return None
        except jwt.InvalidTokenError:
            return None


class ScanResult(Base):
    
    __tablename__ = "scan_results"
    
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, nullable=False)
    filename = Column(String, nullable=False)
    file_hash = Column(String, nullable=False)
    overall_risk_score = Column(Integer, default=0)
    findings_count = Column(Integer, default=0)
    secrets_count = Column(Integer, default=0)
    result_json = Column(String)
    created_at = Column(DateTime, default=datetime.utcnow)


def get_db():
    
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
  
    Base.metadata.create_all(bind=engine)
    print("Database initialized successfully")


def create_default_user():
    db = SessionLocal()
    try:
        user_count = db.query(User).count()
        if user_count == 0:
            admin = User(
                username="admin",
                email="admin@iacscanner.local",
                hashed_password=User.hash_password("admin123"),
                is_admin=True
            )
            db.add(admin)
            db.commit()
            print("Default admin user created: admin/admin123")
            print("Please change the default password after first login!")
    finally:
        db.close()
