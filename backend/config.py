import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent

load_dotenv(PROJECT_ROOT / '.env')


class Config:
    SECRET_KEY = os.getenv('SECRET_KEY', 'cybertrace-dev-secret-key-change-in-prod')
    JWT_SECRET_KEY = os.getenv('JWT_SECRET_KEY', 'cybertrace-jwt-secret-change-in-prod')
    JWT_EXPIRATION_HOURS = 12

    DB_PATH = BASE_DIR / 'cybertrace.db'
    SQLALCHEMY_DATABASE_URI = os.getenv('DATABASE_URL', f'sqlite:///{DB_PATH}')
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    UPLOAD_FOLDER = BASE_DIR / 'uploads'
    REPORTS_FOLDER = PROJECT_ROOT / 'reports'
    DATASETS_FOLDER = PROJECT_ROOT / 'datasets'

    MAX_UPLOAD_MB = int(os.getenv('MAX_UPLOAD_MB', '10'))
    MAX_CONTENT_LENGTH = MAX_UPLOAD_MB * 1024 * 1024
    ALLOWED_EXTENSIONS = {'log', 'csv', 'json', 'txt'}

    CORS_ORIGINS = [
        origin.strip()
        for origin in os.getenv(
            'CORS_ORIGINS',
            'http://localhost:5173,http://127.0.0.1:5173',
        ).split(',')
        if origin.strip()
    ]

    OPENAI_API_KEY = os.getenv('OPENAI_API_KEY', '').strip()
    OPENAI_MODEL = os.getenv('OPENAI_MODEL', 'gpt-4o-mini').strip()
