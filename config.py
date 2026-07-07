import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "change-me-in-production")
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", f"sqlite:///{os.path.join(BASE_DIR, 'monitor.db')}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    HOST = os.environ.get("HOST", "0.0.0.0")
    PORT = int(os.environ.get("PORT", 3000))

    # Default paths (override via env for your distro)
    ACCESS_LOG_PATH = os.environ.get(
        "ACCESS_LOG_PATH", "/var/log/apache2/access.log"
    )
    APACHE_LOG_PATH = os.environ.get(
        "APACHE_LOG_PATH", "/var/log/apache2/access.log"
    )
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads", "keys")
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024
