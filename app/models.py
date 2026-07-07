from datetime import datetime, timezone

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from app import db

OS_CHOICES = ["auto", "ubuntu", "debian", "almalinux", "centos", "rocky", "cloudlinux", "rhel"]
PANEL_CHOICES = ["auto", "none", "cpanel", "directadmin", "plesk"]
AUTH_CHOICES = ["key", "password"]


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="client")
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    client_profile = db.relationship(
        "Client", back_populates="user", uselist=False, cascade="all, delete-orphan"
    )

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    @property
    def is_admin(self):
        return self.role == "admin"


class Client(db.Model):
    __tablename__ = "clients"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(120))
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    user = db.relationship("User", back_populates="client_profile")
    servers = db.relationship("Server", back_populates="client", cascade="all, delete-orphan")


class Server(db.Model):
    __tablename__ = "servers"

    id = db.Column(db.Integer, primary_key=True)
    client_id = db.Column(db.Integer, db.ForeignKey("clients.id"), nullable=False)
    name = db.Column(db.String(120), nullable=False)
    hostname = db.Column(db.String(255), nullable=False)
    ip_address = db.Column(db.String(45), nullable=False)
    ssh_port = db.Column(db.Integer, default=22)
    ssh_user = db.Column(db.String(80), default="root")
    ssh_auth_type = db.Column(db.String(20), default="key")
    ssh_key_path = db.Column(db.String(512))
    ssh_password = db.Column(db.String(256))
    os_type = db.Column(db.String(30), default="auto")
    control_panel = db.Column(db.String(30), default="auto")
    use_local = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    client = db.relationship("Client", back_populates="servers")

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "hostname": self.hostname,
            "ip_address": self.ip_address,
            "ssh_port": self.ssh_port,
            "ssh_user": self.ssh_user,
            "ssh_auth_type": self.ssh_auth_type or "key",
            "use_local": self.use_local,
            "os_type": self.os_type or "auto",
            "control_panel": self.control_panel or "auto",
            "client_name": self.client.name if self.client else "",
        }
