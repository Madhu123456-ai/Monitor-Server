from flask import Blueprint, render_template
from flask_login import current_user, login_required

from app.models import Client, Server
from app.routes.auth import admin_required

dashboard_bp = Blueprint("dashboard", __name__)


def _servers_for_user():
    if current_user.is_admin:
        return Server.query.all()
    client = Client.query.filter_by(user_id=current_user.id).first()
    if not client:
        return []
    return Server.query.filter_by(client_id=client.id).all()


@dashboard_bp.route("/dashboard")
@login_required
def home():
    servers = _servers_for_user()
    return render_template(
        "dashboard.html",
        servers=servers,
        is_admin=current_user.is_admin,
    )


@dashboard_bp.route("/servers")
@login_required
def servers():
    servers = _servers_for_user()
    return render_template("servers.html", servers=servers, is_admin=current_user.is_admin)


@dashboard_bp.route("/servers/<int:server_id>")
@login_required
def server_detail(server_id):
    servers = _servers_for_user()
    server = next((s for s in servers if s.id == server_id), None)
    if not server:
        return render_template("404.html"), 404
    return render_template(
        "server_detail.html", server=server, is_admin=current_user.is_admin
    )


@dashboard_bp.route("/logs")
@login_required
def logs():
    servers = _servers_for_user()
    return render_template("logs.html", servers=servers, is_admin=current_user.is_admin)


@dashboard_bp.route("/performance")
@login_required
@admin_required
def performance():
    servers = _servers_for_user()
    return render_template("performance.html", servers=servers, is_admin=current_user.is_admin)


@dashboard_bp.route("/security")
@login_required
@admin_required
def security():
    servers = _servers_for_user()
    return render_template("security.html", servers=servers, is_admin=current_user.is_admin)


@dashboard_bp.route("/services")
@login_required
def services_page():
    servers = _servers_for_user()
    return render_template("services.html", servers=servers, is_admin=current_user.is_admin)
