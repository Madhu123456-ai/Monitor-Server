import os

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import login_required
from werkzeug.utils import secure_filename

from app import db
from app.models import AUTH_CHOICES, OS_CHOICES, PANEL_CHOICES, Client, Server, User
from app.monitor.ssh_collector import save_pem_key
from app.routes.auth import admin_required
from config import Config

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


@admin_bp.route("/users")
@login_required
@admin_required
def users():
    all_users = User.query.order_by(User.created_at.desc()).all()
    return render_template("admin/users.html", users=all_users)


@admin_bp.route("/clients")
@login_required
@admin_required
def clients():
    all_clients = Client.query.all()
    return render_template("admin/clients.html", clients=all_clients)


@admin_bp.route("/clients/add", methods=["GET", "POST"])
@login_required
@admin_required
def add_client():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip()

        if User.query.filter_by(username=username).first():
            flash("Username already exists.", "danger")
        else:
            user = User(username=username, role="client")
            user.set_password(password or "changeme")
            db.session.add(user)
            db.session.flush()
            client = Client(user_id=user.id, name=name or username, email=email)
            db.session.add(client)
            db.session.commit()
            flash("Client created.", "success")
            return redirect(url_for("admin.clients"))

    return render_template("admin/add_client.html")


@admin_bp.route("/servers")
@login_required
@admin_required
def servers():
    all_servers = Server.query.all()
    return render_template("admin/servers.html", servers=all_servers)


@admin_bp.route("/servers/add", methods=["GET", "POST"])
@login_required
@admin_required
def add_server():
    clients = Client.query.all()
    if request.method == "POST":
        auth_type = request.form.get("ssh_auth_type", "key")
        server = Server(
            client_id=int(request.form["client_id"]),
            name=request.form.get("name", "").strip(),
            hostname=request.form.get("hostname", "").strip(),
            ip_address=request.form.get("ip_address", "").strip(),
            ssh_port=int(request.form.get("ssh_port") or 22),
            ssh_user=request.form.get("ssh_user", "root").strip(),
            ssh_auth_type=auth_type,
            ssh_password=request.form.get("ssh_password", "").strip() or None if auth_type == "password" else None,
            os_type=request.form.get("os_type", "auto"),
            control_panel=request.form.get("control_panel", "auto"),
            use_local=request.form.get("use_local") == "on",
        )
        db.session.add(server)
        db.session.flush()

        pem_file = request.files.get("pem_file")
        if auth_type == "key" and pem_file and pem_file.filename:
            filename = secure_filename(pem_file.filename)
            dest = os.path.join(
                Config.UPLOAD_FOLDER, f"server_{server.id}_{filename}"
            )
            server.ssh_key_path = save_pem_key(pem_file, dest)
        elif auth_type == "key":
            key_path = request.form.get("ssh_key_path", "").strip()
            if key_path:
                server.ssh_key_path = key_path

        db.session.commit()
        flash("Server added.", "success")
        return redirect(url_for("admin.servers"))

    return render_template(
        "admin/add_server.html",
        clients=clients,
        os_choices=OS_CHOICES,
        panel_choices=PANEL_CHOICES,
        auth_choices=AUTH_CHOICES,
    )


@admin_bp.route("/servers/<int:server_id>/edit", methods=["GET", "POST"])
@login_required
@admin_required
def edit_server(server_id):
    server = db.session.get(Server, server_id)
    if not server:
        flash("Server not found.", "danger")
        return redirect(url_for("admin.servers"))

    clients = Client.query.all()
    if request.method == "POST":
        auth_type = request.form.get("ssh_auth_type", "key")
        server.client_id = int(request.form["client_id"])
        server.name = request.form.get("name", "").strip()
        server.hostname = request.form.get("hostname", "").strip()
        server.ip_address = request.form.get("ip_address", "").strip()
        server.ssh_port = int(request.form.get("ssh_port") or 22)
        server.ssh_user = request.form.get("ssh_user", "root").strip()
        server.ssh_auth_type = auth_type
        server.os_type = request.form.get("os_type", "auto")
        server.control_panel = request.form.get("control_panel", "auto")
        server.use_local = request.form.get("use_local") == "on"

        if auth_type == "password":
            pwd = request.form.get("ssh_password", "").strip()
            if pwd:
                server.ssh_password = pwd
        else:
            server.ssh_password = None

        pem_file = request.files.get("pem_file")
        if auth_type == "key" and pem_file and pem_file.filename:
            filename = secure_filename(pem_file.filename)
            dest = os.path.join(Config.UPLOAD_FOLDER, f"server_{server.id}_{filename}")
            server.ssh_key_path = save_pem_key(pem_file, dest)
        elif auth_type == "key":
            key_path = request.form.get("ssh_key_path", "").strip()
            if key_path:
                server.ssh_key_path = key_path

        db.session.commit()
        flash("Server updated.", "success")
        return redirect(url_for("admin.servers"))

    return render_template(
        "admin/edit_server.html",
        server=server,
        clients=clients,
        os_choices=OS_CHOICES,
        panel_choices=PANEL_CHOICES,
        auth_choices=AUTH_CHOICES,
    )


@admin_bp.route("/settings")
@login_required
@admin_required
def settings():
    return render_template("admin/settings.html")
