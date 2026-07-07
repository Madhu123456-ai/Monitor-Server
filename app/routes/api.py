from flask import Blueprint, jsonify, request
from flask_login import current_user, login_required

from app import db
from app.models import Client, Server
from app.monitor.collector import aggregate_summary, collect_server_snapshot
from app.monitor.logs import LOG_TYPES, collect_logs
from app.monitor.security import run_security_scan
from app.monitor.ssh_collector import SSHCollector

api_bp = Blueprint("api", __name__)


def _servers_for_user():
    if current_user.is_admin:
        return Server.query.all()
    client = Client.query.filter_by(user_id=current_user.id).first()
    if not client:
        return []
    return Server.query.filter_by(client_id=client.id).all()


def _get_server_or_403(server_id):
    servers = _servers_for_user()
    return next((s for s in servers if s.id == server_id), None)


@api_bp.route("/servers")
@login_required
def servers_list():
    servers = _servers_for_user()
    rows = []
    for s in servers:
        snap = collect_server_snapshot(s)
        m = snap.get("metrics", {})
        pi = snap.get("panel_info", {})
        rows.append(
            {
                "id": s.id,
                "name": s.name,
                "hostname": s.hostname,
                "ip_address": s.ip_address,
                "os_type": snap.get("os_type") or s.os_type,
                "control_panel": snap.get("control_panel") or s.control_panel,
                "os_version": pi.get("os_version", ""),
                "panel_version": pi.get("panel_version", ""),
                "use_local": s.use_local,
                "status": m.get("status", "unknown") if not snap.get("connection_error") else "critical",
                "uptime": m.get("uptime_human", "-"),
                "cpu": m.get("cpu_percent", 0),
                "ram": m.get("ram_percent", 0),
                "swap": m.get("swap_percent", 0),
                "error": snap.get("connection_error"),
                "client_name": s.client.name if current_user.is_admin and s.client else "",
            }
        )
    return jsonify({"servers": rows})


@api_bp.route("/dashboard")
@login_required
def dashboard_data():
    servers = _servers_for_user()
    snapshots = [collect_server_snapshot(s) for s in servers]
    summary = aggregate_summary(snapshots)
    top_cpu = sorted(
        [
            {
                "id": snap["server"]["id"],
                "name": snap["server"]["name"],
                "cpu": snap["metrics"].get("cpu_percent", 0),
                "ram": snap["metrics"].get("ram_percent", 0),
                "status": snap["metrics"].get("status", "unknown"),
            }
            for snap in snapshots
            if not snap.get("connection_error")
        ],
        key=lambda x: x["cpu"],
        reverse=True,
    )[:5]

    first = snapshots[0] if snapshots else None
    return jsonify(
        {
            "summary": summary,
            "top_cpu": top_cpu,
            "snapshots": snapshots,
            "top_processes": first["top_processes"][:5] if first else [],
            "io_stats": first["io_stats"] if first else [],
            "access_log": first["access_log"][:10] if first else [],
            "services": first["services"] if first else [],
            "security": first["security"] if first and current_user.is_admin else None,
            "sar_q": first["sar_q"] if first else {"entries": []},
            "is_admin": current_user.is_admin,
        }
    )


@api_bp.route("/servers/<int:server_id>")
@login_required
def server_data(server_id):
    server = _get_server_or_403(server_id)
    if not server:
        return jsonify({"error": "Not found"}), 404
    data = collect_server_snapshot(server)
    if not current_user.is_admin:
        data.pop("security", None)
    return jsonify(data)


@api_bp.route("/servers/<int:server_id>/logs")
@login_required
def server_logs(server_id):
    server = _get_server_or_403(server_id)
    if not server:
        return jsonify({"error": "Not found"}), 404

    log_type = request.args.get("type", "overall")
    if log_type not in LOG_TYPES:
        log_type = "overall"
    lines = min(int(request.args.get("lines", 50)), 200)
    return jsonify(collect_logs(server, log_type, lines))


@api_bp.route("/servers/<int:server_id>/services")
@login_required
def server_services(server_id):
    server = _get_server_or_403(server_id)
    if not server:
        return jsonify({"error": "Not found"}), 404
    snap = collect_server_snapshot(server)
    return jsonify(
        {
            "server": server.to_dict(),
            "panel_info": snap.get("panel_info", {}),
            "services": snap.get("services", []),
            "all_services": snap.get("all_services", []),
        }
    )


@api_bp.route("/servers/<int:server_id>/scan", methods=["POST"])
@login_required
def security_scan(server_id):
    if not current_user.is_admin:
        return jsonify({"error": "Admin only"}), 403
    server = _get_server_or_403(server_id)
    if not server:
        return jsonify({"error": "Not found"}), 404
    collector = SSHCollector.from_server(server)
    return jsonify(run_security_scan(collector))


@api_bp.route("/servers/<int:server_id>/test-connection", methods=["POST"])
@login_required
def test_connection(server_id):
    if not current_user.is_admin:
        return jsonify({"error": "Admin only"}), 403
    server = db.session.get(Server, server_id)
    if not server:
        return jsonify({"ok": False, "error": "Server not found"}), 404

    collector = SSHCollector.from_server(server)
    code, out, err = collector.run("echo connected && uname -a")
    if code == 0 and "connected" in out:
        from app.monitor.os_paths import detect_os, detect_panel

        os_type = server.os_type if server.os_type != "auto" else detect_os(collector)
        panel = server.control_panel if server.control_panel != "auto" else detect_panel(collector)
        return jsonify(
            {
                "ok": True,
                "message": "SSH connection successful",
                "output": out.strip(),
                "os_type": os_type,
                "control_panel": panel,
            }
        )
    return jsonify({"ok": False, "error": err or out or "Connection failed"})


@api_bp.route("/my-servers")
@login_required
def my_servers():
    return servers_list()
