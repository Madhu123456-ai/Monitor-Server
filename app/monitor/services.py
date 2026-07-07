from app.monitor.os_paths import get_panel_services, resolve_os_panel
from app.monitor.ssh_collector import SSHCollector

SERVICE_ALIASES = {
    "httpd": ["httpd", "apache2", "nginx"],
    "exim": ["exim", "exim4", "postfix"],
    "sshd": ["sshd", "ssh"],
    "mysql": ["mysqld", "mysql", "mariadb"],
    "crond": ["crond", "cron"],
    "cpanel": ["cpanel", "cpsrvd"],
    "directadmin": ["directadmin"],
    "psa": ["psa", "sw-cp-server"],
    "sw-cp-server": ["sw-cp-server", "sw-engine"],
    "nginx": ["nginx"],
    "dovecot": ["dovecot"],
    "named": ["named", "bind"],
}


def check_service_status(collector: SSHCollector, server=None, services: list = None) -> list:
    if services is None:
        if server:
            _, panel = resolve_os_panel(server, collector)
            services = get_panel_services(panel)
        else:
            services = ["httpd", "exim", "sshd"]

    results = []
    seen = set()
    for svc in services:
        result = _probe_service(collector, svc)
        key = result.get("service", svc)
        if key not in seen:
            seen.add(key)
            results.append(result)
    return results


def _probe_service(collector: SSHCollector, name: str) -> dict:
    names_to_try = SERVICE_ALIASES.get(name, [name])
    is_rhel = _is_rhel(collector)

    for svc_name in names_to_try:
        if is_rhel:
            cmd = (
                f"systemctl is-active {svc_name} 2>/dev/null || "
                f"/etc/init.d/{svc_name} status 2>/dev/null | head -1 || "
                f"service {svc_name} status 2>/dev/null | head -1"
            )
        else:
            cmd = (
                f"systemctl is-active {svc_name} 2>/dev/null || "
                f"service {svc_name} status 2>/dev/null | head -1"
            )

        code, out, _ = collector.run(cmd)
        state = out.strip().lower()
        if code == 0 and state in ("active", "running"):
            return {"name": name, "service": svc_name, "status": "running", "detail": state}
        if "running" in state or "active (running)" in state or "is running" in state:
            return {"name": name, "service": svc_name, "status": "running", "detail": state}

    for svc_name in names_to_try:
        code, out, _ = collector.run(
            f"pgrep -x {svc_name} >/dev/null 2>&1 && echo running || echo stopped"
        )
        if "running" in out:
            return {"name": name, "service": svc_name, "status": "running", "detail": "process found"}

    return {"name": name, "service": names_to_try[0], "status": "stopped", "detail": "not running"}


def _is_rhel(collector: SSHCollector) -> bool:
    _, out, _ = collector.run("test -f /etc/redhat-release && echo rhel")
    return "rhel" in out


def collect_all_services(collector: SSHCollector, server=None) -> list:
    if server:
        _, panel = resolve_os_panel(server, collector)
        targets = get_panel_services(panel)
    else:
        targets = ["httpd", "apache2", "nginx", "exim", "exim4", "sshd", "mysql", "mysqld", "crond", "cron"]
    return check_service_status(collector, server=server, services=targets)


def collect_panel_info(collector: SSHCollector, server) -> dict:
    os_type, panel = resolve_os_panel(server, collector)
    _, version_out, _ = collector.run("cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d= -f2 | tr -d '\"'")
    return {
        "os_type": os_type,
        "os_version": version_out.strip() or "Unknown",
        "control_panel": panel,
        "panel_version": _panel_version(collector, panel),
    }


def _panel_version(collector: SSHCollector, panel: str) -> str:
    cmds = {
        "cpanel": "/usr/local/cpanel/cpanel -V 2>/dev/null",
        "plesk": "plesk version 2>/dev/null | head -1",
        "directadmin": "/usr/local/directadmin/directadmin o 2>/dev/null | grep version | head -1",
    }
    cmd = cmds.get(panel)
    if not cmd:
        return "N/A"
    _, out, _ = collector.run(cmd)
    return out.strip()[:80] or "Installed"
