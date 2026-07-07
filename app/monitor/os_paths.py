"""OS and control-panel aware log/service path resolution."""

OS_TYPES = ["ubuntu", "debian", "almalinux", "centos", "rocky", "cloudlinux", "rhel", "auto"]
PANEL_TYPES = ["none", "cpanel", "directadmin", "plesk", "auto"]

# Maps detected id -> normalized os_type
OS_ALIASES = {
    "ubuntu": "ubuntu",
    "debian": "debian",
    "almalinux": "almalinux",
    "centos": "centos",
    "rocky": "rocky",
    "cloudlinux": "cloudlinux",
    "rhel": "rhel",
    "red hat": "rhel",
}


def detect_os(collector) -> str:
    code, out, _ = collector.run(
        "cat /etc/os-release 2>/dev/null | grep -iE '^ID=|^ID_LIKE='"
    )
    if code != 0:
        return "centos"
    text = out.lower()
    for key, val in OS_ALIASES.items():
        if key in text:
            return val
    if "fedora" in text:
        return "centos"
    return "centos"


def detect_panel(collector) -> str:
    checks = [
        ("cpanel", "test -d /usr/local/cpanel && echo cpanel"),
        ("plesk", "test -d /usr/local/psa && echo plesk"),
        ("directadmin", "test -d /usr/local/directadmin && echo directadmin"),
    ]
    for panel, cmd in checks:
        code, out, _ = collector.run(cmd)
        if code == 0 and panel in out.lower():
            return panel
    return "none"


def resolve_os_panel(server, collector) -> tuple[str, str]:
    os_type = server.os_type if server.os_type and server.os_type != "auto" else detect_os(collector)
    panel = (
        server.control_panel
        if server.control_panel and server.control_panel != "auto"
        else detect_panel(collector)
    )
    return os_type, panel


def get_log_paths(os_type: str, panel: str) -> dict:
    """Return candidate log file paths keyed by log category."""
    is_rhel = os_type in ("almalinux", "centos", "rocky", "cloudlinux", "rhel")
    paths = {
        "messages": ["/var/log/messages", "/var/log/syslog"],
        "error_system": ["/var/log/messages", "/var/log/syslog"],
        "secure": ["/var/log/secure", "/var/log/auth.log"],
        "apache_access": [],
        "apache_error": [],
        "access": [],
        "cpanel": [],
        "plesk": [],
        "directadmin": [],
        "exim": ["/var/log/exim/mainlog", "/var/log/exim4/mainlog"],
    }

    if is_rhel:
        paths["apache_access"] = [
            "/var/log/httpd/access_log",
            "/usr/local/apache/logs/access_log",
            "/var/log/apache2/access.log",
        ]
        paths["apache_error"] = [
            "/var/log/httpd/error_log",
            "/usr/local/apache/logs/error_log",
            "/var/log/apache2/error.log",
        ]
        paths["access"] = paths["apache_access"] + ["/var/log/nginx/access.log"]
    else:
        paths["apache_access"] = [
            "/var/log/apache2/access.log",
            "/var/log/httpd/access_log",
            "/usr/local/apache/logs/access_log",
        ]
        paths["apache_error"] = [
            "/var/log/apache2/error.log",
            "/var/log/httpd/error_log",
            "/usr/local/apache/logs/error_log",
        ]
        paths["access"] = paths["apache_access"] + ["/var/log/nginx/access.log"]

    if panel == "cpanel":
        paths["cpanel"] = [
            "/usr/local/cpanel/logs/error_log",
            "/usr/local/cpanel/logs/access_log",
            "/usr/local/cpanel/logs/cpanel.error.log",
            "/var/cpanel/logs/login_log",
        ]
        paths["apache_access"] = [
            "/usr/local/apache/logs/access_log",
            "/var/log/httpd/access_log",
        ] + paths["apache_access"]
        paths["apache_error"] = [
            "/usr/local/apache/logs/error_log",
            "/var/log/httpd/error_log",
        ] + paths["apache_error"]

    elif panel == "directadmin":
        paths["directadmin"] = [
            "/var/log/directadmin/error.log",
            "/var/log/directadmin/system.log",
            "/var/log/directadmin/login.log",
        ]

    elif panel == "plesk":
        paths["plesk"] = [
            "/var/log/plesk/panel.log",
            "/var/log/plesk/httpd_access_log",
            "/var/log/plesk/httpd_error_log",
            "/var/log/sw-cp-server/error_log",
        ]
        paths["apache_access"] = [
            "/var/log/httpd/access_log",
            "/var/log/apache2/access.log",
        ]
        paths["apache_error"] = [
            "/var/log/httpd/error_log",
            "/var/log/apache2/error.log",
        ]

    return paths


def get_panel_services(panel: str) -> list[str]:
    base = ["httpd", "exim", "sshd", "mysql", "crond"]
    if panel == "cpanel":
        return ["cpanel", "cpsrvd", "httpd", "exim", "dovecot", "named", "mysqld", "crond", "sshd"]
    if panel == "directadmin":
        return ["directadmin", "httpd", "exim", "dovecot", "named", "mysqld", "crond", "sshd"]
    if panel == "plesk":
        return ["psa", "sw-cp-server", "nginx", "httpd", "postfix", "dovecot", "sshd", "mysqld"]
    return base
