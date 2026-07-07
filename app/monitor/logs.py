import re

from app.monitor.os_paths import get_log_paths, resolve_os_panel
from app.monitor.ssh_collector import SSHCollector


LOG_TYPES = ["overall", "error", "apache", "cpanel", "directadmin", "plesk", "access", "messages"]


def _first_existing(collector: SSHCollector, candidates: list[str]) -> str | None:
    for path in candidates:
        code, out, _ = collector.run(f"test -r {path} && echo ok")
        if code == 0 and "ok" in out:
            return path
    return None


def _tail_log(collector: SSHCollector, path: str, lines: int = 50) -> list[dict]:
    code, out, err = collector.run(f"tail -n {lines} {path} 2>/dev/null")
    if code != 0 or not out.strip():
        return [{"raw": err or f"Cannot read {path}", "level": "error"}]

    entries = []
    combined = re.compile(
        r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) \S+" '
        r'(?P<status>\d+)'
    )
    for line in out.strip().splitlines():
        m = combined.search(line)
        if m:
            entries.append({**m.groupdict(), "raw": line})
        else:
            level = "error" if any(x in line.lower() for x in ("error", "fail", "crit", "alert")) else "info"
            entries.append({"raw": line, "level": level})
    return list(reversed(entries))


def collect_logs(server, log_type: str = "overall", lines: int = 50) -> dict:
    collector = SSHCollector.from_server(server)
    os_type, panel = resolve_os_panel(server, collector)
    paths = get_log_paths(os_type, panel)

    result = {
        "log_type": log_type,
        "os_type": os_type,
        "control_panel": panel,
        "entries": [],
        "sources": [],
    }

    if log_type == "overall":
        chunks = []
        for key in ("messages", "apache_error"):
            path = _first_existing(collector, paths.get(key, []))
            if path:
                chunks.extend(_tail_log(collector, path, lines // 2))
                result["sources"].append(path)
        if panel == "cpanel":
            path = _first_existing(collector, paths.get("cpanel", []))
            if path:
                chunks.extend(_tail_log(collector, path, 10))
                result["sources"].append(path)
        result["entries"] = chunks[:lines]
        return result

    type_map = {
        "error": paths.get("apache_error", []) + paths.get("error_system", []),
        "apache": paths.get("apache_error", []) + paths.get("apache_access", []),
        "cpanel": paths.get("cpanel", []),
        "directadmin": paths.get("directadmin", []),
        "plesk": paths.get("plesk", []),
        "access": paths.get("access", []),
        "messages": paths.get("messages", []) + paths.get("secure", []),
    }

    candidates = type_map.get(log_type, paths.get("access", []))
    if not candidates:
        result["entries"] = [{"raw": f"No log paths configured for type: {log_type}", "level": "warning"}]
        return result

    all_entries = []
    per_file = max(lines // max(len(candidates[:3]), 1), 15)
    for path in candidates[:3]:
        found = _first_existing(collector, [path])
        if found:
            all_entries.extend(_tail_log(collector, found, per_file))
            result["sources"].append(found)

    if not all_entries:
        result["entries"] = [
            {"raw": f"No readable log files found. Tried: {', '.join(candidates[:5])}", "level": "warning"}
        ]
    else:
        result["entries"] = all_entries[:lines]

    return result
