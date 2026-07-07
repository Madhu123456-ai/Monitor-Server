import re
from datetime import datetime, timezone

import psutil

from app.monitor.ssh_collector import SSHCollector


def _status_from_threshold(value: float, warn: float = 70, critical: float = 90) -> str:
    if value >= critical:
        return "critical"
    if value >= warn:
        return "warning"
    return "healthy"


def collect_local_metrics() -> dict:
    cpu = psutil.cpu_percent(interval=0.5)
    mem = psutil.virtual_memory()
    swap = psutil.swap_memory()
    boot = datetime.fromtimestamp(psutil.boot_time(), tz=timezone.utc)
    uptime_seconds = (datetime.now(timezone.utc) - boot).total_seconds()

    disk_io = psutil.disk_io_counters()
    net_io = psutil.net_io_counters()

    load_avg = os_load_avg()

    return {
        "cpu_percent": round(cpu, 1),
        "ram_percent": round(mem.percent, 1),
        "ram_used_gb": round(mem.used / (1024**3), 2),
        "ram_total_gb": round(mem.total / (1024**3), 2),
        "swap_percent": round(swap.percent, 1),
        "swap_used_gb": round(swap.used / (1024**3), 2),
        "swap_total_gb": round(swap.total / (1024**3), 2),
        "uptime_seconds": int(uptime_seconds),
        "uptime_human": format_uptime(uptime_seconds),
        "load_avg": load_avg,
        "disk_read_mb": round((disk_io.read_bytes if disk_io else 0) / (1024**2), 2),
        "disk_write_mb": round((disk_io.write_bytes if disk_io else 0) / (1024**2), 2),
        "net_sent_mb": round((net_io.bytes_sent if net_io else 0) / (1024**2), 2),
        "net_recv_mb": round((net_io.bytes_recv if net_io else 0) / (1024**2), 2),
        "status": overall_status(cpu, mem.percent, swap.percent),
    }


def os_load_avg() -> dict:
    try:
        la1, la5, la15 = psutil.getloadavg()
        return {"1min": round(la1, 2), "5min": round(la5, 2), "15min": round(la15, 2)}
    except (AttributeError, OSError):
        return {"1min": 0, "5min": 0, "15min": 0}


def format_uptime(seconds: float) -> str:
    days = int(seconds // 86400)
    hours = int((seconds % 86400) // 3600)
    minutes = int((seconds % 3600) // 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours or days:
        parts.append(f"{hours}h")
    parts.append(f"{minutes}m")
    return " ".join(parts)


def overall_status(cpu: float, ram: float, swap: float) -> str:
    statuses = [
        _status_from_threshold(cpu),
        _status_from_threshold(ram),
        _status_from_threshold(swap, warn=50, critical=80),
    ]
    if "critical" in statuses:
        return "critical"
    if "warning" in statuses:
        return "warning"
    return "healthy"


def collect_remote_metrics(collector: SSHCollector) -> dict:
    if collector.use_local:
        return collect_local_metrics()

    code, out, err = collector.run(
        "python3 -c \""
        "import psutil,time,json;"
        "cpu=psutil.cpu_percent(0.5);"
        "m=psutil.virtual_memory();"
        "s=psutil.swap_memory();"
        "b=psutil.boot_time();"
        "u=time.time()-b;"
        "try: la=psutil.getloadavg()"
        "except: la=(0,0,0);"
        "print(json.dumps({"
        "'cpu_percent':round(cpu,1),"
        "'ram_percent':round(m.percent,1),"
        "'swap_percent':round(s.percent,1),"
        "'uptime_seconds':int(u),"
        "'load_avg':{'1min':round(la[0],2),'5min':round(la[1],2),'15min':round(la[2],2)}"
        "}))"
        "\" 2>/dev/null || "
        "echo '{\"error\":\"psutil not installed on remote\"}'"
    )
    if code != 0 or not out.strip():
        return {"error": err or "Failed to collect metrics", "status": "critical"}

    import json

    try:
        data = json.loads(out.strip())
        if "error" in data:
            return data
        data["uptime_human"] = format_uptime(data.get("uptime_seconds", 0))
        data["status"] = overall_status(
            data.get("cpu_percent", 0),
            data.get("ram_percent", 0),
            data.get("swap_percent", 0),
        )
        return data
    except json.JSONDecodeError:
        return {"error": out[:200], "status": "critical"}


def collect_sar_q(collector: SSHCollector) -> dict:
    """Load average via sar -q or /proc/loadavg fallback."""
    code, out, _ = collector.run("sar -q 1 1 2>/dev/null | tail -5")
    if code == 0 and out.strip():
        lines = [l for l in out.strip().splitlines() if re.search(r"\d", l)]
        parsed = []
        for line in lines[-3:]:
            parts = line.split()
            if len(parts) >= 5:
                parsed.append(
                    {
                        "time": parts[0],
                        "runq": parts[2] if len(parts) > 2 else "-",
                        "ldavg1": parts[-3] if len(parts) >= 4 else "-",
                        "ldavg5": parts[-2] if len(parts) >= 3 else "-",
                        "ldavg15": parts[-1],
                    }
                )
        if parsed:
            return {"source": "sar -q", "entries": parsed}

    code, out, _ = collector.run("cat /proc/loadavg")
    if code == 0:
        parts = out.split()
        return {
            "source": "/proc/loadavg",
            "entries": [
                {
                    "ldavg1": parts[0],
                    "ldavg5": parts[1],
                    "ldavg15": parts[2],
                    "runq": parts[3] if len(parts) > 3 else "-",
                }
            ],
        }
    return {"source": "unavailable", "entries": []}


def collect_top_processes(collector: SSHCollector, limit: int = 10) -> list:
    cmd = (
        "ps aux --sort=-%cpu 2>/dev/null | head -n {n} | "
        "awk 'NR==1 {{print $0}} NR>1 {{print $0}}'"
    ).format(n=limit + 1)

    if not collector.use_local:
        code, out, _ = collector.run(
            f"top -b -n1 -o %CPU 2>/dev/null | head -n {limit + 7} || {cmd}"
        )
    else:
        code, out, _ = collector.run(cmd)

    processes = []
    if code != 0 or not out.strip():
        if collector.use_local:
            for proc in psutil.process_iter(["pid", "name", "username", "cpu_percent", "memory_percent"]):
                try:
                    info = proc.info
                    processes.append(
                        {
                            "user": info.get("username", "-"),
                            "pid": info.get("pid"),
                            "command": info.get("name", "-"),
                            "cpu": round(info.get("cpu_percent") or 0, 1),
                            "mem": round(info.get("memory_percent") or 0, 1),
                        }
                    )
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            processes.sort(key=lambda x: x["cpu"], reverse=True)
            return processes[:limit]
        return processes

    lines = out.strip().splitlines()
    for line in lines[1:]:
        parts = line.split(None, 10)
        if len(parts) >= 11:
            processes.append(
                {
                    "user": parts[0],
                    "pid": parts[1],
                    "cpu": float(parts[2]) if parts[2].replace(".", "").isdigit() else parts[2],
                    "mem": float(parts[3]) if parts[3].replace(".", "").isdigit() else parts[3],
                    "command": parts[10][:60],
                }
            )
        elif len(parts) >= 4:
            processes.append(
                {
                    "user": parts[0],
                    "pid": parts[1] if parts[1].isdigit() else "-",
                    "cpu": parts[2],
                    "mem": parts[3],
                    "command": " ".join(parts[4:])[:60] if len(parts) > 4 else "-",
                }
            )
    return processes[:limit]


def collect_io_stats(collector: SSHCollector) -> list:
    code, out, _ = collector.run("sar -d 1 1 2>/dev/null | grep -E 'DEV|sd|nvme|xvd' | tail -10")
    entries = []
    if code == 0 and out.strip():
        for line in out.strip().splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 9:
                entries.append(
                    {
                        "device": parts[0],
                        "tps": parts[1],
                        "read_kb": parts[2],
                        "write_kb": parts[3],
                        "util": parts[-1],
                    }
                )
        if entries:
            return entries

    if collector.use_local:
        for part, stats in psutil.disk_io_counters(perdisk=True).items():
            entries.append(
                {
                    "device": part,
                    "read_mb": round(stats.read_bytes / (1024**2), 2),
                    "write_mb": round(stats.write_bytes / (1024**2), 2),
                }
            )
    return entries


def collect_access_log(collector: SSHCollector, log_path: str, lines: int = 20) -> list:
    code, out, _ = collector.run(f"tail -n {lines} {log_path} 2>/dev/null")
    entries = []
    if code != 0 or not out.strip():
        return entries

    combined = re.compile(
        r'(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>\S+) \S+" '
        r'(?P<status>\d+)'
    )
    for line in out.strip().splitlines():
        m = combined.search(line)
        if m:
            entries.append(m.groupdict())
        else:
            entries.append({"raw": line[:120]})
    return list(reversed(entries))
