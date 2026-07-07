from app.monitor.logs import collect_logs
from app.monitor.metrics import (
    collect_io_stats,
    collect_remote_metrics,
    collect_sar_q,
    collect_top_processes,
)
from app.monitor.os_paths import resolve_os_panel
from app.monitor.security import run_security_scan
from app.monitor.services import check_service_status, collect_all_services, collect_panel_info
from app.monitor.ssh_collector import SSHCollector


def collect_server_snapshot(server) -> dict:
    collector = SSHCollector.from_server(server)
    metrics = collect_remote_metrics(collector)
    error = metrics.get("error")
    os_type, panel = resolve_os_panel(server, collector) if not error else (server.os_type, server.control_panel)

    access_data = collect_logs(server, "access", lines=15) if not error else {"entries": []}

    return {
        "server": server.to_dict(),
        "metrics": metrics,
        "os_type": os_type,
        "control_panel": panel,
        "panel_info": collect_panel_info(collector, server) if not error else {},
        "sar_q": collect_sar_q(collector) if not error else {"entries": []},
        "top_processes": collect_top_processes(collector) if not error else [],
        "io_stats": collect_io_stats(collector) if not error else [],
        "access_log": access_data.get("entries", []),
        "services": check_service_status(collector, server=server) if not error else [],
        "all_services": collect_all_services(collector, server=server) if not error else [],
        "security": run_security_scan(collector) if not error else None,
        "connection_error": error,
    }


def aggregate_summary(snapshots: list) -> dict:
    total = len(snapshots)
    healthy = warning = critical = 0
    cpu_sum = ram_sum = swap_sum = 0
    count = 0

    for snap in snapshots:
        m = snap.get("metrics", {})
        err = m.get("error") or snap.get("connection_error")
        if err:
            critical += 1
            continue
        status = m.get("status", "healthy")
        if status == "healthy":
            healthy += 1
        elif status == "warning":
            warning += 1
        else:
            critical += 1
        cpu_sum += m.get("cpu_percent", 0)
        ram_sum += m.get("ram_percent", 0)
        swap_sum += m.get("swap_percent", 0)
        count += 1

    return {
        "total_servers": total,
        "healthy": healthy,
        "warning": warning,
        "critical": critical,
        "avg_cpu": round(cpu_sum / count, 1) if count else 0,
        "avg_ram": round(ram_sum / count, 1) if count else 0,
        "avg_swap": round(swap_sum / count, 1) if count else 0,
    }
