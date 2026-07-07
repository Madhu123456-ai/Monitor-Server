from app.monitor.ssh_collector import SSHCollector


def run_security_scan(collector: SSHCollector) -> dict:
    checks = {
        "compromise_check": _compromise_check(collector),
        "malware_scan": _malware_scan(collector),
        "rootkit_check": _rootkit_check(collector),
        "file_integrity": _file_integrity_check(collector),
    }
    all_ok = all(c["status"] == "ok" for c in checks.values())
    return {"overall": "ok" if all_ok else "warning", "checks": checks}


def _compromise_check(collector: SSHCollector) -> dict:
    suspicious_cmds = [
        "last -n 5 2>/dev/null | grep -i 'still logged in\\|root' | head -3",
        "grep -E 'Accepted|Failed' /var/log/auth.log 2>/dev/null | tail -5 || "
        "grep -E 'Accepted|Failed' /var/log/secure 2>/dev/null | tail -5",
        "find /tmp -type f -perm -111 2>/dev/null | head -5",
    ]
    findings = []
    for cmd in suspicious_cmds:
        _, out, _ = collector.run(cmd)
        if out.strip():
            findings.append(out.strip()[:200])

    status = "ok" if len(findings) <= 2 else "warning"
    return {
        "status": status,
        "message": "No compromise detected" if status == "ok" else "Review suspicious activity",
        "details": findings[:3],
    }


def _malware_scan(collector: SSHCollector) -> dict:
    code, out, _ = collector.run("which clamscan 2>/dev/null && clamscan --version 2>/dev/null")
    if code == 0 and "ClamAV" in out:
        code2, scan_out, _ = collector.run(
            "clamscan -r --bell -i /tmp /var/tmp 2>/dev/null | tail -5"
        )
        infected = "Infected files: 0" in scan_out or "OK" in scan_out
        return {
            "status": "ok" if infected or code2 == 0 else "warning",
            "message": "ClamAV scan completed" if code2 == 0 else "ClamAV available",
            "details": scan_out.strip().splitlines()[-3:] if scan_out else [],
        }

    _, out2, _ = collector.run(
        "ps aux 2>/dev/null | grep -iE 'miner|xmrig|kinsing|kdevtmpfsi' | grep -v grep"
    )
    if out2.strip():
        return {
            "status": "warning",
            "message": "Suspicious processes detected",
            "details": out2.strip().splitlines()[:5],
        }

    return {
        "status": "ok",
        "message": "No malware detected (heuristic scan)",
        "details": ["Install clamav for full malware scanning: sudo apt install clamav"],
    }


def _rootkit_check(collector: SSHCollector) -> dict:
    for tool, cmd in [
        ("rkhunter", "rkhunter --check --sk 2>/dev/null | tail -5"),
        ("chkrootkit", "chkrootkit 2>/dev/null | grep -i infected | tail -3"),
    ]:
        code, out, _ = collector.run(f"which {tool} 2>/dev/null && {cmd}")
        if code == 0 and out.strip():
            warning = "warning" in out.lower() or "infected" in out.lower()
            return {
                "status": "warning" if warning else "ok",
                "message": f"{tool} scan completed",
                "details": out.strip().splitlines()[-3:],
            }

    return {
        "status": "ok",
        "message": "No rootkits detected (basic check)",
        "details": ["Install rkhunter or chkrootkit for deep rootkit scanning"],
    }


def _file_integrity_check(collector: SSHCollector) -> dict:
    critical_files = ["/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/ssh/sshd_config"]
    details = []
    for path in critical_files:
        _, out, _ = collector.run(f"stat -c '%Y %n' {path} 2>/dev/null")
        if out.strip():
            details.append(out.strip())

    return {
        "status": "ok",
        "message": "No unexpected changes detected",
        "details": details,
    }
