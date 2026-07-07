import os
import stat
import subprocess
from typing import Optional

import paramiko


class SSHCollector:
    """Run shell commands locally or via SSH (password or PEM key)."""

    def __init__(
        self,
        hostname: str,
        username: str = "root",
        port: int = 22,
        key_path: Optional[str] = None,
        password: Optional[str] = None,
        auth_type: str = "key",
        use_local: bool = False,
    ):
        self.hostname = hostname
        self.username = username
        self.port = port
        self.key_path = key_path
        self.password = password
        self.auth_type = auth_type or "key"
        self.use_local = use_local

    def run(self, command: str, timeout: int = 30) -> tuple[int, str, str]:
        if self.use_local:
            return self._run_local(command, timeout)
        return self._run_ssh(command, timeout)

    def _run_local(self, command: str, timeout: int) -> tuple[int, str, str]:
        try:
            result = subprocess.run(
                command, shell=True, capture_output=True, text=True, timeout=timeout
            )
            return result.returncode, result.stdout, result.stderr
        except subprocess.TimeoutExpired:
            return 1, "", "Command timed out"
        except Exception as exc:
            return 1, "", str(exc)

    def _load_pkey(self, key_path: str):
        for loader in (paramiko.RSAKey, paramiko.ECDSAKey, paramiko.Ed25519Key):
            try:
                return loader.from_private_key_file(key_path)
            except Exception:
                continue
        return paramiko.RSAKey.from_private_key_file(key_path)

    def _run_ssh(self, command: str, timeout: int) -> tuple[int, str, str]:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            connect_kwargs = {
                "hostname": self.hostname,
                "port": self.port,
                "username": self.username,
                "timeout": timeout,
                "allow_agent": False,
                "look_for_keys": False,
            }

            if self.auth_type == "password" and self.password:
                connect_kwargs["password"] = self.password
            else:
                key_path = self._resolve_key_path()
                if key_path:
                    connect_kwargs["pkey"] = self._load_pkey(key_path)
                elif self.password:
                    connect_kwargs["password"] = self.password
                else:
                    default_key = os.path.expanduser("~/.ssh/id_rsa")
                    if os.path.exists(default_key):
                        connect_kwargs["pkey"] = self._load_pkey(default_key)
                    else:
                        return 1, "", "No SSH key or password configured"

            client.connect(**connect_kwargs)
            _, stdout, stderr = client.exec_command(command, timeout=timeout)
            out = stdout.read().decode("utf-8", errors="replace")
            err = stderr.read().decode("utf-8", errors="replace")
            code = stdout.channel.recv_exit_status()
            return code, out, err
        except Exception as exc:
            return 1, "", str(exc)
        finally:
            client.close()

    def _resolve_key_path(self) -> Optional[str]:
        if self.key_path and os.path.exists(self.key_path):
            return self.key_path
        return None

    @classmethod
    def from_server(cls, server) -> "SSHCollector":
        return cls(
            hostname=server.ip_address if not server.use_local else "127.0.0.1",
            username=server.ssh_user or "root",
            port=server.ssh_port or 22,
            key_path=server.ssh_key_path,
            password=server.ssh_password,
            auth_type=getattr(server, "ssh_auth_type", None) or "key",
            use_local=server.use_local,
        )


def save_pem_key(upload_file, dest_path: str) -> str:
    os.makedirs(os.path.dirname(dest_path), exist_ok=True)
    upload_file.save(dest_path)
    os.chmod(dest_path, stat.S_IRUSR | stat.S_IWUSR)
    return dest_path
