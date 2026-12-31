from __future__ import annotations

from urllib.parse import urlsplit

from .config import ScopeCfg

DEFAULT_PORTS = {"http": 80, "https": 443}


class ScopeGuard:
    """Hard boundary for every request: host, port, scheme and path allowlist.

    Nothing in the framework may send a request that this guard rejects,
    including redirect targets and discovered links.
    """

    def __init__(self, cfg: ScopeCfg):
        self.cfg = cfg
        self.allowed: dict[str, set[int]] = {}
        for target in cfg.targets:
            parts = urlsplit(target)
            host = parts.hostname.lower()
            port = parts.port or DEFAULT_PORTS[parts.scheme]
            self.allowed.setdefault(host, set()).add(port)
        for entry in cfg.allowed_hosts:
            host, _, port = entry.partition(":")
            host = host.lower()
            if port:
                self.allowed.setdefault(host, set()).add(int(port))
            else:
                self.allowed.setdefault(host, set()).update({80, 443})
        self.exclude_paths = list(cfg.exclude_paths)

    def add_excludes(self, paths: list[str]) -> None:
        for path in paths:
            if path not in self.exclude_paths:
                self.exclude_paths.append(path)

    def rejection_reason(self, url: str) -> str | None:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            return f"scheme '{parts.scheme}' not allowed"
        host = (parts.hostname or "").lower()
        ports = self.allowed.get(host)
        if ports is None and self.cfg.allow_subdomains:
            for allowed_host, allowed_ports in self.allowed.items():
                if host.endswith("." + allowed_host):
                    ports = allowed_ports
                    break
        if ports is None:
            return f"host '{host}' not in allowlist"
        port = parts.port or DEFAULT_PORTS[parts.scheme]
        if port not in ports:
            return f"port {port} not allowed for host '{host}'"
        for excluded in self.exclude_paths:
            if parts.path.startswith(excluded):
                return f"path '{parts.path}' excluded by '{excluded}'"
        return None

    def in_scope(self, url: str) -> bool:
        return self.rejection_reason(url) is None

    def origins(self) -> list[str]:
        seen = []
        for target in self.cfg.targets:
            parts = urlsplit(target)
            port = parts.port or DEFAULT_PORTS[parts.scheme]
            default = DEFAULT_PORTS[parts.scheme] == port
            netloc = parts.hostname if default else f"{parts.hostname}:{port}"
            origin = f"{parts.scheme}://{netloc}"
            if origin not in seen:
                seen.append(origin)
        return seen
