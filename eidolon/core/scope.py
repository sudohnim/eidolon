"""The scope file: the only hosts that a host scan may look at."""

from __future__ import annotations

import ipaddress
import re
import socket
import tomllib
from datetime import date
from pathlib import Path
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from eidolon.core.egress import resolve_policy

MAX_ADDRESSES = 256

_HOSTNAME_RE = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*")

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def _network(entry: str) -> Network | None:
    """The network of an IP or CIDR entry, None for a host name."""
    try:
        return ipaddress.ip_network(entry)
    except ValueError:
        if _HOSTNAME_RE.fullmatch(entry):
            return None
        raise


def _resolve(name: str) -> list[str]:
    if resolve_policy("scope").proxy:
        raise ValueError(f"DNS does not use the proxy: replace {name} with its IP")
    try:
        found = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
    except OSError:
        return []
    return sorted({str(info[4][0]) for info in found})


class Scope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    expires: date
    hosts: list[str] = Field(min_length=1)
    exclude: list[str] = []
    #: the tools that may send traffic to the hosts; none by default
    active: list[Literal["nmap", "nikto", "openvas"]] = []
    #: email domains: a company scan may look up and scan the people in them
    staff: list[str] = []
    #: forge this source IP on the Nmap scan; reads no ports back
    spoof_ip: str | None = None
    #: the interface that a spoofed scan sends from
    interface: str | None = None

    @field_validator("expires")
    @classmethod
    def _not_expired(cls, v: date) -> date:
        if v < date.today():
            raise ValueError(f"the scope expired on {v}")
        return v

    @field_validator("active")
    @classmethod
    def _nikto_needs_nmap(cls, v: list[str]) -> list[str]:
        if "nikto" in v and "nmap" not in v:
            raise ValueError("nikto needs nmap, which finds the web servers")
        return v

    @model_validator(mode="after")
    def _spoof_needs_nmap(self) -> Scope:
        if self.spoof_ip is not None:
            try:
                ipaddress.ip_address(self.spoof_ip)
            except ValueError:
                raise ValueError(f"spoof_ip {self.spoof_ip} is not an IP address")
            if "nmap" not in self.active:
                raise ValueError("spoof_ip needs nmap in active")
        return self

    @field_validator("hosts", "exclude")
    @classmethod
    def _valid_entries(cls, v: list[str]) -> list[str]:
        entries = [entry.strip().lower() for entry in v]
        for entry in entries:
            _network(entry)
        return entries

    @field_validator("staff")
    @classmethod
    def _domains_only(cls, v: list[str]) -> list[str]:
        domains = [domain.strip().lower() for domain in v]
        for domain in domains:
            if not _HOSTNAME_RE.fullmatch(domain):
                raise ValueError(f"{domain} is not an email domain")
        return domains

    @field_validator("hosts")
    @classmethod
    def _not_too_large(cls, v: list[str]) -> list[str]:
        size = sum(net.num_addresses for net in map(_network, v) if net)
        if size > MAX_ADDRESSES:
            raise ValueError(f"{size} addresses; the limit is {MAX_ADDRESSES}")
        return v

    @classmethod
    def load(cls, path: str | Path) -> Scope:
        """Read a scope file. Raises ValueError when it cannot be trusted."""
        try:
            return cls.model_validate(tomllib.loads(Path(path).read_text("utf-8")))
        except ValidationError as exc:
            problems = [
                f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors()
            ]
            raise ValueError(f"{path}: {'; '.join(problems)}") from exc
        except (OSError, ValueError) as exc:
            raise ValueError(f"{path}: {exc}") from exc

    def permits(self, name: str, targets: dict[str, list[str]]) -> bool:
        """Whether every address of ``name`` is a target, so a tool can use it."""
        ips = _resolve(name)
        return bool(ips) and set(ips) <= set(targets)

    def targets(self) -> tuple[dict[str, list[str]], list[str]]:
        """({IP: its host names}, [host names without an address])."""
        blocked: list[Network] = []
        for entry in self.exclude:
            ips = [entry] if _network(entry) else _resolve(entry)
            if not ips:
                raise ValueError(f"cannot resolve the excluded host {entry}")
            blocked += [ipaddress.ip_network(ip) for ip in ips]

        targets: dict[str, list[str]] = {}
        unresolved: list[str] = []
        for entry in self.hosts:
            net = _network(entry)
            ips = [str(ip) for ip in net] if net else _resolve(entry)
            if not ips:
                unresolved.append(entry)
            for ip in ips:
                if any(ipaddress.ip_address(ip) in b for b in blocked):
                    continue
                names = targets.setdefault(ip, [])
                if net is None and entry not in names:
                    names.append(entry)
        return targets, unresolved
