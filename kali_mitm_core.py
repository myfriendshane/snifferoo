"""Network discovery and capture helpers for the Kali MITM demo GUI."""

from __future__ import annotations

import ipaddress
import json
import os
import pwd
import re
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path


SCRIPT = Path(__file__).with_name("kali-mitm-demo.sh")
MAC_RE = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\Z", re.IGNORECASE)
SCAN_FORMAT = r"--format=${ip}\t${mac}\t${vendor}"
MIB = 1024 * 1024


def _trusted_binary(*candidates: str) -> str:
    """Choose only from fixed system locations, never from the caller's PATH."""
    for candidate in candidates:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return candidates[0]


IP_BIN = _trusted_binary("/usr/bin/ip", "/usr/sbin/ip", "/bin/ip", "/sbin/ip")
ARP_SCAN_BIN = _trusted_binary("/usr/sbin/arp-scan", "/usr/bin/arp-scan", "/sbin/arp-scan")
BASH_BIN = _trusted_binary("/usr/bin/bash", "/bin/bash")


def missing_prerequisites() -> list[str]:
    """Describe unavailable commands at their selected system paths."""
    required = (
        ("iproute2", IP_BIN),
        ("arp-scan", ARP_SCAN_BIN),
        ("bash", BASH_BIN),
        ("iptables", _trusted_binary("/usr/sbin/iptables", "/usr/bin/iptables")),
        ("tcpdump", _trusted_binary("/usr/bin/tcpdump", "/usr/sbin/tcpdump")),
        ("dsniff/arpspoof", _trusted_binary("/usr/sbin/arpspoof", "/usr/bin/arpspoof")),
        ("flock", _trusted_binary("/usr/bin/flock", "/bin/flock")),
        ("ps", _trusted_binary("/usr/bin/ps", "/bin/ps")),
        ("stat", _trusted_binary("/usr/bin/stat", "/bin/stat")),
    )
    return [
        f"{package} ({path})"
        for package, path in required
        if not (os.path.isfile(path) and os.access(path, os.X_OK))
    ]


@dataclass(frozen=True)
class Network:
    interface: str
    local: ipaddress.IPv4Interface
    gateway: ipaddress.IPv4Address | None
    metric: int = 0

    @property
    def label(self) -> str:
        return f"{self.interface}   {self.local}   via {self.gateway or '—'}"


@dataclass(frozen=True)
class Device:
    ip: ipaddress.IPv4Address
    mac: str
    vendor: str


def parse_networks(routes: list[dict], addresses: list[dict], links: list[dict]) -> list[Network]:
    """Return active local IPv4 networks, attaching only on-link default gateways."""
    links_by_name = {row.get("ifname"): row for row in links}
    gateways: dict[str, list[tuple[ipaddress.IPv4Address, int]]] = {}
    for route in routes:
        name = route.get("dev")
        if not name or route.get("dst") != "default":
            continue
        try:
            gateway = ipaddress.IPv4Address(route["gateway"])
            metric = int(route.get("metric", 0))
        except (KeyError, ValueError, ipaddress.AddressValueError):
            continue
        gateways.setdefault(name, []).append((gateway, metric))

    found: dict[tuple[str, str, str], Network] = {}
    for details in addresses:
        name = details.get("ifname")
        if not name:
            continue
        link = links_by_name.get(name)
        if link is None or link.get("link_type") != "ether" or "UP" not in details.get("flags", []):
            continue
        for info in details.get("addr_info", []):
            if info.get("family") != "inet":
                continue
            try:
                local = ipaddress.IPv4Interface(f"{info['local']}/{info['prefixlen']}")
            except (KeyError, ValueError):
                continue
            matches = [
                (gateway, metric) for gateway, metric in gateways.get(name, [])
                if gateway in local.network and gateway != local.ip
            ]
            if not matches:
                matches = [(None, 0)]
            for gateway, metric in matches:
                key = (name, str(local), str(gateway))
                found[key] = Network(name, local, gateway, metric)
    return sorted(
        found.values(),
        key=lambda item: (item.gateway is None, item.metric, item.interface, int(item.local.ip)),
    )


def parse_scan_output(text: str, network: Network) -> list[Device]:
    """Accept only valid ARP rows for the selected network and exclude local hosts."""
    devices: dict[ipaddress.IPv4Address, Device] = {}
    conflicted: set[ipaddress.IPv4Address] = set()
    for line in text.splitlines():
        fields = line.split("\t", 2)
        if len(fields) < 2:
            continue
        try:
            address = ipaddress.IPv4Address(fields[0].strip())
        except ipaddress.AddressValueError:
            continue
        mac = fields[1].strip().lower()
        if not MAC_RE.fullmatch(mac):
            continue
        if address not in network.local.network or address in {
            network.local.ip,
            network.gateway,
            network.local.network.network_address,
            network.local.network.broadcast_address,
        }:
            continue
        if address in conflicted:
            continue
        vendor = fields[2].strip() if len(fields) == 3 else ""
        previous = devices.get(address)
        if previous and previous.mac != mac:
            devices.pop(address)
            conflicted.add(address)
        elif previous is None:
            devices[address] = Device(address, mac, vendor or "Unknown vendor")
    return sorted(devices.values(), key=lambda item: int(item.ip))


def scan_command(network: Network, target: ipaddress.IPv4Address | None = None) -> list[str]:
    destination = str(target or network.local.network)
    return [
        ARP_SCAN_BIN,
        f"--interface={network.interface}",
        "--plain",
        "--numeric",
        "--retry=2",
        SCAN_FORMAT,
        destination,
    ]


def capture_command(
    network: Network, device: Device, output: Path, duration: int, max_mib: int
) -> list[str]:
    if network.gateway is None:
        raise ValueError("This interface has no on-link IPv4 default gateway for capture.")
    if device.ip not in network.local.network or device.ip in {network.local.ip, network.gateway}:
        raise ValueError("The selected device is outside this network.")
    if not (1 <= duration <= 86400 and 1 <= max_mib <= 10240):
        raise ValueError("Duration or size limit is outside the supported range.")
    return [
        BASH_BIN,
        str(SCRIPT),
        network.interface,
        str(device.ip),
        str(network.gateway),
        str(output),
        str(duration),
        str(max_mib),
    ]


def current_networks() -> list[Network]:
    def read_json(*args: str) -> list[dict]:
        result = subprocess.run(
            [IP_BIN, "-j", "-4", *args],
            capture_output=True,
            text=True,
            timeout=3,
            check=True,
        )
        data = json.loads(result.stdout)
        if not isinstance(data, list):
            raise ValueError("Unexpected network information from iproute2.")
        return data

    return parse_networks(
        read_json("route", "show", "default"),
        read_json("addr", "show"),
        read_json("link", "show"),
    )


def invoking_user() -> pwd.struct_passwd | None:
    name = os.environ.get("SUDO_USER")
    if not name or name == "root":
        return None
    try:
        return pwd.getpwnam(name)
    except KeyError:
        return None


def transfer_capture_ownership(path: Path, user: pwd.struct_passwd | None) -> str | None:
    """Give a capture in the invoking user's home back to that user safely."""
    if user is None:
        return None
    try:
        home = Path(user.pw_dir).resolve()
        if not path.parent.resolve().is_relative_to(home):
            return None
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except (OSError, ValueError) as exc:
        return f"Capture may remain root-owned because ownership could not be checked: {exc}"
    warning = None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            warning = "Capture ownership was unchanged because the output is not a regular file."
        elif info.st_uid == 0:
            os.fchown(descriptor, user.pw_uid, user.pw_gid)
        elif info.st_uid != user.pw_uid:
            warning = "Capture ownership was unchanged because the file has an unexpected owner."
    except OSError as exc:
        warning = f"Capture may remain root-owned because ownership transfer failed: {exc}"
    finally:
        try:
            os.close(descriptor)
        except OSError as exc:
            warning = warning or f"Capture ownership could not be verified after closing the file: {exc}"
    return warning
