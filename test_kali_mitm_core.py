"""Regression checks for the Kali device picker and capture arguments."""

import ipaddress
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from kali_mitm_core import (
    ARP_SCAN_BIN,
    BASH_BIN,
    Device,
    IP_BIN,
    Network,
    capture_command,
    current_networks,
    missing_prerequisites,
    parse_networks,
    parse_scan_output,
    scan_command,
    transfer_capture_ownership,
)


class NetworkTests(unittest.TestCase):
    def setUp(self) -> None:
        self.network = Network(
            "wlan0",
            ipaddress.IPv4Interface("192.168.40.20/24"),
            ipaddress.IPv4Address("192.168.40.1"),
        )

    def test_only_active_on_link_default_route_is_offered(self) -> None:
        routes = [
            {"dst": "default", "gateway": "192.168.40.1", "dev": "wlan0", "metric": 100},
            {"dst": "default", "gateway": "10.99.0.1", "dev": "wlan0", "metric": 10},
            {"dst": "default", "gateway": "172.16.1.1", "dev": "eth0", "metric": 20},
        ]
        addresses = [
            {"ifname": "wlan0", "flags": ["UP"],
             "addr_info": [{"family": "inet", "local": "192.168.40.20", "prefixlen": 24}]},
            {"ifname": "eth0", "flags": [],
             "addr_info": [{"family": "inet", "local": "172.16.1.9", "prefixlen": 24}]},
        ]
        links = [
            {"ifname": "wlan0", "link_type": "ether"},
            {"ifname": "eth0", "link_type": "ether"},
        ]
        self.assertEqual(parse_networks(routes, addresses, links), [self.network.__class__(
            "wlan0", self.network.local, self.network.gateway, 100
        )])

    def test_active_ipv4_lan_is_listed_without_a_default_gateway(self) -> None:
        addresses = [
            {"ifname": "wlan0", "flags": ["UP"],
             "addr_info": [{"family": "inet", "local": "192.168.40.20", "prefixlen": 24}]},
            {"ifname": "eth0", "flags": [],
             "addr_info": [{"family": "inet", "local": "172.16.1.9", "prefixlen": 24}]},
            {"ifname": "tun0", "flags": ["UP"],
             "addr_info": [{"family": "inet", "local": "10.8.0.2", "prefixlen": 24}]},
        ]
        links = [
            {"ifname": "wlan0", "link_type": "ether"},
            {"ifname": "eth0", "link_type": "ether"},
            {"ifname": "tun0", "link_type": "none"},
        ]
        networks = parse_networks([], addresses, links)
        self.assertEqual(len(networks), 1)
        self.assertEqual(networks[0].interface, "wlan0")
        self.assertEqual(networks[0].local, self.network.local)
        self.assertIsNone(networks[0].gateway)

    def test_wrong_device_or_off_link_default_route_does_not_set_gateway(self) -> None:
        addresses = [{
            "ifname": "wlan0", "flags": ["UP"],
            "addr_info": [{"family": "inet", "local": "192.168.40.20", "prefixlen": 24}],
        }]
        links = [{"ifname": "wlan0", "link_type": "ether"}]
        for route in (
            {"dst": "default", "gateway": "192.168.40.1", "dev": "eth0"},
            {"dst": "default", "gateway": "10.99.0.1", "dev": "wlan0"},
        ):
            with self.subTest(route=route):
                networks = parse_networks([route], addresses, links)
                self.assertEqual(len(networks), 1)
                self.assertIsNone(networks[0].gateway)

    def test_network_labels_distinguish_local_address_and_gateway(self) -> None:
        second_address = Network(
            "wlan0", ipaddress.IPv4Interface("192.168.40.21/24"), self.network.gateway
        )
        second_gateway = Network(
            "wlan0", self.network.local, ipaddress.IPv4Address("192.168.40.2")
        )
        self.assertEqual(len({self.network.label, second_address.label, second_gateway.label}), 3)

    def test_scan_rows_are_validated_and_exclude_gateway_and_kali(self) -> None:
        rows = "\n".join([
            "192.168.40.20\t00:11:22:33:44:20\tKali",
            "192.168.40.1\t00:11:22:33:44:01\tRouter",
            "192.168.40.51\tAA:BB:CC:DD:EE:51\tPhone maker",
            "192.168.40.51\taa:bb:cc:dd:ee:51\tPhone maker",
            "192.168.40.52\tinvalid-mac\tInvalid",
            "10.0.0.5\taa:bb:cc:dd:ee:05\tOther network",
            "random header text",
        ])
        self.assertEqual(
            parse_scan_output(rows, self.network),
            [Device(ipaddress.IPv4Address("192.168.40.51"), "aa:bb:cc:dd:ee:51", "Phone maker")],
        )

    def test_conflicting_mac_replies_exclude_the_ip_even_after_more_replies(self) -> None:
        rows = "\n".join([
            "192.168.40.51\taa:bb:cc:dd:ee:51\tPhone maker",
            "192.168.40.51\taa:bb:cc:dd:ee:52\tAnother device",
            "192.168.40.51\taa:bb:cc:dd:ee:51\tPhone maker",
            "192.168.40.53\taa:bb:cc:dd:ee:53\tOther phone",
        ])
        self.assertEqual(
            parse_scan_output(rows, self.network),
            [Device(ipaddress.IPv4Address("192.168.40.53"), "aa:bb:cc:dd:ee:53", "Other phone")],
        )

    def test_scan_command_targets_selected_subnet_or_one_ip(self) -> None:
        entire = scan_command(self.network)
        selected = scan_command(self.network, ipaddress.IPv4Address("192.168.40.51"))
        self.assertEqual(entire[-1], "192.168.40.0/24")
        self.assertEqual(selected[-1], "192.168.40.51")
        self.assertIn(r"--format=${ip}\t${mac}\t${vendor}", entire)
        self.assertNotIn("--ignoredups", entire)
        self.assertEqual(entire[0], ARP_SCAN_BIN)

    def test_capture_command_keeps_selected_device_as_one_argument(self) -> None:
        device = Device(ipaddress.IPv4Address("192.168.40.51"), "aa:bb:cc:dd:ee:51", "Phone maker")
        command = capture_command(self.network, device, Path("/tmp/demo with spaces.pcap"), 120, 256)
        self.assertEqual(command[2:], [
            "wlan0", "192.168.40.51", "192.168.40.1", "/tmp/demo with spaces.pcap", "120", "256"
        ])
        self.assertEqual(command[0], BASH_BIN)

    def test_capture_rejects_gateway_as_target(self) -> None:
        gateway = Device(self.network.gateway, "aa:bb:cc:dd:ee:01", "Router")
        with self.assertRaises(ValueError):
            capture_command(self.network, gateway, Path("/tmp/demo.pcap"), 120, 256)

    def test_capture_rejects_interface_without_gateway(self) -> None:
        network = Network("wlan0", self.network.local, None)
        device = Device(ipaddress.IPv4Address("192.168.40.51"), "aa:bb:cc:dd:ee:51", "Phone")
        with self.assertRaises(ValueError):
            capture_command(network, device, Path("/tmp/demo.pcap"), 120, 256)

    def test_commands_use_trusted_absolute_paths_despite_path_environment(self) -> None:
        for executable in (IP_BIN, ARP_SCAN_BIN, BASH_BIN):
            self.assertTrue(Path(executable).is_absolute())
            self.assertIn(Path(executable).parent.as_posix(), {"/usr/bin", "/usr/sbin", "/bin", "/sbin"})
        with patch.dict(os.environ, {"PATH": "/tmp/untrusted"}):
            self.assertEqual(scan_command(self.network)[0], ARP_SCAN_BIN)
            device = Device(ipaddress.IPv4Address("192.168.40.51"), "aa:bb:cc:dd:ee:51", "Phone")
            self.assertEqual(
                capture_command(self.network, device, Path("/tmp/demo.pcap"), 120, 256)[0],
                BASH_BIN,
            )

    def test_current_networks_uses_trusted_ip_binary(self) -> None:
        routes = [{"dst": "default", "gateway": "192.168.40.1", "dev": "wlan0"}]
        addresses = [{
            "ifname": "wlan0", "flags": ["UP"],
            "addr_info": [{"family": "inet", "local": "192.168.40.20", "prefixlen": 24}],
        }]
        links = [{"ifname": "wlan0", "link_type": "ether"}]
        results = [
            subprocess.CompletedProcess([], 0, json.dumps(routes), ""),
            subprocess.CompletedProcess([], 0, json.dumps(addresses), ""),
            subprocess.CompletedProcess([], 0, json.dumps(links), ""),
        ]
        with patch("kali_mitm_core.subprocess.run", side_effect=results) as run:
            self.assertEqual(current_networks(), [self.network])
        self.assertEqual([call.args[0][0] for call in run.call_args_list], [IP_BIN, IP_BIN, IP_BIN])
        self.assertEqual(
            [call.args[0][3:] for call in run.call_args_list],
            [["route", "show", "default"], ["addr", "show"], ["link", "show"]],
        )
        self.assertEqual([call.kwargs["timeout"] for call in run.call_args_list], [3, 3, 3])

    def test_missing_prerequisites_names_unavailable_trusted_commands(self) -> None:
        with patch("kali_mitm_core.os.access", return_value=False):
            missing = missing_prerequisites()
        self.assertTrue(any("arp-scan" in item for item in missing))
        self.assertTrue(any("iproute2" in item for item in missing))
        self.assertTrue(any("bash" in item for item in missing))

    def test_ownership_transfer_reports_failure_without_raising(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.pcap"
            user = SimpleNamespace(pw_dir=directory, pw_uid=1000, pw_gid=1000, pw_name="tester")
            info = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0)
            with patch("kali_mitm_core.os.open", return_value=42), \
                 patch("kali_mitm_core.os.fstat", return_value=info), \
                 patch("kali_mitm_core.os.fchown", side_effect=PermissionError("denied")), \
                 patch("kali_mitm_core.os.close"):
                warning = transfer_capture_ownership(path, user)
            self.assertIsInstance(warning, str)
            self.assertIn("root-owned", warning)

    def test_ownership_transfer_reports_open_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.pcap"
            user = SimpleNamespace(pw_dir=directory, pw_uid=1000, pw_gid=1000)
            with patch("kali_mitm_core.os.open", side_effect=PermissionError("denied")):
                warning = transfer_capture_ownership(path, user)
            self.assertIsInstance(warning, str)
            self.assertIn("root-owned", warning)


if __name__ == "__main__":
    unittest.main()
