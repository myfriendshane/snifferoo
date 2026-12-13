#!/usr/bin/env python3
"""Native device picker for the local, owned-network IPv4 capture demo."""

from __future__ import annotations

import json
import os
import queue
import shutil
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from kali_mitm_core import (
    Device,
    MIB,
    Network,
    SCRIPT,
    capture_command,
    current_networks,
    invoking_user,
    missing_prerequisites,
    parse_scan_output,
    scan_command,
    transfer_capture_ownership,
)

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
except ImportError as exc:
    raise SystemExit("Tkinter is missing. Install the Kali python3-tk package.") from exc


class CaptureApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Local traffic capture")
        self.root.geometry("900x700")
        self.root.minsize(760, 600)
        self.user = invoking_user()
        default_folder = self.user.pw_dir if self.user else str(Path.home())

        self.networks: dict[str, Network] = {}
        self.devices: dict[str, Device] = {}
        self.selected: Device | None = None
        self.events: queue.Queue[tuple] = queue.Queue()
        self.network_busy = False
        self.network_token = 0
        self.scan_token = 0
        self.scan_kind: str | None = None
        self.scan_cancel = threading.Event()
        self.scan_process: subprocess.Popen[str] | None = None
        self.capture_process: subprocess.Popen[str] | None = None
        self.capture_path: Path | None = None
        self.active_device: Device | None = None
        self.capture_started = 0.0
        self.capture_file_seen = False
        self.output_disappeared = False
        self.stop_requested = False
        self.close_requested = False

        self.network_var = tk.StringVar()
        self.gateway_var = tk.StringVar(value="—")
        self.local_var = tk.StringVar(value="—")
        self.selected_var = tk.StringVar(value="Select a device from the list")
        self.count_var = tk.StringVar(value="No scan yet")
        self.folder_var = tk.StringVar(value=default_folder)
        self.duration_var = tk.StringVar(value="120")
        self.size_var = tk.StringVar(value="256")
        self.status_var = tk.StringVar(value="Loading network…")

        self._style()
        self._build()
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.root.bind("<Control-r>", lambda _event: self.start_scan())
        self.root.after(100, self._poll_events)
        self.load_networks(auto_scan=True)

    def _style(self) -> None:
        background = "#f3f6f9"
        surface = "#ffffff"
        ink = "#142332"
        muted = "#4e6374"
        accent = "#1d587e"
        style = ttk.Style(self.root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        self.root.configure(background=background)
        style.configure("App.TFrame", background=background)
        style.configure("Panel.TFrame", background=surface)
        style.configure("Title.TLabel", background=background, foreground=ink, font=("DejaVu Sans", 19, "bold"))
        style.configure("Subtitle.TLabel", background=background, foreground=muted, font=("DejaVu Sans", 10))
        style.configure("PanelHeading.TLabel", background=surface, foreground=ink, font=("DejaVu Sans", 11, "bold"))
        style.configure("Panel.TLabel", background=surface, foreground=ink, font=("DejaVu Sans", 10))
        style.configure("Muted.TLabel", background=surface, foreground=muted, font=("DejaVu Sans", 9))
        style.configure("Status.TLabel", background=background, foreground=ink, font=("DejaVu Sans", 9))
        style.configure("Primary.TButton", padding=(14, 6), background=accent, foreground="#ffffff", font=("DejaVu Sans", 10, "bold"))
        style.map("Primary.TButton", background=[("disabled", "#aebcc6"), ("active", "#164460")])
        style.configure("Quiet.TButton", padding=(10, 5), font=("DejaVu Sans", 9))
        style.configure("Treeview", rowheight=29, background=surface, fieldbackground=surface, foreground=ink, font=("DejaVu Sans", 10))
        style.configure("Treeview.Heading", padding=(8, 8), font=("DejaVu Sans", 9, "bold"))
        style.map("Treeview", background=[("selected", accent)], foreground=[("selected", "#ffffff")])

    def _build(self) -> None:
        outer = ttk.Frame(self.root, style="App.TFrame", padding=16)
        outer.pack(fill="both", expand=True)
        outer.columnconfigure(0, weight=1)
        outer.rowconfigure(2, weight=1)

        header = ttk.Frame(outer, style="App.TFrame")
        header.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        ttk.Label(header, text="Local traffic capture", style="Title.TLabel").pack(anchor="w")
        ttk.Label(header, text="For research & educational purposes only. Use only on networks you own or are authorized to test.", style="Subtitle.TLabel").pack(anchor="w", pady=(4, 0))

        network_panel = ttk.Frame(outer, style="Panel.TFrame", padding=12)
        network_panel.grid(row=1, column=0, sticky="ew", pady=(0, 9))
        network_panel.columnconfigure(1, weight=1)
        ttk.Label(network_panel, text="Network", style="PanelHeading.TLabel").grid(row=0, column=0, sticky="w", pady=(0, 6))
        self.reload_button = ttk.Button(network_panel, text="Reload network", style="Quiet.TButton", command=lambda: self.load_networks(auto_scan=False))
        self.reload_button.grid(row=0, column=2, sticky="e", pady=(0, 6))
        ttk.Label(network_panel, text="Interface and subnet", style="Muted.TLabel").grid(row=1, column=0, sticky="w", padx=(0, 12))
        self.network_box = ttk.Combobox(network_panel, textvariable=self.network_var, state="readonly", width=43)
        self.network_box.grid(row=1, column=1, sticky="ew")
        self.network_box.bind("<<ComboboxSelected>>", lambda _event: self._select_network())
        facts = ttk.Frame(network_panel, style="Panel.TFrame")
        facts.grid(row=2, column=0, columnspan=3, sticky="ew", pady=(7, 0))
        ttk.Label(facts, text="Kali address", style="Muted.TLabel").pack(side="left")
        ttk.Label(facts, textvariable=self.local_var, style="Panel.TLabel").pack(side="left", padx=(8, 28))
        ttk.Label(facts, text="Gateway", style="Muted.TLabel").pack(side="left")
        ttk.Label(facts, textvariable=self.gateway_var, style="Panel.TLabel").pack(side="left", padx=(8, 0))

        devices_panel = ttk.Frame(outer, style="Panel.TFrame", padding=12)
        devices_panel.grid(row=2, column=0, sticky="nsew", pady=(0, 9))
        devices_panel.columnconfigure(0, weight=1)
        devices_panel.rowconfigure(1, weight=1)
        top = ttk.Frame(devices_panel, style="Panel.TFrame")
        top.grid(row=0, column=0, sticky="ew", pady=(0, 7))
        ttk.Label(top, text="Devices", style="PanelHeading.TLabel").pack(side="left")
        ttk.Label(top, textvariable=self.count_var, style="Muted.TLabel").pack(side="left", padx=(12, 0))
        self.scan_button = ttk.Button(top, text="Scan network", style="Quiet.TButton", command=self.start_scan)
        self.scan_button.pack(side="right")
        self.cancel_button = ttk.Button(top, text="Cancel scan", style="Quiet.TButton", command=self.cancel_scan)
        self.cancel_button.pack(side="right", padx=(0, 8))
        table_frame = ttk.Frame(devices_panel, style="Panel.TFrame")
        table_frame.grid(row=1, column=0, sticky="nsew")
        table_frame.columnconfigure(0, weight=1)
        table_frame.rowconfigure(0, weight=1)
        self.table = ttk.Treeview(table_frame, columns=("ip", "mac", "vendor"), show="headings", selectmode="browse")
        for key, heading, width, stretch in (
            ("ip", "IP address", 170, False),
            ("mac", "MAC address", 210, False),
            ("vendor", "Vendor", 350, True),
        ):
            self.table.heading(key, text=heading)
            self.table.column(key, width=width, minwidth=110, stretch=stretch, anchor="w")
        self.table.grid(row=0, column=0, sticky="nsew")
        scrollbar = ttk.Scrollbar(table_frame, orient="vertical", command=self.table.yview)
        scrollbar.grid(row=0, column=1, sticky="ns")
        self.table.configure(yscrollcommand=scrollbar.set)
        self.table.bind("<<TreeviewSelect>>", lambda _event: self._select_device())
        self.table.bind("<Return>", lambda _event: self.start_capture())

        capture_panel = ttk.Frame(outer, style="Panel.TFrame", padding=12)
        capture_panel.grid(row=3, column=0, sticky="ew")
        capture_panel.columnconfigure(1, weight=1)
        capture_top = ttk.Frame(capture_panel, style="Panel.TFrame")
        capture_top.grid(row=0, column=0, columnspan=4, sticky="ew", pady=(0, 9))
        ttk.Label(capture_top, text="Capture", style="PanelHeading.TLabel").pack(side="left")
        ttk.Label(capture_top, textvariable=self.selected_var, style="Panel.TLabel").pack(side="left", padx=(12, 0))
        self.stop_button = ttk.Button(capture_top, text="Stop and restore", style="Quiet.TButton", command=self.stop_capture)
        self.stop_button.pack(side="right")
        self.start_button = ttk.Button(capture_top, text="Start capture", style="Primary.TButton", command=self.start_capture)
        self.start_button.pack(side="right", padx=(0, 8))
        ttk.Label(capture_panel, text="Save in", style="Muted.TLabel").grid(row=1, column=0, sticky="w", padx=(0, 10))
        self.folder_entry = ttk.Entry(capture_panel, textvariable=self.folder_var)
        self.folder_entry.grid(row=1, column=1, sticky="ew")
        self.browse_button = ttk.Button(capture_panel, text="Browse", style="Quiet.TButton", command=self.choose_folder)
        self.browse_button.grid(row=1, column=3, padx=(9, 0))
        settings = ttk.Frame(capture_panel, style="Panel.TFrame")
        settings.grid(row=1, column=2, sticky="w", padx=(12, 0))
        ttk.Label(settings, text="Duration", style="Muted.TLabel").pack(side="left")
        self.duration_entry = ttk.Entry(settings, textvariable=self.duration_var, width=7)
        self.duration_entry.pack(side="left", padx=(8, 5))
        ttk.Label(settings, text="s", style="Muted.TLabel").pack(side="left", padx=(0, 12))
        ttk.Label(settings, text="Capture limit", style="Muted.TLabel").pack(side="left")
        self.size_entry = ttk.Entry(settings, textvariable=self.size_var, width=7)
        self.size_entry.pack(side="left", padx=(8, 5))
        ttk.Label(settings, text="MiB", style="Muted.TLabel").pack(side="left")
        ttk.Label(capture_panel, text="IPv4 gateway traffic only · encrypted content stays encrypted", style="Muted.TLabel").grid(
            row=2, column=0, columnspan=4, sticky="w", pady=(8, 0)
        )

        ttk.Label(outer, textvariable=self.status_var, style="Status.TLabel", wraplength=840).grid(row=4, column=0, sticky="ew", pady=(8, 0))
        self._controls()

    def _network(self) -> Network | None:
        return self.networks.get(self.network_var.get())

    def _controls(self) -> None:
        active = self.capture_process is not None
        busy = self.scan_kind is not None or self.network_busy
        network = self._network()
        can_scan = network is not None and not active and not busy and not self.close_requested
        can_capture = network is not None and network.gateway is not None
        self.scan_button.configure(state="normal" if can_scan else "disabled")
        self.cancel_button.configure(state="normal" if self.scan_kind == "discover" else "disabled")
        self.start_button.configure(state="normal" if self.selected and can_capture and not active and not busy and not self.close_requested else "disabled")
        self.stop_button.configure(state="normal" if active and not self.stop_requested else "disabled")
        self.reload_button.configure(state="disabled" if active or busy else "normal")
        self.network_box.configure(state="disabled" if active or busy else "readonly")
        self.table.state(["disabled"] if active or busy else ["!disabled"])
        for widget in (self.folder_entry, self.duration_entry, self.size_entry, self.browse_button):
            widget.configure(state="disabled" if active or busy else "normal")

    def load_networks(self, auto_scan: bool) -> None:
        if self.capture_process or self.scan_kind or self.network_busy:
            return
        previous = self._network()
        self.network_busy = True
        self.network_token += 1
        token = self.network_token
        self.status_var.set("Reading Kali's network settings…")
        self._controls()
        threading.Thread(
            target=self._network_worker,
            args=(token, previous, auto_scan),
            daemon=True,
        ).start()

    def _network_worker(self, token: int, previous: Network | None, auto_scan: bool) -> None:
        try:
            options = current_networks()
        except (OSError, subprocess.SubprocessError, ValueError, json.JSONDecodeError) as exc:
            options = []
            error = str(exc)
        else:
            error = None
        self.events.put(("network_done", token, options, error, previous, auto_scan))

    def _apply_networks(
        self, options: list[Network], error: str | None, previous: Network | None, auto_scan: bool
    ) -> None:
        self.networks = {option.label: option for option in options}
        self.network_box.configure(values=list(self.networks))
        chosen = next((item for item in options if item == previous), None)
        if chosen is None and previous is not None:
            chosen = next(
                (item for item in options if item.interface == previous.interface and item.local == previous.local),
                None,
            )
        if chosen is None and options:
            chosen = options[0]
        self.network_var.set(chosen.label if chosen else "")
        self._select_network()
        if error:
            self.status_var.set(f"Could not read network settings. {error}")
        elif chosen is None:
            self.status_var.set("No active IPv4 interface suitable for local ARP scanning was found. Connect Kali, then reload.")
        elif chosen.gateway is None:
            self.status_var.set("No on-link IPv4 default gateway for this interface. You can scan devices, but capture is unavailable.")
        elif auto_scan and chosen.local.network.num_addresses <= 4096:
            self.root.after(150, self.start_scan)

    def _select_network(self) -> None:
        network = self._network()
        self.local_var.set(str(network.local.ip) if network else "—")
        gateway_text = str(network.gateway) if network and network.gateway else ("Not found" if network else "—")
        self.gateway_var.set(gateway_text)
        self.selected = None
        self.selected_var.set("Select a device from the list")
        self.devices.clear()
        self.table.delete(*self.table.get_children())
        self.count_var.set("No scan yet" if network else "No network")
        if network and network.gateway is None:
            self.status_var.set("No on-link IPv4 default gateway. Scan this subnet to find devices; capture is unavailable.")
        elif network and network.local.network.num_addresses > 4096:
            self.status_var.set(f"{network.local.network} has {network.local.network.num_addresses:,} addresses. Scan when ready.")
        elif network:
            self.status_var.set("Ready to scan this network.")
        self._controls()

    def _select_device(self) -> None:
        selection = self.table.selection()
        self.selected = self.devices.get(selection[0]) if selection else None
        if self.selected:
            self.selected_var.set(f"{self.selected.ip}  ·  {self.selected.mac}")
        else:
            self.selected_var.set("Select a device from the list")
        self._controls()

    def start_scan(self) -> None:
        network = self._network()
        if not network or self.scan_kind or self.capture_process or self.network_busy:
            return
        count = network.local.network.num_addresses
        if count > 4096 and not messagebox.askyesno(
            "Scan a large network?",
            f"This subnet contains {count:,} IPv4 addresses. Scanning may take several minutes. Continue?",
            parent=self.root,
        ):
            return
        self.devices.clear()
        self.table.delete(*self.table.get_children())
        self.selected = None
        self.selected_var.set("Select a device from the list")
        self.count_var.set("Scanning…")
        self.status_var.set(f"Scanning {network.local.network} for devices. You can cancel the scan.")
        self._begin_scan("discover", network, None, min(600, max(30, count // 120 + 20)))

    def _begin_scan(self, kind: str, network: Network, target: Device | None, timeout: int) -> None:
        self.scan_token += 1
        token = self.scan_token
        self.scan_kind = kind
        self.scan_cancel = threading.Event()
        self._controls()
        thread = threading.Thread(
            target=self._scan_worker,
            args=(token, kind, network, target, timeout, self.scan_cancel),
            daemon=True,
        )
        thread.start()

    def _scan_worker(
        self,
        token: int,
        kind: str,
        network: Network,
        target: Device | None,
        timeout: int,
        cancelled: threading.Event,
    ) -> None:
        process: subprocess.Popen[str] | None = None
        try:
            if kind == "recheck":
                if network not in current_networks():
                    self.events.put(("network_changed", token))
                    return
                if cancelled.is_set():
                    self.events.put(("scan_cancelled", token))
                    return
            process = subprocess.Popen(
                scan_command(network, target.ip if target else None),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.scan_process = process
            if cancelled.is_set():
                self._stop_scan_process(process)
                self.events.put(("scan_cancelled", token))
                return
            deadline = time.monotonic() + timeout
            while True:
                if cancelled.is_set():
                    self._stop_scan_process(process)
                    self.events.put(("scan_cancelled", token))
                    return
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._stop_scan_process(process)
                    raise TimeoutError("The scan timed out. Choose a smaller network or try again.")
                try:
                    stdout, stderr = process.communicate(timeout=min(0.5, remaining))
                    break
                except subprocess.TimeoutExpired:
                    continue
            if cancelled.is_set():
                self.events.put(("scan_cancelled", token))
            elif process.returncode != 0:
                raise RuntimeError(stderr.strip() or f"arp-scan exited with status {process.returncode}.")
            else:
                self.events.put(("scan_done", token, kind, network, target, parse_scan_output(stdout, network)))
        except (OSError, RuntimeError, TimeoutError, ValueError, subprocess.SubprocessError) as exc:
            self.events.put(("scan_error", token, str(exc)))
        finally:
            if self.scan_process is process:
                self.scan_process = None

    @staticmethod
    def _stop_scan_process(process: subprocess.Popen[str]) -> None:
        try:
            process.terminate()
        except ProcessLookupError:
            pass
        try:
            process.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            try:
                process.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                pass

    def cancel_scan(self) -> None:
        if self.scan_kind != "discover":
            return
        self.scan_cancel.set()
        if self.scan_process and self.scan_process.poll() is None:
            try:
                self.scan_process.terminate()
            except ProcessLookupError:
                pass
        self.status_var.set("Cancelling scan…")
        self._controls()

    def _poll_events(self) -> None:
        while True:
            try:
                event = self.events.get_nowait()
            except queue.Empty:
                break
            if event[0] == "network_done":
                if event[1] != self.network_token:
                    continue
                self.network_busy = False
                _, _, options, error, previous, auto_scan = event
                if not self.close_requested:
                    self._apply_networks(options, error, previous, auto_scan)
                self._controls()
                continue
            if event[1] != self.scan_token:
                continue
            self.scan_kind = None
            if event[0] == "scan_done":
                _, _, kind, network, target, rows = event
                if kind == "discover":
                    self.devices = {str(item.ip): item for item in rows}
                    for item in rows:
                        self.table.insert("", "end", iid=str(item.ip), values=(str(item.ip), item.mac, item.vendor))
                    self.count_var.set(f"{len(rows)} device{'s' if len(rows) != 1 else ''} found")
                    if rows and network.gateway is None:
                        self.status_var.set("Select a device to inspect. Capture needs an on-link IPv4 default gateway.")
                    else:
                        self.status_var.set("Select a device to capture." if rows else "No devices replied. Check the interface or network isolation.")
                elif kind == "recheck" and target:
                    observed = next((item for item in rows if item.ip == target.ip), None)
                    if observed is None:
                        self.status_var.set("Selected device did not answer the address check. Scan again.")
                        messagebox.showerror("Device not found", self.status_var.get(), parent=self.root)
                    elif observed.mac != target.mac:
                        self.status_var.set("That IP address now belongs to a different MAC address. Scan again.")
                        messagebox.showerror("Device changed", self.status_var.get(), parent=self.root)
                    elif self.selected == target and self._network() == network and not self.close_requested:
                        self._launch_capture(network, target)
            elif event[0] == "network_changed":
                detail = "Kali's address or gateway changed. Scan the network again."
                self.load_networks(auto_scan=False)
                self.status_var.set(detail)
                if not self.close_requested:
                    messagebox.showerror("Network changed", detail, parent=self.root)
            elif event[0] == "scan_cancelled":
                self.count_var.set("Scan cancelled")
                self.status_var.set("Scan cancelled. You can scan again.")
            else:
                self.status_var.set(f"Scan failed. {event[2]}")
                if not self.close_requested:
                    messagebox.showerror("Scan failed", event[2], parent=self.root)
            self._controls()
        if self.close_requested and not self.capture_process and not self.scan_kind and not self.network_busy:
            self.root.destroy()
        else:
            self.root.after(100, self._poll_events)

    def choose_folder(self) -> None:
        chosen = filedialog.askdirectory(initialdir=self.folder_var.get(), parent=self.root)
        if chosen:
            self.folder_var.set(chosen)

    def start_capture(self) -> None:
        network = self._network()
        device = self.selected
        if not network or not device or self.capture_process or self.scan_kind or self.network_busy:
            return
        if network.gateway is None:
            self.status_var.set("Cannot capture without an on-link IPv4 default gateway on this interface.")
            return
        self.status_var.set(f"Checking that {device.ip} still belongs to {device.mac}…")
        self._begin_scan("recheck", network, device, 12)

    def _launch_capture(self, network: Network, device: Device) -> None:
        try:
            duration = int(self.duration_var.get())
            max_mib = int(self.size_var.get())
            folder = Path(self.folder_var.get()).expanduser().resolve()
            if not folder.is_dir():
                raise ValueError("Choose an existing folder for the capture.")
            if not os.access(folder, os.W_OK):
                raise ValueError("The capture folder is not writable.")
            free = shutil.disk_usage(folder).free
            if free < max_mib * MIB + 64 * MIB:
                raise ValueError("The capture folder has too little free space for this size limit.")
            stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%SZ")
            base = f"capture-{device.ip}-{stamp}"
            output = None
            for number in range(1000):
                suffix = f"-{number}" if number else ""
                candidate = folder / f"{base}{suffix}.pcap"
                if not candidate.exists() and not candidate.is_symlink():
                    output = candidate
                    break
            if output is None:
                raise ValueError("Could not make a unique capture filename.")
            command = capture_command(network, device, output, duration, max_mib)
            child_env = os.environ.copy()
            child_env["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
            child_env["KALI_MITM_PARENT_PID"] = str(os.getpid())
            self.capture_process = subprocess.Popen(
                command,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
                env=child_env,
            )
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            self.status_var.set(f"Could not start capture. {exc}")
            messagebox.showerror("Could not start capture", str(exc), parent=self.root)
            self._controls()
            return
        self.capture_path = output
        self.active_device = device
        self.capture_started = time.monotonic()
        self.capture_file_seen = False
        self.output_disappeared = False
        self.stop_requested = False
        self.status_var.set(f"Capturing {device.ip}. Packets are saved to {output}")
        self._controls()
        self.root.after(500, self._poll_capture)

    def _poll_capture(self) -> None:
        process = self.capture_process
        if process is None:
            return
        if process.poll() is None:
            if not self.stop_requested:
                elapsed = int(time.monotonic() - self.capture_started)
                size = self._capture_size(self.capture_path)
                if size is None and self.capture_file_seen:
                    self.output_disappeared = True
                    self.stop_capture()
                    self.status_var.set("Capture file became unavailable. Stopping and restoring the network…")
                elif size is None:
                    self.status_var.set("Starting capture and waiting for the PCAP file…")
                else:
                    self.capture_file_seen = True
                    self.status_var.set(f"Capturing {self.active_device.ip if self.active_device else 'device'} · {elapsed}s · {size / MIB:.1f} MiB")
            self.root.after(500, self._poll_capture)
            return
        _, stderr = process.communicate()
        code = process.returncode
        path = self.capture_path
        self.capture_process = None
        self.capture_path = None
        self.active_device = None
        intentional_stop = self.stop_requested and code in (0, 130, 143)
        self.stop_requested = False
        size_bytes = self._capture_size(path)
        ownership_warning = None
        if path and size_bytes is not None:
            try:
                ownership_warning = transfer_capture_ownership(path, self.user)
            except OSError as exc:
                ownership_warning = f"The capture may remain root-owned. {exc}"
        if self.output_disappeared:
            self.status_var.set("Capture stopped because its output file became unavailable. Check the save folder.")
            messagebox.showerror("Capture file unavailable", self.status_var.get(), parent=self.root)
        elif code == 0 or intentional_stop:
            if path and size_bytes is not None and size_bytes > 24:
                size = size_bytes / MIB
                verb = "Stopped" if intentional_stop else "Finished"
                detail = f"{verb}. Saved {size:.1f} MiB to {path}"
                if ownership_warning:
                    detail += f" {ownership_warning}"
                self.status_var.set(detail)
            else:
                self.status_var.set("Stopped with no captured IPv4 packets. Check device activity and network isolation.")
        else:
            detail = (stderr or f"Capture exited with status {code}.").strip()
            self.status_var.set(f"Capture failed. {detail.splitlines()[0]}")
            messagebox.showerror("Capture failed", detail[-1600:], parent=self.root)
        self._controls()
        if self.close_requested:
            self.root.destroy()

    @staticmethod
    def _capture_size(path: Path | None) -> int | None:
        if path is None:
            return None
        try:
            return path.stat().st_size
        except OSError:
            return None

    def stop_capture(self) -> None:
        process = self.capture_process
        if not process or self.stop_requested:
            return
        self.stop_requested = True
        if process.poll() is None:
            try:
                process.terminate()
            except ProcessLookupError:
                pass
        self.status_var.set("Stopping capture and repairing ARP entries. Please wait…")
        self._controls()

    def close(self) -> None:
        self.close_requested = True
        if self.capture_process:
            self.stop_capture()
        elif self.scan_kind:
            self.scan_cancel.set()
            if self.scan_process and self.scan_process.poll() is None:
                try:
                    self.scan_process.terminate()
                except ProcessLookupError:
                    pass
            self.status_var.set("Cancelling scan before closing…")
        else:
            self.root.destroy()


def main() -> int:
    if sys.platform != "linux":
        print("Run this GUI on the Kali Linux desktop.", file=sys.stderr)
        return 1
    if os.geteuid() != 0:
        print("Run as root with sudo, preserving only desktop display variables, and use /usr/bin/python3 -Es.", file=sys.stderr)
        return 1
    if not sys.flags.ignore_environment or not sys.flags.no_user_site:
        print("Use /usr/bin/python3 -Es so Python ignores inherited import paths and user packages.", file=sys.stderr)
        return 1
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    missing = missing_prerequisites()
    if missing:
        print(f"Missing commands: {', '.join(missing)}. Install arp-scan and the capture script dependencies.", file=sys.stderr)
        return 1
    if not SCRIPT.is_file():
        print(f"Capture script not found next to GUI: {SCRIPT}", file=sys.stderr)
        return 1
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print(f"Could not open a desktop window: {exc}", file=sys.stderr)
        return 1
    app = CaptureApp(root)
    signal.signal(signal.SIGTERM, lambda _sig, _frame: root.after(0, app.close))
    signal.signal(signal.SIGINT, lambda _sig, _frame: root.after(0, app.close))
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
