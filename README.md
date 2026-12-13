# Kali local traffic capture demo

This desktop tool scans an owned IPv4 network, lists responding devices by IP address, MAC address, and vendor, and lets you select one for a timed packet capture. The selected device and gateway must share Kali's local network.

## Install from GitHub on Kali

Run this block in a Kali terminal. It opens the downloaded installer for review first. **When you see `(END)`, press `q` to close the viewer; the installation then starts with `sudo`.**

```bash
installer="$(mktemp "$HOME/snifferoo-install.XXXXXXXX.sh")"
curl -fsSLo "$installer" https://raw.githubusercontent.com/myfriendshane/snifferoo/main/install.sh &&
  less "$installer" &&
  sudo bash "$installer"
```

Paste the block exactly as shown. Leave `XXXXXXXX.sh` unchanged: `mktemp` replaces the Xs with random characters to create a unique shell-script filename in your home directory. The `installer` variable holds that filename, so you do not need to find or type it yourself. If the download fails, the `&&` chain does not run the installer.

The installer installs the required Kali packages and clones `main` into `/opt/snifferoo`. To update, close the GUI and any active capture, repeat the download and install block above, then relaunch the GUI. The installer refuses an unrelated directory, local edits, or divergent Git history instead of overwriting files. New captures and updates share a lock.

Launch the installed GUI from the same desktop session.

```bash
sudo --preserve-env=DISPLAY,XAUTHORITY,WAYLAND_DISPLAY,XDG_RUNTIME_DIR \
  /usr/bin/python3 -Es /opt/snifferoo/kali_mitm_gui.py
```

The GUI runs as root so it can scan with ARP and stop the privileged capture process reliably. Use a dedicated Kali demo machine. On a desktop that blocks root GUI windows, the command will report a display error.

On a Kali Live USB without persistence, installed packages and the checkout will be lost on reboot. Use the Live USB Persistence boot option if you want the installation to survive restarts.

## Use

1. Check the interface, Kali address, subnet, and gateway shown at the top.
2. Scan the network. Large subnets need an extra confirmation because the scan may take several minutes.
3. Select the intended device by IP and MAC address. The GUI checks its MAC address again before starting.
4. Choose a folder, duration, and approximate capture size limit, then select **Start capture**.
5. Select **Stop and restore** or let the duration or size limit end the run. Wait for the status to show completion before closing the window.

The capture is saved as a PCAP file. When launched with `sudo` from a user account, a completed capture in that user's home directory is returned to that user. Capture files can contain sensitive data. Keep them private.

## Troubleshoot network detection

The **Network** menu lists Ethernet-style interfaces that are marked UP and have an IPv4 address and subnet. It can list and scan a subnet even when no gateway is available. **Start capture** stays disabled until the selected interface has a directly reachable IPv4 default gateway on that subnet.

If the interface or gateway is missing, check Kali's network state in a terminal:

```bash
ip -br -4 addr
ip -4 route show default
```

The first command should show an IPv4 address and prefix for the intended interface. The second should show a `default via ... dev ...` route through that interface, with the gateway in its subnet. Connect Kali to the same IPv4 LAN as the target, then select **Reload network**. If **Gateway** still shows **Not found**, scanning can continue, but capture cannot start.

If Kali shows a valid address and default route but the GUI still shows no interface, update from GitHub using the install block above and reopen the GUI. If it persists, collect the output of `ip -j -4 route show default`, `ip -j -4 addr show`, and `ip -j -4 link show` when reporting the issue.

## Scope and verification

The capture includes IPv4 packets sent through the selected gateway. Direct traffic to another device on the same subnet and IPv6 traffic are outside this method. TLS and VPN payloads stay encrypted. ARP changes can be detected on the network.

The shell script restores its added firewall rules and the IPv4 forwarding and redirect settings it changes. Changing IPv4 forwarding can also reset other kernel IPv4 settings, so check any custom network configuration afterward. After a demo, verify that the selected device can still reach its gateway and that the PCAP contains the expected packets. Existing firewall rules or Wi-Fi client isolation can prevent this workflow from working.

The GUI and helper tests do not replace a live Kali and device acceptance test.
