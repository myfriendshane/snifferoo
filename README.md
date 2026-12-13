# Kali local traffic capture demo

This desktop tool scans an owned IPv4 network, lists responding devices by IP address, MAC address, and vendor, and lets you select one for a timed packet capture. The selected device and gateway must share Kali's local network.

## Setup on Kali

Keep `kali_mitm_gui.py`, `kali_mitm_core.py`, and `kali-mitm-demo.sh` in one directory. Install the required Kali packages if they are absent.

```bash
sudo apt install python3-tk arp-scan dsniff tcpdump iptables
```

Launch from a Kali desktop session.

```bash
sudo --preserve-env=DISPLAY,XAUTHORITY,WAYLAND_DISPLAY,XDG_RUNTIME_DIR \
  /usr/bin/python3 -Es ./kali_mitm_gui.py
```

The GUI runs as root so it can scan with ARP and stop the privileged capture process reliably. Use a dedicated Kali demo machine. On a desktop that blocks root GUI windows, the command will report a display error.

## Use

1. Check the interface, Kali address, subnet, and gateway shown at the top.
2. Scan the network. Large subnets need an extra confirmation because the scan may take several minutes.
3. Select the intended device by IP and MAC address. The GUI checks its MAC address again before starting.
4. Choose a folder, duration, and approximate capture size limit, then select **Start capture**.
5. Select **Stop and restore** or let the duration or size limit end the run. Wait for the status to show completion before closing the window.

The capture is saved as a PCAP file. When launched with `sudo` from a user account, a completed capture in that user's home directory is returned to that user. Capture files can contain sensitive data. Keep them private.

## Scope and verification

The capture includes IPv4 packets sent through the selected gateway. Direct traffic to another device on the same subnet and IPv6 traffic are outside this method. TLS and VPN payloads stay encrypted. ARP changes can be detected on the network.

The shell script restores its added firewall rules and the IPv4 forwarding and redirect settings it changes. Changing IPv4 forwarding can also reset other kernel IPv4 settings, so check any custom network configuration afterward. After a demo, verify that the selected device can still reach its gateway and that the PCAP contains the expected packets. Existing firewall rules or Wi-Fi client isolation can prevent this workflow from working.

The GUI and helper tests do not replace a live Kali and device acceptance test.
