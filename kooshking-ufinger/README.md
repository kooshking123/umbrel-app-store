# uFinger

A tiny Fing-like local-network scanner for Umbrel — fully standalone, with
no dependency on any other app or service. It ARP-scans the LAN and
identifies each device from on-device signals only:

- MAC vendor (bundled IEEE OUI database)
- NetBIOS (NBSTAT) and mDNS hostnames
- SSDP/UPnP friendly name / model / manufacturer
- HTTP(S) page titles
- A light probe of well-known TCP ports (also shown in the UI)

From those signals it makes a best-guess friendly name and device type
(Router, Computer, Phone, Tablet, TV / Streaming, Camera, Printer, NAS,
Smart / IoT, Miner, Game / VR, Network, Unknown) and records the reason
for the guess.

Pages:

- `/` — device table: IP, name, class (+reason), open ports with service
  names, MAC, vendor, first/last seen, status. Devices can be renamed and
  reclassified inline; edits are keyed by MAC, persist across scans and
  restarts, and can be reverted to the auto guess.
- `/map` — server-rendered SVG network map: gateway in the centre,
  devices grouped and colour-coded by class around it.

Scans run on start and every 15 minutes by default; the interval can be
changed in the web UI (Devices page, next to the Scan now button) and is
remembered across restarts. Both pages show the last and next scan
times. A device's best discovered name is remembered too: going offline
(or a scan with weak signals) never replaces it with a generic guess.
History is kept in the app data folder (`devices.json`).

## Image

The Umbrel app references a locally built image, `ufinger:1.0.12` (it is not
published to a public registry). Build it on the Umbrel from this folder:

```bash
docker build -t ufinger:1.0.12 .
```

## Configuration (environment variables)

| Variable | Default | Meaning |
| --- | --- | --- |
| `UFINGER_PORT` | `8085` | Web UI port (host networking) |
| `UFINGER_SUBNET` | `192.168.0.0/24` | Subnet used to pick the scan interface |
| `UFINGER_SCAN_INTERVAL` | `900` | Default seconds between automatic scans (a value set in the web UI takes precedence and persists) |
| `UFINGER_DATA_DIR` | `/data` | Where `devices.json` is stored |
