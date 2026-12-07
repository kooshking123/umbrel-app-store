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

- `/` — device table: IP, name, class (+reason), location, open ports
  with service names, MAC, vendor, first/last seen, status. For
  multi-homed devices (e.g. Ethernet + Wi-Fi) the IP cell shows the
  primary address - chosen with help from the kernel neighbour table -
  with any other observed addresses as a subtle "also" line beneath
  it. Web ports
  (HTTP, HTTPS and Synology DSM) are clickable links that open the
  device's web UI in a new browser tab. Columns are sortable (click a
  header) and the table can be filtered by free-text search (which also
  matches the location text), device type and status. The table is
  decluttered: data cells show data only, and clicking a device's
  name, class or location opens its inline editor (Save/Cancel, plus
  Revert/Clear where they apply); the location editor is a combobox -
  pick a location already in use or type a new one to add it to the
  remembered list. Edits are keyed by MAC, persist
  across scans and restarts.
- `/map` — server-rendered SVG network map: gateway in the centre,
  devices grouped and colour-coded by class around it. Panels are sized
  to fit full device names and auto-decluttered so they never overlap;
  they can also be dragged to arrange them by hand (positions persist
  per device, and a Reset layout button restores the automatic layout).

Both pages have a Light / Dark / System theme switcher: System (the
default) follows the browser/OS appearance and switches live, while an
explicit Light or Dark choice is remembered across pages and reloads.

Scans run on start and every 15 minutes; history is kept in the app data
folder (`devices.json`).

## Image

The Umbrel app references a locally built image, `ufinger:1.0.7` (it is not
published to a public registry). Build it on the Umbrel from this folder:

```bash
docker build -t ufinger:1.0.7 .
```

## Configuration (environment variables)

| Variable | Default | Meaning |
| --- | --- | --- |
| `UFINGER_PORT` | `8085` | Web UI port (host networking) |
| `UFINGER_SUBNET` | `192.168.0.0/24` | Subnet used to pick the scan interface |
| `UFINGER_SCAN_INTERVAL` | `900` | Seconds between automatic scans |
| `UFINGER_DATA_DIR` | `/data` | Where `devices.json` is stored |
