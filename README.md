# Kooshking Umbrel Community App Store

A community Umbrel app store. It currently ships four apps:

- **TeslaMate** (`kooshking-teslamate`) — one-click TeslaMate for Umbrel.
- **uFinger** (`kooshking-ufinger`) — a tiny Fing-like scanner for your local network.
- **OnlineWiki** (`kooshking-onlinewiki`) — a lightweight self-hosted wiki with WYSIWYG editing and flat-file storage.
- **BookOrbit** (`kooshking-bookorbit`) — a self-hosted library and reading platform for ebooks, audiobooks and comics.

## Add this store to Umbrel

1. Open the **App Store** in umbrelOS.
2. Click the **⋯** menu (top right) → **Community App Stores**.
3. Add the store URL: `https://github.com/kooshking123/umbrel-app-store`
4. Open the **Kooshking** store and install the app you want (TeslaMate, uFinger, OnlineWiki or BookOrbit).

Community app stores are not verified or vetted by the Umbrel team.
Review the source in this repository before installing, as with any
community store.

## TeslaMate (`kooshking-teslamate`)

<img src="kooshking-teslamate/icon.png" alt="TeslaMate app icon" width="160">

**One-click TeslaMate for Umbrel.** If you run umbrelOS and drive a Tesla,
this is the no-Docker-Compose route: add the store once, install from the
Umbrel dashboard, and you get the full TeslaMate stack — TeslaMate,
PostgreSQL, Grafana dashboards and Mosquitto — with your driving,
charging and battery data staying on your own Umbrel instead of in
someone else's cloud.

TeslaMate is a self-hosted data logger for Tesla vehicles: it records drives,
charges, state changes and positions into PostgreSQL and ships Grafana
dashboards for efficiency, battery degradation, charging cost and vampire
drain. This repository only *packages* TeslaMate for Umbrel; TeslaMate itself
is by teslamate-org and is licensed AGPL-3.0
(see https://github.com/teslamate-org/teslamate).

### First run

1. Open TeslaMate from the Umbrel dashboard (served through Umbrel's app
   proxy, so your Umbrel login protects it).
2. Sign in with a Tesla API access token and refresh token, generated
   beforehand with a token app such as Tesla Auth
   (https://docs.teslamate.org/docs/installation/tokens). TeslaMate never
   asks for your Tesla password.
3. Open Grafana on port 3000 of your Umbrel device and change its default
   `admin` / `admin` login immediately.
4. In TeslaMate, go to Settings → URLs and set the Web App URL to the
   address you open TeslaMate at from the Umbrel dashboard, and the
   Dashboards URL to your Grafana address (for example
   `http://<your-umbrel-ip>:3000`), so the links between TeslaMate and
   Grafana work.

Grafana takes several minutes on its first run while it runs its database
migrations (about six minutes observed on a typical Umbrel). If port 3000
does not answer immediately after install, wait before assuming something
is wrong — see Troubleshooting below.

### How it is wired

- TeslaMate (port 4000) is fronted by Umbrel's `app_proxy`.
- Grafana (port 3000) is published directly, because Umbrel's app proxy
  fronts a single port per app. Grafana therefore does **not** sit behind
  your Umbrel login: change its admin password on first use and, if you
  expose your Umbrel beyond your home network, put Grafana behind your own
  access control. This is the main design trade-off in this package and is
  called out here rather than hidden.
- PostgreSQL and Mosquitto run as companion containers; their data lives
  under the app's Umbrel data directory, mounted with short-syntax bind
  mounts so Docker creates the directories on first install.
- TeslaMateApi (port 8080) is published directly, like Grafana, for
  companion apps such as MateDroid (Android) that read TeslaMate data over
  a REST API: point the app at `http://<your-umbrel-ip>:8080`. TeslaMate
  itself has no public API, so this separate service
  (tobiasehlert/teslamateapi) reads the same PostgreSQL database and MQTT
  broker. Vehicle commands are not enabled, so it is read-only. Its read
  endpoints have no login of their own: any device on your home network
  can read your car data from it, so do not expose port 8080 beyond your
  home network.
- Grafana starts as root: Umbrel's bind-mounted data directories are
  created owned by root, and Grafana's entrypoint then fixes the data
  directory's ownership to the grafana user and drops privileges. Running
  Grafana as UID 1000 or its image default 472 cannot write to a
  root-owned bind mount and crash-loops (see Troubleshooting).
- The TeslaMate encryption key and the database password are derived on
  the installing device from Umbrel's per-app seed (`exports.sh`). They are
  not in this repository and are never transmitted anywhere.
- All images are pinned by digest for the shipped version (TeslaMate
  4.4.0). Updating to a newer TeslaMate means updating the version in
  `umbrel-app.yml` and the pinned digests in `docker-compose.yml` together.

### Migrating from a standalone TeslaMate install

Installing this app starts with an empty database. If you already run
TeslaMate via plain Docker Compose, migrate your history deliberately —
TeslaMate cannot backfill drives or charges from Tesla's API for periods
it was not logging. The procedure that was used successfully for this
package:

1. Back up first: take a PostgreSQL dump of the old database (for
   example with `pg_dump`) and keep the old stack's compose file, data
   volumes and environment file untouched as a rollback safety net.
2. Stop the old stack (without deleting its volumes).
3. Install this app from the Kooshking store and let it finish, but do
   **not** sign in to the new TeslaMate yet.
4. Stop the new app's `teslamate` container only, so nothing writes to
   its database during the restore.
5. Empty the new database, dropping **both** schemas — `public` and
   TeslaMate's `private` schema, which holds the tokens table. Dropping
   only `public` leaves the old tokens table behind and the restore will
   fail on it (see Troubleshooting).
6. Restore the dump into the new app's database and check it for errors
   and for sensible row counts (cars, drives, charges, positions).
7. Start the new app's `teslamate` container again.
8. **Sign in again with your token app.** Tokens from the old install
   were encrypted under the old install's encryption key, which the new
   app does not share, so TeslaMate will report `not_signed_in` until you
   provide a fresh token pair. This is expected, not a restore failure.
9. Grafana in the new app is fresh: log in with `admin` / `admin`,
   change the password, and re-set TeslaMate Settings → URLs as in
   First run above.

Only once the new app is verified working (car visible, history present,
both UIs serving) should the old volumes be deleted.

### Troubleshooting

- **Install fails with exit code 1.** An early version of this package
  used long-syntax bind mounts with `create_host_path: false`, and Umbrel
  never created the data directories, so Docker refused with "bind source
  path does not exist". The current package uses short-syntax mounts,
  which create the directories automatically. If you hit this on an old
  store copy, remove and re-add the store (or wait for Umbrel to refresh
  its local store copy) and install again.
- **Grafana crash-loops with "GF_PATHS_DATA is not writable".** This was
  the package running Grafana as UID 1000 against a root-owned bind
  mount. The current package starts Grafana as root (see How it is
  wired). If you installed the old version, update the app, or as a
  one-off fix run
  `sudo chown -R 1000:1000 ~/umbrel/app-data/kooshking-teslamate/data/grafana`
  on your Umbrel and let Grafana restart.
- **Grafana does not answer on port 3000 right after install.** Wait.
  First-run migrations take several minutes; Grafana only starts
  listening once they finish. Check the container's logs for
  "HTTP Server Listen" before concluding it is broken.
- **TeslaMate reports `not_signed_in` after a migration.** Expected:
  re-sign in with a fresh token pair (step 8 above). The restored token
  row cannot be decrypted under the new app's key.
- **Dashboard links open in the wrong browser profile (Edge).** If you
  run several Edge profiles, the `umbrel` hostname in Settings → URLs
  can be associated by Edge with a different profile, so clicking a
  dashboard link opens a new window in that profile instead of a new tab
  in the one you are using. Pointing the URLs at your Umbrel's LAN IP
  address instead (for example `http://192.168.0.116:4000` and
  `http://192.168.0.116:3000`) avoids the hostname-to-profile
  association and opens the link as a new tab in the same browser.
- **Uninstalling the app removes its data.** The app's database lives
  under its Umbrel data directory, so uninstalling deletes it. Back up
  with a database dump first if you want to keep your history.

### Status

Verified end to end on 3 November 2026 on the author's Umbrel: a clean
install from the published store via the App Store UI (all four
containers up, database healthy, TeslaMate serving through Umbrel's app
proxy, Grafana serving its login page with no manual fix and no
permission errors), followed by a successful database restore from a
standalone TeslaMate install (1 car, 7 positions) and a fresh token
sign-in. Earlier install attempts on the same day found and fixed the
two issues documented in Troubleshooting (bind-mount creation and
Grafana permissions); both fixes are in the published package.

Published 3 November 2026 at https://github.com/kooshking123/umbrel-app-store.
The app icon is the Model 3 outline logo, kept as `icon.png` in the app folder
(`kooshking-teslamate/icon.png`) and referenced from the app manifest.

## uFinger (`kooshking-ufinger`)

<img src="kooshking-ufinger/icon.png" alt="uFinger app icon" width="160">

**A tiny Fing-like scanner for your local network, running on your Umbrel.**
uFinger sweeps the LAN with ARP requests to discover every connected
device, then identifies each one purely from on-device signals — MAC
vendor (bundled IEEE OUI database), NetBIOS and mDNS hostnames, SSDP/UPnP
descriptions, web page titles and a light probe of well-known ports. It
is fully standalone: it does not depend on Pi-hole or any other app or
service.

Key features:

- Best-guess friendly name and device type for every device (router,
  computer, phone, tablet, TV / streaming, camera, printer, NAS,
  smart / IoT, miner, game / VR and more), with the reason for each guess
  shown in the UI.
- Open ports listed per device, with service names.
- Rename and reclassify any device in the web UI; your edits are stored
  by MAC address, are never overwritten by later scans, and can be
  reverted to the auto guess at any time.
- A graphical network map page: your gateway in the centre, devices
  grouped and colour-coded by type around it, offline devices dimmed.
- Scans on start and every 15 minutes (plus a "Scan now" button); device
  history is kept in the app's data folder, so it survives restarts.
- Read-only: uFinger never changes any network or device setting. It
  runs with host networking and the `NET_RAW` capability, which ARP
  scanning requires.

### Installing uFinger

Add this store to Umbrel as described above, then install **uFinger**
from the Kooshking store; it serves its web UI on port 8085.

One packaging note: the app's Docker image is **not** published to a
public registry. Because umbreld pulls every image from a registry at
install time, the image is served by a small registry container
running on the Umbrel itself, and the app's compose file references
it as `localhost:5000/ufinger:1.0.15`. On the author's Umbrel that
registry (container `local-registry`, data in the
`local-registry-data` volume) is already running with the image
pushed, so installing from the store just works. To recreate the
setup on a fresh Umbrel, start the registry, then build and push the
image from this repository's app folder on the Umbrel:

```bash
docker run -d --name local-registry --restart always -p 127.0.0.1:5000:5000 -v local-registry-data:/var/lib/registry registry:2
cd ~/umbrel/app-stores/kooshking123-umbrel-app-store-github-32bf1c21/kooshking-ufinger
docker build -t ufinger:1.0.15 .
docker tag ufinger:1.0.15 localhost:5000/ufinger:1.0.15
docker push localhost:5000/ufinger:1.0.15
```

then install (or reinstall) the app from the dashboard.

## OnlineWiki (`kooshking-onlinewiki`)

<img src="kooshking-onlinewiki/icon.png" alt="OnlineWiki app icon" width="160">

**A lightweight self-hosted wiki with WYSIWYG editing and flat-file
storage, running on your Umbrel.** OnlineWiki is David's own wiki
project (https://github.com/kooshking123/OnlineWiki); this repository
only packages it for Umbrel. Pages are written in a TinyMCE WYSIWYG
editor and stored as flat JSON files — there is no database to run or
back up, and no Redis is needed, because sessions use the app's
built-in file store.

Key features:

- WYSIWYG page editing (TinyMCE 7) with page hierarchy, tags and
  duplicate-title guards.
- Document uploads with a real folder hierarchy, plus orphan/dangling
  upload detection and repair.
- Role-based access (reader / editor / administrator), per-user
  light/dark theme, custom site logo and site settings.
- Live search across pages and uploads.

### Installing OnlineWiki

Add this store to Umbrel as described above, then install
**OnlineWiki** from the Kooshking store; it is served through Umbrel's
app proxy on port 8090.

**First sign-in:** use the local administrator account — username
`wikiadmin`, with the password shown in the app's credentials in the
Umbrel dashboard. Umbrel derives that password on your device from its
per-app seed; it is not stored in this repository. (The account is not
called `admin` because OnlineWiki refuses to start in production mode
with the literal default `admin`/`admin` credentials.) LDAP / Active
Directory sign-in is not configured in this package; extra local users
can be created afterwards under Admin → Users. The session secret is
likewise derived on the device (see the app folder's `exports.sh`) —
no secret of any kind is stored in this repository.

**Where the data lives:** everything persistent sits in the app's
Umbrel data directory — `data/` holds the whole wiki (pages, uploads,
avatars, sessions, `users.json`, `settings.json`) and `logs/` holds
the rotated system and audit logs. Uninstalling the app removes its
data directory, so copy `data/` first if you want to keep the wiki.

One packaging note: the app's Docker image is **not** published to a
public registry. Because umbreld pulls every image from a registry at
install time, the image is served by a small registry container
running on the Umbrel itself, and the app's compose file references
it as `localhost:5000/onlinewiki:1.0.1`. The image is built from the
OnlineWiki source repository (this store folder holds only the
packaging: `Dockerfile`, `entrypoint.sh`, `.dockerignore`,
`docker-compose.yml`, `exports.sh`, `umbrel-app.yml`). On the author's
Umbrel the registry (container `local-registry`, data in the
`local-registry-data` volume) is already running with the image
pushed, so installing from the store just works. To recreate the
setup on a fresh Umbrel, start the registry, check out the OnlineWiki
source, copy the packaging files into its root, then build and push:

```bash
docker run -d --name local-registry --restart always -p 127.0.0.1:5000:5000 -v local-registry-data:/var/lib/registry registry:2
git clone https://github.com/kooshking123/OnlineWiki.git
cd OnlineWiki
cp ~/umbrel/app-stores/kooshking123-umbrel-app-store-github-32bf1c21/kooshking-onlinewiki/Dockerfile .
cp ~/umbrel/app-stores/kooshking123-umbrel-app-store-github-32bf1c21/kooshking-onlinewiki/entrypoint.sh .
cp ~/umbrel/app-stores/kooshking123-umbrel-app-store-github-32bf1c21/kooshking-onlinewiki/.dockerignore .
docker build -t onlinewiki:1.0.1 .
docker tag onlinewiki:1.0.1 localhost:5000/onlinewiki:1.0.1
docker push localhost:5000/onlinewiki:1.0.1
```

then install (or reinstall) the app from the dashboard. (The 1.0.1
package was built from OnlineWiki `main` @
`d3fa3850d8ea410ee0f3067c4c8749549f1605a5`.) The app icon is the
open-book logo in the store's shared neon theme style, kept as
`icon.png` in the app folder (`kooshking-onlinewiki/icon.png`) and
referenced from the app manifest.

## BookOrbit (`kooshking-bookorbit`)

<img src="kooshking-bookorbit/icon.png" alt="BookOrbit app icon" width="160">

**A self-hosted library and reading platform for ebooks, PDFs,
audiobooks and comics, running on your Umbrel.** BookOrbit organises
your collection with rich metadata, tracks reading progress across
devices, and reads everything back in the browser - with sync and apps
for iPhone, Apple Watch, Kobo and KOReader, plus an OPDS feed for
reader apps. This repository only *packages* BookOrbit for Umbrel;
BookOrbit itself is by the BookOrbit project and is licensed AGPL-3.0
(see https://github.com/bookorbit/bookorbit).

Key features:

- Built-in web readers for ebooks (EPUB, KEPUB, MOBI, AZW3, FB2), PDFs,
  comics (CBZ, CBR, CB7) and audiobooks (M4B, MP3, M4A, OPUS, OGG, FLAC).
- Reading progress synced across web, iOS, Kobo and KOReader.
- Libraries, metadata management, multiple users and OPDS.

### Installing BookOrbit

Add this store to Umbrel as described above, then install **BookOrbit**
from the Kooshking store; it is served through Umbrel's app proxy on
port 8050.

**First run:** open BookOrbit straight after installing. The Initial
setup page asks you to create the first administrator account:

1. **Username / Full name / Email** - your own details.
2. **Password** - at least 8 characters, with an uppercase letter, a
   lowercase letter and a digit.
3. **Setup token** - enter `bookorbit-setup` in the SETUP TOKEN field
   at the bottom of the form. It must be filled in exactly; submitting
   with that field empty gives "Invalid setup token".
4. Click **Create administrator account**.

Complete setup promptly - the token only gates the one-time wizard and
has no use afterwards. It is a fixed value printed here and in the app
listing because it is not a real credential; the actual secrets (the
PostgreSQL password and the JWT signing secret) are derived on the
installing device from Umbrel's per-app seed (`exports.sh`) and are
not stored in this repository.

**Where the data lives:** everything persistent sits in the app's
Umbrel data directory - `data/books` is the books folder (the library
folder picker starts there), `data/app` holds BookOrbit's own data and
`data/postgres` holds the PostgreSQL (pgvector) database. Uninstalling
the app removes its data directory, so copy `data/` first if you want
to keep the library.

One read-only mount sits alongside the books folder: the whole Umbrel
root at `/books/umbrel-root`. Everything the Umbrel can see is
reachable under it — the home folder (LazyLibrarian's downloads are
picked as `/books/umbrel-root/home/Downloads/books`), the network
shares shared by the Umbrel Files app
(`/books/umbrel-root/network/DISKSTATION.local`, e.g. the NAS `books`
share), and external drives (`/books/umbrel-root/external`).
BookOrbit cannot modify files in this mount.

The package also publishes a direct port, **8051**, alongside the
Umbrel proxy port. The BookOrbit mobile apps cannot pass Umbrel's
app-auth gate, so point them at `http://<your-umbrel-ip>:8051` and sign
in with your BookOrbit account. BookOrbit's own login protects the
port, and it is reachable on your LAN / tailnet only. The web
dashboard keeps using the proxy port as usual.

Both container images (BookOrbit 3.10.0 and pgvector/pgvector:pg18) are
published images pinned by digest in `docker-compose.yml`; updating to
a newer BookOrbit means updating the version in `umbrel-app.yml` and
the pinned digests together.
