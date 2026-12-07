# OnlineWiki

A lightweight, self-hosted collaborative wiki for Umbrel — David's own
[OnlineWiki](https://github.com/kooshking123/OnlineWiki) project,
packaged for the Kooshking app store. Pages are written in a TinyMCE
WYSIWYG editor and stored as flat JSON files: there is no database to
run or back up, and no Redis is needed (sessions use the app's built-in
file store).

Features:

- WYSIWYG page editing (TinyMCE 7) with page hierarchy, tags and
  duplicate-title guards.
- Document uploads with a real folder hierarchy, plus orphan/dangling
  upload detection and repair.
- Role-based access: reader / editor / administrator.
- Per-user light/dark theme, custom site logo and site settings in the
  admin UI.
- Live search across pages and uploads.

## First run

1. Install **OnlineWiki** from the Kooshking store and open it from the
   Umbrel dashboard (it is served through Umbrel's app proxy on
   port 8090).
2. Sign in with the local administrator account:
   - **Username:** `wikiadmin`
   - **Password:** the one shown in the app's credentials in the Umbrel
     dashboard. Umbrel derives it on this device from its per-app seed
     (the manifest sets `deterministicPassword: true`, and the compose
     file passes that same value to the app as its admin password) —
     it is not stored in this repository.
3. Create more local users, if you want them, under **Admin → Users**.

The username is `wikiadmin` rather than `admin` on purpose: OnlineWiki
refuses to start in production mode with the literal default
`admin`/`admin` credentials, so the packaged account uses a different
name and a strong device-derived password.

LDAP / Active Directory sign-in is **not** configured in this package —
only the local admin and local user accounts work. The session secret
is likewise derived on the device (see `exports.sh`); no secret of any
kind is stored in this repository.

## Where the data lives

Everything persistent is inside the app's Umbrel data directory
(`${APP_DATA_DIR}`):

- `data/` → mounted as `/data` in the container (`DATA_DIR`). This one
  folder holds the whole wiki: `pages/`, `uploads/`, `avatars/`,
  `logos/`, `sessions/`, `users.json` and `settings.json`. Back up
  this folder and you have backed up the wiki.
- `logs/` → mounted as `/logs` (`LOG_DIR`): per-instance system and
  audit logs, rotated daily.

Uninstalling the app removes its data directory, so take a copy of
`data/` first if you want to keep the wiki.

## Image

The Umbrel app references a locally built image,
`localhost:5000/onlinewiki:1.0.0` — it is not published to a public
registry. Because umbreld pulls every image from a registry at install
time, the image is served by a small registry container running on the
Umbrel itself (container `local-registry`, `127.0.0.1:5000`, data in
the `local-registry-data` volume). On the author's Umbrel that registry
is already running with the image pushed, so installing from the store
just works.

The image is built from the OnlineWiki source repository (this folder
only holds the packaging). To rebuild it on the Umbrel:

```bash
# 1. Check out the app source (the 1.0.0 package was built from
#    main @ 4f509168e0b48a5295a2609433fcc549176efac8)
git clone https://github.com/kooshking123/OnlineWiki.git
cd OnlineWiki

# 2. Copy the packaging files from this app folder into the checkout root
cp <path-to>/kooshking-onlinewiki/Dockerfile .
cp <path-to>/kooshking-onlinewiki/entrypoint.sh .
cp <path-to>/kooshking-onlinewiki/.dockerignore .

# 3. Build, tag and push to the local registry
docker build -t onlinewiki:1.0.0 .
docker tag onlinewiki:1.0.0 localhost:5000/onlinewiki:1.0.0
docker push localhost:5000/onlinewiki:1.0.0
```

then install (or reinstall) the app from the dashboard.

## Configuration (environment variables)

Set in `docker-compose.yml`; the defaults are the packaged ones.

| Variable | Packaged value | Meaning |
| --- | --- | --- |
| `NODE_ENV` | `umbrel` | Deliberately not `production`: in production mode the app marks its session cookie `Secure`, which browsers will not send over Umbrel's plain-HTTP LAN access, so sign-in would never stick (verified in testing). The `umbrel` value keeps generic error pages; the production guard's purpose is preserved because the session secret and admin password are strong device-derived values, never defaults |
| `PORT` | `3000` | App HTTP port inside the container (the app proxy fronts it on 8090) |
| `DATA_DIR` | `/data` | The single folder holding all wiki state |
| `LOG_DIR` | `/logs` | System + audit logs (kept out of `DATA_DIR`) |
| `SESSION_MODE` | `single` | File-based sessions in `DATA_DIR/sessions`; no Redis |
| `SESSION_SECRET` | device-derived (`exports.sh`) | Signs session cookies; generated on the installing Umbrel |
| `LOCAL_ADMIN_USERNAME` | `wikiadmin` | Local administrator fallback account |
| `LOCAL_ADMIN_PASSWORD` | Umbrel's `${APP_PASSWORD}` | Same device-derived password the dashboard shows |
