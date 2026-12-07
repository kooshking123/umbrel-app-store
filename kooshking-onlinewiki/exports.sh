# Secrets for the OnlineWiki Umbrel app, derived from Umbrel's per-app seed.
# Nothing secret is stored in this repository: these values are generated on
# the installing Umbrel device and never leave it.
#
# The local admin password is NOT derived here: the app manifest sets
# deterministicPassword: true, and docker-compose.yml passes Umbrel's
# ${APP_PASSWORD} (the same device-derived value the dashboard displays in
# the app's credentials) as LOCAL_ADMIN_PASSWORD.
export APP_KOOSHKING_ONLINEWIKI_SESSION_SECRET="$(derive_entropy "env-${app_entropy_identifier}-SESSION_SECRET")"
