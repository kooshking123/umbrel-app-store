# Secrets for the BookOrbit Umbrel app, derived from Umbrel's per-app seed.
# Nothing secret is stored in this repository: these values are generated on
# the installing Umbrel device and never leave it.
export APP_KOOSHKING_BOOKORBIT_POSTGRES_PASSWORD="$(derive_entropy "env-${app_entropy_identifier}-POSTGRES_PASSWORD" | head -c48)"
export APP_KOOSHKING_BOOKORBIT_JWT_SECRET="$(derive_entropy "env-${app_entropy_identifier}-JWT_SECRET" | head -c64)"
