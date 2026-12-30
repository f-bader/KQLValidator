#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

: "${AZURE_SUBSCRIPTION_ID:?Set AZURE_SUBSCRIPTION_ID}"
: "${AZURE_RESOURCE_GROUP:?Set AZURE_RESOURCE_GROUP}"
: "${AZURE_ACR_NAME:?Set AZURE_ACR_NAME to a globally unique registry name}"

AZURE_LOCATION="${AZURE_LOCATION:-westeurope}"
AZURE_APP_NAME="${AZURE_APP_NAME:-kql-validator-lab}"
if [[ -n "${AZURE_CUSTOM_DOMAIN:-}" || -n "${AZURE_MANAGED_CERTIFICATE_NAME:-}" ]]; then
  : "${AZURE_CUSTOM_DOMAIN:?Set AZURE_CUSTOM_DOMAIN when AZURE_MANAGED_CERTIFICATE_NAME is set}"
  : "${AZURE_MANAGED_CERTIFICATE_NAME:?Set AZURE_MANAGED_CERTIFICATE_NAME when AZURE_CUSTOM_DOMAIN is set}"
fi
custom_schema_enabled=false
if [[ -n "${CUSTOM_SCHEMA_PATH:-}" ]]; then
  custom_schema_enabled=true
  : "${AZURE_STORAGE_ACCOUNT_NAME:?Set AZURE_STORAGE_ACCOUNT_NAME to a globally unique storage account name when CUSTOM_SCHEMA_PATH is set}"
  AZURE_SCHEMA_SHARE_NAME="${AZURE_SCHEMA_SHARE_NAME:-schema-catalog}"
  [[ -f "$CUSTOM_SCHEMA_PATH" ]] || { echo "Catalog file does not exist: $CUSTOM_SCHEMA_PATH" >&2; exit 64; }
fi
image_tag="$(git rev-parse --short=12 HEAD)"
source_revision="$(git rev-parse HEAD)"
image_name="kql-validator:$image_tag"
version="${VERSION:-$(git describe --tags --match 'v*' --abbrev=0 2>/dev/null | sed 's/^v//' || true)}"
version="${version:-0.0.0-lab}"

az account set --subscription "$AZURE_SUBSCRIPTION_ID"
az group show --name "$AZURE_RESOURCE_GROUP" >/dev/null

# This bootstrap is deliberately separate from the app revision so a retry after an
# image build or catalog update does not recreate the foundation resources.
foundation_parameters=(
  appName="$AZURE_APP_NAME"
  location="$AZURE_LOCATION"
  registryName="$AZURE_ACR_NAME"
)
main_parameters=(
  appName="$AZURE_APP_NAME"
  location="$AZURE_LOCATION"
  registryName="$AZURE_ACR_NAME"
  managedEnvironmentName="${AZURE_APP_NAME}-env"
  customDomainName="${AZURE_CUSTOM_DOMAIN:-}"
  managedCertificateName="${AZURE_MANAGED_CERTIFICATE_NAME:-}"
)
smoke_test_parameters=()

if [[ "$custom_schema_enabled" == true ]]; then
  foundation_parameters+=(
    customSchemaEnabled=true
    storageAccountName="$AZURE_STORAGE_ACCOUNT_NAME"
    schemaShareName="$AZURE_SCHEMA_SHARE_NAME"
  )
  main_parameters+=(
    customSchemaEnabled=true
    storageAccountName="$AZURE_STORAGE_ACCOUNT_NAME"
    schemaShareName="$AZURE_SCHEMA_SHARE_NAME"
  )
  if [[ -n "${CUSTOM_SMOKE_TEST_TABLE:-}" || -n "${CUSTOM_SMOKE_TEST_FUNCTION:-}" ]]; then
    : "${CUSTOM_SMOKE_TEST_TABLE:?Set CUSTOM_SMOKE_TEST_TABLE when CUSTOM_SMOKE_TEST_FUNCTION is set}"
    : "${CUSTOM_SMOKE_TEST_FUNCTION:?Set CUSTOM_SMOKE_TEST_FUNCTION when CUSTOM_SMOKE_TEST_TABLE is set}"
    smoke_test_parameters=("$CUSTOM_SMOKE_TEST_TABLE" "$CUSTOM_SMOKE_TEST_FUNCTION")
  elif command -v jq >/dev/null 2>&1; then
    smoke_table="$(jq -r '(.common.tables[0].name // .environments.xdr.tables[0].name // empty)' "$CUSTOM_SCHEMA_PATH")"
    smoke_function="$(jq -r '(.common.functions[0].name // .environments.xdr.functions[0].name // empty)' "$CUSTOM_SCHEMA_PATH")"
    if [[ -n "$smoke_table" && -n "$smoke_function" ]]; then
      smoke_test_parameters=("$smoke_table" "$smoke_function")
    fi
  fi
  schema_overlay_hash="$(sha256sum "$CUSTOM_SCHEMA_PATH" | awk '{print $1}')"
  main_parameters+=(schemaOverlayHash="$schema_overlay_hash")
fi

az deployment group create \
  --resource-group "$AZURE_RESOURCE_GROUP" \
  --template-file infra/foundation.bicep \
  --parameters "${foundation_parameters[@]}" \
  >/dev/null

registry_server="$(az acr show --resource-group "$AZURE_RESOURCE_GROUP" --name "$AZURE_ACR_NAME" --query loginServer --output tsv)"

az acr build \
  --resource-group "$AZURE_RESOURCE_GROUP" \
  --registry "$AZURE_ACR_NAME" \
  --image "$image_name" \
  --build-arg "SOURCE_REVISION=$source_revision" \
  --build-arg "VERSION=$version" \
  --file Dockerfile \
  .

image_digest="$(az acr manifest show-metadata \
  --registry "$AZURE_ACR_NAME" \
  --name "$image_name" \
  --query digest \
  --output tsv)"

if [[ "$custom_schema_enabled" == true ]]; then
  AZURE_STORAGE_KEY="$(az storage account keys list \
    --resource-group "$AZURE_RESOURCE_GROUP" \
    --account-name "$AZURE_STORAGE_ACCOUNT_NAME" \
    --query '[0].value' \
    --output tsv)"
  export AZURE_STORAGE_KEY
  az storage file upload \
    --account-name "$AZURE_STORAGE_ACCOUNT_NAME" \
    --share-name "$AZURE_SCHEMA_SHARE_NAME" \
    --source "$CUSTOM_SCHEMA_PATH" \
    --path custom-schema.json \
    --overwrite true \
    >/dev/null
  unset AZURE_STORAGE_KEY
fi

main_parameters+=(image="$registry_server/kql-validator@$image_digest")
deployment="$(az deployment group create \
  --resource-group "$AZURE_RESOURCE_GROUP" \
  --template-file infra/main.bicep \
  --parameters "${main_parameters[@]}" \
  --query properties.outputs.url.value \
  --output tsv)"

curl --fail --silent --show-error --retry 30 --retry-delay 2 --retry-connrefused --retry-all-errors \
  --connect-timeout 10 --max-time 15 --retry-max-time 120 --output /dev/null "${deployment%/}/health/ready"
"$repo_root/scripts/smoke-test.sh" "$deployment" "${smoke_test_parameters[@]}"
echo "Azure lab deployment passed: $deployment"
