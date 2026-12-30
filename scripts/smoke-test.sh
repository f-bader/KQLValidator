#!/usr/bin/env bash
set -euo pipefail

base_url="${1:?usage: smoke-test.sh BASE_URL [CUSTOM_TABLE CUSTOM_FUNCTION]}"
base_url="${base_url%/}"
custom_table="${2:-}"
custom_function="${3:-}"

curl_timeout=(--connect-timeout 10 --max-time 30)
curl --fail --silent --show-error "${curl_timeout[@]}" --output /dev/null "$base_url/health/live"
curl --fail --silent --show-error "${curl_timeout[@]}" --output /dev/null "$base_url/health/ready"
curl --fail --silent --show-error "${curl_timeout[@]}" --output /dev/null "$base_url/openapi/v1.json"

response="$(curl --fail --silent --show-error "${curl_timeout[@]}" \
  --header 'content-type: application/json' \
  --data '{"query":"BehaviorInfo | invoke GetFirstSeenBehaviors() | project Timestamp, BehaviorId, Insights","environment":"xdr","profile":"hunting"}' \
  "$base_url/api/v1/validate")"

if command -v jq >/dev/null 2>&1; then
  jq --exit-status '.valid == true and (.outputColumns | any(.name == "Insights"))' <<<"$response" >/dev/null
else
  grep -q '"valid":true' <<<"$response"
fi

initialize="$(curl --fail --silent --show-error "${curl_timeout[@]}" \
  --header 'accept: application/json, text/event-stream' \
  --header 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke-test","version":"1.0"}}}' \
  "$base_url/mcp")"
grep -q 'kql-validator' <<<"$initialize"

if [[ -n "$custom_table" || -n "$custom_function" ]]; then
  [[ -n "$custom_table" && -n "$custom_function" ]] || {
    echo 'CUSTOM_TABLE and CUSTOM_FUNCTION must be supplied together.' >&2
    exit 64
  }
  curl --fail --silent --show-error "${curl_timeout[@]}" --output /dev/null \
    "$base_url/api/v1/environments/xdr/tables/$custom_table"
  curl --fail --silent --show-error "${curl_timeout[@]}" --output /dev/null \
    "$base_url/api/v1/environments/xdr/functions/$custom_function"
  custom_response="$(curl --fail --silent --show-error "${curl_timeout[@]}" \
    --header 'content-type: application/json' \
    --data "{\"query\":\"$custom_table | take 1\",\"environment\":\"xdr\",\"profile\":\"general\"}" \
    "$base_url/api/v1/validate")"
  if command -v jq >/dev/null 2>&1; then
    jq --exit-status '.valid == true' <<<"$custom_response" >/dev/null
  else
    grep -q '"valid":true' <<<"$custom_response"
  fi
fi

echo "REST, OpenAPI, health, validation, MCP, and optional catalog smoke tests passed for $base_url"
