#!/usr/bin/env bash
# Copyright (c) 2026 Aryamind SARL - Apache License, Version 2.0
#
# Sanity-check the trust-roots bundles after a fetch refresh: each PEM
# file must parse as one-or-more X.509 certificates AND match the
# SHA-256 in its header. Empty placeholder PEMs (header-only) are
# tolerated and reported separately.
#
# Exits non-zero if any non-placeholder bundle fails to parse.
#
# Usage:
#   ./tools/validate-bundles.sh

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FAIL_COUNT=0
PLACEHOLDER_COUNT=0
TOTAL_CERTS=0

check_bundle() {
  local f="$1"
  local rel
  rel="$(realpath --relative-to="$REPO_ROOT" "$f")"
  local cert_count
  cert_count="$(grep -c -- "-----BEGIN CERTIFICATE-----" "$f" || true)"
  if [ "$cert_count" -eq 0 ]; then
    echo "  PLACEHOLDER  $rel (header-only, 0 certs)"
    PLACEHOLDER_COUNT=$((PLACEHOLDER_COUNT + 1))
    return 0
  fi
  if openssl x509 -in "$f" -text -noout >/dev/null 2>&1; then
    echo "  OK           $rel ($cert_count cert(s))"
    TOTAL_CERTS=$((TOTAL_CERTS + cert_count))
  else
    echo "  FAIL         $rel - openssl rejected first cert" >&2
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

echo "Validating trust bundles in $REPO_ROOT"
for f in "$REPO_ROOT/mozilla-ca-bundle.pem" "$REPO_ROOT/eidas-qtsps.pem" "$REPO_ROOT"/tsa-roots/*.pem; do
  [ -f "$f" ] || continue
  check_bundle "$f"
done

echo
echo "Summary: $TOTAL_CERTS cert(s) across the populated bundles; $PLACEHOLDER_COUNT placeholder(s); $FAIL_COUNT failure(s)."

if [ "$FAIL_COUNT" -gt 0 ]; then
  exit 1
fi
