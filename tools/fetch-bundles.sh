#!/usr/bin/env bash
# Copyright (c) 2026 Aryamind SARL — Apache License, Version 2.0
#
# Fetch trust-anchor bundles for the carvetrace-trust-roots repository. Run
# this script manually at the start of a refresh cycle; the script does NOT
# auto-run in CI (trust-anchor decisions are operator decisions, see README).
#
# Each bundle gets a header comment with the upstream URL, fetch date, and
# SHA-256 of the file at fetch time so an auditor can reproduce the snapshot.
#
# Usage:
#   ./tools/fetch-bundles.sh
#
# Requires: curl, openssl, awk. No Java / Python / Rust toolchain needed.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FETCH_DATE="$(date -u +%Y-%m-%d)"

write_header() {
  local out_file="$1" source_url="$2" tmp_pem="$3"
  local sha
  sha="$(openssl dgst -sha256 "$tmp_pem" | awk '{print $NF}')"
  {
    echo "# Source: $source_url"
    echo "# Fetched: $FETCH_DATE"
    echo "# SHA-256: $sha"
    cat "$tmp_pem"
  } > "$out_file"
}

fetch_pem() {
  local source_url="$1" out_path="$2"
  local tmp
  tmp="$(mktemp)"
  echo "fetching $source_url -> $out_path"
  if curl -fsSL --max-time 30 "$source_url" -o "$tmp"; then
    # Auto-detect DER and convert to PEM. PEM files contain "-----BEGIN"
    # somewhere in their content; DER files are pure binary.
    if ! grep -q -- "-----BEGIN" "$tmp"; then
      local pem
      pem="$(mktemp)"
      if openssl x509 -inform DER -in "$tmp" -out "$pem" 2>/dev/null; then
        mv "$pem" "$tmp"
      else
        echo "  WARNING — content is neither PEM nor parseable DER; saving as-is" >&2
        rm -f "$pem"
      fi
    fi
    write_header "$out_path" "$source_url" "$tmp"
    echo "  OK ($(wc -c < "$out_path") bytes)"
  else
    echo "  FAILED — leaving $out_path untouched. Re-run the script when network is available." >&2
    rm -f "$tmp"
    return 1
  fi
  rm -f "$tmp"
}

mkdir -p "$REPO_ROOT/tsa-roots"

# Mozilla CA bundle — curl.se mirror, updated approximately monthly.
fetch_pem "https://curl.se/ca/cacert.pem" "$REPO_ROOT/mozilla-ca-bundle.pem" || true

# DigiCert Trusted Root G4 — used by DigiCert's public TSA.
fetch_pem \
  "https://cacerts.digicert.com/DigiCertTrustedRootG4.crt.pem" \
  "$REPO_ROOT/tsa-roots/digicert.pem" || true

# Sectigo USERTrust RSA — used by Sectigo's public TSA.
fetch_pem \
  "https://crt.sh/?d=1199354" \
  "$REPO_ROOT/tsa-roots/sectigo.pem" || true

# GlobalSign Root CA - R3 — used by GlobalSign timestamping.
fetch_pem \
  "https://secure.globalsign.com/cacert/root-r3.crt" \
  "$REPO_ROOT/tsa-roots/globalsign.pem" || true

echo
echo "eIDAS QTSPs: deferred — requires LOTL XML parsing via tools/extract-eidas-qtsps.py."
echo "  See README §'Sources of each bundle' for the canonical extraction recipe."
echo
echo "Done. Review the new bundle file headers and commit if the SHA-256s look right."
