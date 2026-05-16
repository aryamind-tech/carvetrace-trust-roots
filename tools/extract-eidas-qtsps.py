#!/usr/bin/env python3
# Copyright (c) 2026 Aryamind SARL — Apache License, Version 2.0
#
# Extract eIDAS qualified TSA certificates from the EU LOTL into a single
# concatenated PEM bundle (eidas-qtsps.pem) for the trust-roots repo.
#
# Pipeline:
#   1. Fetch https://ec.europa.eu/tools/lotl/eu-lotl.xml.
#   2. Parse each <OtherTSLPointer> to extract the national Trusted List
#      XML URL.
#   3. Fetch each national TSL.
#   4. For each <TSPService> with:
#        ServiceTypeIdentifier ==
#          "http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST"
#        AND
#        ServiceStatus ==
#          "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted"
#        OR (legacy variants)
#          "http://uri.etsi.org/TrstSvc/Svcstatus/granted"
#      extract <X509Certificate> nodes from
#      <ServiceDigitalIdentity><DigitalId>.
#   5. Decode each base64 cert; concat as PEM.
#   6. Write to ../eidas-qtsps.pem with a header comment carrying
#      Source / Fetched / SHA-256.
#
# Errors are tolerated per-country: any HTTP, parse, or schema variance
# is logged to stderr and the rest of the bundle is built.
#
# This script needs the network. Run it at the start of a trust-roots
# refresh cycle; do NOT run in CI.
#
# Usage:
#   python3 tools/extract-eidas-qtsps.py [output_path]
#
# Default output: ../eidas-qtsps.pem (relative to the script).

from __future__ import annotations

import base64
import hashlib
import os
import sys
import urllib.request
import urllib.error
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Iterable, List, Tuple

LOTL_URL = "https://ec.europa.eu/tools/lotl/eu-lotl.xml"
QTST_SERVICE_TYPE = "http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST"
GRANTED_STATUS_URIS = {
    "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted",
    "http://uri.etsi.org/TrstSvc/Svcstatus/granted",
}
TSL_NS = "http://uri.etsi.org/02231/v2#"
XADES_NS = "http://uri.etsi.org/01903/v1.3.2#"
HTTP_TIMEOUT_SECONDS = 30


def _http_get(url: str) -> bytes:
    """GET ``url`` and return body bytes. Raises on HTTP error or timeout."""
    req = urllib.request.Request(url, headers={"User-Agent": "carvetrace-trust-roots/1.0"})
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
        return resp.read()


def _findall_ns(root: ET.Element, path: str) -> List[ET.Element]:
    """findall with the {http://uri.etsi.org/02231/v2#} namespace."""
    parts = path.split("/")
    expanded = "/".join(f"{{{TSL_NS}}}{p}" if not p.startswith("{") else p for p in parts)
    return root.findall(expanded)


def _findtext_ns(root: ET.Element, path: str) -> str | None:
    parts = path.split("/")
    expanded = "/".join(f"{{{TSL_NS}}}{p}" if not p.startswith("{") else p for p in parts)
    el = root.find(expanded)
    return el.text if el is not None else None


def _extract_national_tsl_urls(lotl_xml: bytes) -> List[Tuple[str, str]]:
    """Parse the LOTL and return ``[(country_code, tsl_xml_url), ...]``.

    Only XML mime-type TSLs (not PDF) are returned.
    """
    root = ET.fromstring(lotl_xml)
    out: List[Tuple[str, str]] = []
    for pointer in root.iter(f"{{{TSL_NS}}}OtherTSLPointer"):
        tsl_uri = pointer.find(f"{{{TSL_NS}}}TSLLocation")
        if tsl_uri is None or not tsl_uri.text:
            continue
        url = tsl_uri.text.strip()
        if not url.lower().endswith(".xml"):
            continue
        country = "??"
        for info in pointer.iter(f"{{{TSL_NS}}}AdditionalInformation"):
            for child in info.iter(f"{{{TSL_NS}}}SchemeTerritory"):
                if child.text:
                    country = child.text.strip()
        out.append((country, url))
    return out


def _extract_qualified_tsa_certs(tsl_xml: bytes) -> List[bytes]:
    """Return a list of DER-encoded TSA CA / signing-cert byte strings from a national TSL.

    Selects ``<TSPService>`` entries whose ServiceTypeIdentifier is QTST
    (qualified time-stamping) AND whose latest ServiceStatus is
    "granted" per the ETSI URIs.
    """
    root = ET.fromstring(tsl_xml)
    out: List[bytes] = []
    for service in root.iter(f"{{{TSL_NS}}}TSPService"):
        sti = service.find(f"{{{TSL_NS}}}ServiceInformation/{{{TSL_NS}}}ServiceTypeIdentifier")
        if sti is None or (sti.text or "").strip() != QTST_SERVICE_TYPE:
            continue
        status = service.find(f"{{{TSL_NS}}}ServiceInformation/{{{TSL_NS}}}ServiceStatus")
        if status is None or (status.text or "").strip() not in GRANTED_STATUS_URIS:
            continue
        for x509_el in service.iter(f"{{{TSL_NS}}}X509Certificate"):
            text = (x509_el.text or "").strip()
            if not text:
                continue
            try:
                der = base64.b64decode(text)
            except Exception as e:
                print(f"  skip cert: bad base64: {e}", file=sys.stderr)
                continue
            out.append(der)
    return out


def _der_to_pem(der: bytes) -> str:
    b64 = base64.encodebytes(der).decode("ascii").strip()
    return "-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n"


def main(argv: List[str]) -> int:
    out_path = argv[1] if len(argv) >= 2 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "eidas-qtsps.pem"
    )
    out_path = os.path.abspath(out_path)

    print(f"Fetching LOTL: {LOTL_URL}", file=sys.stderr)
    try:
        lotl_xml = _http_get(LOTL_URL)
    except Exception as e:
        print(f"FAILED to fetch LOTL: {e}", file=sys.stderr)
        return 2

    pairs = _extract_national_tsl_urls(lotl_xml)
    print(f"  found {len(pairs)} national TSL pointers", file=sys.stderr)

    per_country: List[Tuple[str, int, str]] = []  # (country, cert_count, error_or_empty)
    all_pem_parts: List[str] = []
    seen_fingerprints: set[str] = set()

    for country, url in pairs:
        print(f"  fetching {country}: {url}", file=sys.stderr)
        try:
            tsl_xml = _http_get(url)
        except Exception as e:
            print(f"    FAIL {country}: {e}", file=sys.stderr)
            per_country.append((country, 0, f"http: {e}"))
            continue
        try:
            ders = _extract_qualified_tsa_certs(tsl_xml)
        except Exception as e:
            print(f"    PARSE FAIL {country}: {e}", file=sys.stderr)
            per_country.append((country, 0, f"parse: {e}"))
            continue
        # Dedupe by SHA-256.
        added = 0
        for der in ders:
            fp = hashlib.sha256(der).hexdigest()
            if fp in seen_fingerprints:
                continue
            seen_fingerprints.add(fp)
            all_pem_parts.append(
                f"# Country: {country}\n# SHA-256: {fp}\n{_der_to_pem(der)}"
            )
            added += 1
        per_country.append((country, added, ""))
        print(f"    OK {country}: {added} cert(s) added", file=sys.stderr)

    body = "".join(all_pem_parts)
    body_sha = hashlib.sha256(body.encode("ascii")).hexdigest()
    fetched = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    header_lines = [
        f"# Source: {LOTL_URL}",
        f"# Fetched: {fetched}",
        f"# SHA-256: {body_sha}",
        f"# Total certs: {len(seen_fingerprints)}",
        "#",
        "# Per-country breakdown:",
    ]
    for c, n, err in per_country:
        if err:
            header_lines.append(f"#   {c}: 0 certs (error: {err})")
        else:
            header_lines.append(f"#   {c}: {n} cert(s)")
    header = "\n".join(header_lines) + "\n\n"

    with open(out_path, "wb") as f:
        f.write((header + body).encode("ascii"))

    print(f"\nWrote {out_path}", file=sys.stderr)
    print(f"  {len(seen_fingerprints)} unique certs across {len(pairs)} TSLs", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
