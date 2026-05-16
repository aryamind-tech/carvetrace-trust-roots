# carvetrace-trust-roots

Trust-anchor bundles consumed by the CarveTrace Java, Python, and Rust→WASM
verifiers. Pinned per verifier release; refreshed independently when any
upstream bundle changes.

**Status**: Slice-A skeleton. Bundles will be populated in Slice B alongside
the first concrete RFC 3161 / X.509 fixtures.

## Why a separate repo

The verifiers' release cadence is tied to features and bugfixes. Trust-anchor
rotation has its own cadence — Mozilla refreshes its CA bundle ~monthly,
the eIDAS LOTL changes when EU member-state Trusted Lists are updated, and
individual TSA roots rotate on 10–20 year cycles. Coupling those rotations
to verifier releases would mean either:

1. Cutting a verifier release every time a CA changes (noisy, audit-unfriendly),
2. or shipping stale trust roots in a verifier (worse — silently broken
   verifications).

The separate repo lets:

- Trust-root rotation cut its own releases (`v2026.05.16`, `v2026.06.01`, …).
- Each verifier release **pins** a specific trust-roots release at build time.
- Customers fork this repo for private-CA scenarios without touching the
  verifier source.

## Layout

```
.
├── README.md
├── VERSION                                  # ISO date of the current snapshot
├── mozilla-ca-bundle.pem                    # Mozilla CA bundle (curl.se mirror)
├── eidas-qtsps.pem                          # EU eIDAS QTSPs, extracted from the LOTL
└── tsa-roots/
    ├── digicert.pem                         # DigiCert Timestamp 2024
    ├── sectigo.pem                          # Sectigo Public Time Stamping CA
    ├── globalsign.pem                       # GlobalSign Time Stamping CA
    ├── universign.pem                       # Universign (eIDAS qualified, FR)
    ├── infocert.pem                         # InfoCert (eIDAS qualified, IT)
    └── swisssign.pem                        # SwissSign Time Stamping
```

**Slice A initialises**: this README + an empty `VERSION` file. PEM bundles
land in Slice B.

## Sources of each bundle

| Bundle | Source | Notes |
|---|---|---|
| `mozilla-ca-bundle.pem` | https://curl.se/ca/cacert.pem | Mozilla's NSS CA store, mirrored by the curl project. The snapshot's release date is in the file's header comments. |
| `eidas-qtsps.pem` | https://ec.europa.eu/tools/lotl/eu-lotl.xml | The EU List of Trusted Lists (LOTL). Each linked national Trusted List is fetched; QTSPs with service-type `http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST` (qualified timestamping) and an active service status are extracted; their CA certs are concatenated into a single PEM. Extraction script lives in `tools/extract-eidas-qtsps.py` (added in Slice B). |
| `tsa-roots/digicert.pem` | https://www.digicert.com/kb/digicert-root-certificates.htm — "DigiCert Trusted Root G4" | Used by the DigiCert TSA. |
| `tsa-roots/sectigo.pem` | https://sectigo.com/resource-library/sectigo-root-certificates | "USERTrust RSA Certification Authority" — used by Sectigo's public TSA. |
| `tsa-roots/globalsign.pem` | https://support.globalsign.com/ca-certificates/root-certificates/globalsign-root-certificates | "GlobalSign Root CA — R3" — used by the public GlobalSign timestamping service. |
| `tsa-roots/universign.pem` | https://www.universign.com/repository/ | Universign Time Stamping CA (eIDAS qualified, France). |
| `tsa-roots/infocert.pem` | https://www.infocert.it/repository/ | InfoCert Time Stamping CA (eIDAS qualified, Italy). |
| `tsa-roots/swisssign.pem` | https://www.swisssign.com/en/customer-help-support/repository.html | SwissSign Time Stamping CA. |

Each PEM file's header includes:

```
# Source: <URL>
# Fetched: 2026-05-16
# SHA-256 of file at fetch time: <hex>
```

…so an auditor can reproduce the fetch and verify integrity. The `VERSION`
file at the repo root carries the snapshot date that maps to a tagged release.

## How verifiers consume this repo

### Java (`carvetrace-verify`)

Added as a Git submodule at `carvetrace-verify/trust-roots/`. The Maven
build copies the PEMs into `src/main/resources/trust/` at the
`process-resources` phase. The verifier loads them via
`ClassLoader.getResourceAsStream`.

```bash
cd carvetrace-verify
git submodule add https://github.com/aryamind-tech/carvetrace-trust-roots trust-roots
git submodule update --init
```

### Python (`carvetrace-verify-python`)

Two consumption modes:

1. **Tarball release** (preferred for `pip install`): a `.tar.gz` is
   attached to each `carvetrace-trust-roots` GitHub release. The Python
   verifier's build pulls it via `pyproject.toml`'s build script and
   vendors the contents under `src/carvetrace_verify/_trust/`. Loaded at
   runtime via `importlib.resources`.
2. **Submodule** (for development): same submodule layout as Java.

### Rust → WASM (`carvetrace-verify-wasm`)

Added as a Git submodule at `carvetrace-verify-wasm/trust-roots/`. Each
PEM bundle is `include_bytes!`'d into the binary at compile time:

```rust
const MOZILLA_CA_BUNDLE: &[u8] =
    include_bytes!("../trust-roots/mozilla-ca-bundle.pem");
const EIDAS_QTSPS: &[u8] =
    include_bytes!("../trust-roots/eidas-qtsps.pem");
const TSA_ROOT_DIGICERT: &[u8] =
    include_bytes!("../trust-roots/tsa-roots/digicert.pem");
// …
```

WASM-friendly: no runtime filesystem, no network access. The verifier
ships with these trust roots baked in.

## Refresh policy

- This repo cuts a new release **whenever any bundle changes**.
- Verifiers do **not** auto-bump. Each verifier release pins a specific
  trust-roots commit hash.
- Each verifier's release notes carry a `Trust roots: vX.Y.Z` line so
  downstream auditors can reproduce.
- Customers running private-CA setups fork this repo, substitute their
  own PEM bundles, and point their verifier builds at the fork.

## Extraction tooling

`tools/extract-eidas-qtsps.py` (Slice B) parses the LOTL XML and writes
`eidas-qtsps.pem`. The script is run manually whenever an LOTL refresh
is needed; it does not auto-run in CI.

Mozilla CA bundle and individual TSA root PEMs are fetched manually
(documented one-liners in `tools/fetch-bundles.sh`, added in Slice B).
The repo intentionally does NOT auto-refresh — trust-anchor decisions
are operator decisions.

## License

The PEM bundles carry their upstream licenses. The metadata, scripts,
and this README are Apache 2.0.
