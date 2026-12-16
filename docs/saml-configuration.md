# SAML configuration

## Enable the receiver

SAML is disabled by default in [app.conf.example](../app.conf.example).
Before setting `enabled = True` in `[saml]`, provide:

- Local TVS metadata verified out of band. It must identify exactly one IdP with
  current RSA signing certificates.
- An unencrypted RSA PEM private key of at least 2048 bits and its matching
  X.509 certificate.
- The expected key recipient (`entity_id`), separate expected SAML `audience`,
  upstream `acs_url` and registered `service_uuid` for the integration.

When SAML is enabled, invalid settings, metadata or key material prevent startup.

## Settings

| Setting | Meaning / default |
| --- | --- |
| `enabled` | Enable the receiver; defaults to `False`. |
| `idp_metadata_file` | Trusted local TVS IdP metadata XML. |
| `entity_id` | Expected EncryptedKey Recipient for the configured local key. |
| `audience` | Expected SAML Audience, independent of `entity_id`. |
| `acs_url` | Actual upstream ACS destination/recipient URL. |
| `service_uuid` | Registered TVS service identifier. |
| `decryption_key_file` | Unencrypted RSA private key in PEM format. |
| `decryption_certificate_file` | Matching X.509 certificate in PEM format. |
| `decryption_key_name` | Optional registered encryption KeyName; defaults to the certificate SHA-256 fingerprint. |
| `allow_representation` | Accept legacy BSN responses with [representation](saml-api.md#successful-response); defaults to `False`. |
| `minimum_loa` | Recognized minimum LoA URI; defaults to eIDAS `substantial`. |
| `clock_skew_seconds` | Allowed clock skew, 0–120 seconds; defaults to `60`. |

The summary assertion uses the four eID LoA URIs from TVS section 10.3, in
ascending order: `http://eID.logius.nl/LoA/basic`,
`http://eidas.europa.eu/LoA/low`, `http://eidas.europa.eu/LoA/substantial`,
and `http://eidas.europa.eu/LoA/high`. Original IdP class URIs belong to Advice
and are not accepted as the summary's authentication level.

Relative paths resolve against the directory containing the loaded INI file.
The local decryption `KeyName` defaults to the lowercase SHA-256 fingerprint
of the decryption certificate. Set it to the trusted registered metadata name
when different.

The receiver checks metadata and certificate expiry on each request. It does
not download metadata or check revocation online.

App instances in the same Python process share the first initialized SAML
configuration. Run instances with different SAML settings or keys in separate
processes.

## Deployment

The `[uvicorn] root_path` INI setting reaches FastAPI only when Swagger is
enabled and is not forwarded to Uvicorn. With Swagger disabled, prefixed URLs
can return `404` unless the proxy strips the prefix or the ASGI server supplies
the appropriate root path.

The default Docker entrypoint copies the configuration template if the file at
`FASTAPI_CONFIG_PATH` (default `app.conf`) is missing. The standalone entrypoint
requires `/src/app.conf`.

## Local SAML debugging

Normal SAML logs use fixed rejection reasons such as `signature_failed` or
`decryption_failed`. To see exception traces locally with synthetic test data:

```ini
[app]
loglevel = debug

[logging]
include_traces = True
syslog_path =
```

Debug traces can include SAML, personal identifiers and key material.

## Development checks

After installing dependencies with Poetry, run:

```bash
make POETRY=1 lint type-check test
```
