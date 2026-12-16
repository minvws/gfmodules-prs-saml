# PRS-SAML

PRS-SAML is the internal SAML receiver for the
[Pseudoniemendienst (PRS)](https://github.com/minvws/gfmodules-pseudoniemendienst).
PRS calls `POST /saml/decrypt` to verify an already resolved TVS ArtifactResponse
and retrieve the personal ID of the person whose data is requested, together
with the authentication level.

## Quick start

With Python 3.14 and Poetry:

```bash
poetry install
test -e app.conf || cp app.conf.example app.conf
poetry run python -m app.main
```

With the example configuration, open [Swagger UI](http://localhost:8534/docs).
SAML is disabled by default.

## Documentation

- [SAML API and caller responsibilities](docs/saml-api.md)
- [Configuration, deployment and development checks](docs/saml-configuration.md)
- [Log events](docs/log-events.md)

> [!CAUTION]
>
> ## Disclaimer
>
> This project and all associated code are currently in active development in
> preparation for the generic functions specifications. This codebase does
> **not** represent a final or normative specification and is subject to
> breaking changes. It should **not** be considered feature complete or fully
> tested.
>
> This codebase is **not** intended or designed for deployment or operation by
> third parties. **No** assurance is provided that this codebase is suitable for
> production use by any party other than the authors themselves. Any
> deployment, operation, or use of this codebase by third parties is undertaken
> at that party's own risk.
>
> The code in this repository is provided "as-is" without any warranties,
> subject to the terms and conditions of the European Union Public Licence
> (EUPL) v1.2 (see the [License](./LICENSE.md)). By using, referencing, or
> reusing any part of this code, you acknowledge that you do so entirely at your
> own risk and responsibility. The authors and maintainers assume no liability
> for any direct or indirect consequences, damages, or issues resulting from the
> use or reuse of this codebase, except to the extent provided under applicable
> law and the EUPL v1.2.
