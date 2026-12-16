# SAML API

This internal endpoint verifies and decrypts a resolved TVS `ArtifactResponse`
for PRS. PRS uses the result to create the pseudonym.

SAML processing requires an [enabled receiver](saml-configuration.md#enable-the-receiver).
When the receiver is disabled, a request that passes body validation returns
HTTP 503 (`saml_unavailable`). Invalid request bodies can still return HTTP
400 or 422.

## Request

`POST /saml/decrypt` takes a JSON object with `saml_response` set to the
complete SOAP XML message encoded as a nonempty Base64 string:

```json
{
  "saml_response": "<base64-encoded SOAP XML>"
}
```

The decoded XML must have a SOAP 1.1 or 1.2 `Envelope` with one matching `Body`
whose only element child is the TVS `ArtifactResponse`. The XML declaration is
optional. A bare `ArtifactResponse` without its SOAP envelope returns HTTP 400
(`invalid_saml_response`).

## Successful response

Successful verification and decryption return HTTP 200. `personalId` always
identifies the person whose data is requested. Use it as the identity for
pseudonym creation in both flows.

| Flow | `personalId` | `representedByPersonalId` |
| --- | --- | --- |
| Self-authentication | The person logging in (`ActingSubjectID`) | Omitted |
| Representation | The represented person (`LegalSubjectID`) | The representative logging in (`ActingSubjectID`) |

Synthetic self-authentication example:

```json
{
  "personalId": "NL:bsn:950000012",
  "authnContextClassRef": "http://eidas.europa.eu/LoA/high"
}
```

Synthetic representation example:

```json
{
  "personalId": "NL:bsn:999999047",
  "authnContextClassRef": "http://eidas.europa.eu/LoA/high",
  "representedByPersonalId": "NL:bsn:950000012"
}
```

## Validation and supported profiles

The receiver verifies the required ArtifactResponse and direct summary
Assertion signatures, and the direct Response signature when present. It checks
the trusted issuer, statuses, audience, ACS, registered service, time validity
and configured minimum authentication level.

Only `urn:nl-eid-gdi:1.0:id:legacy-BSN` identifiers are supported. Set
[`allow_representation = True`](saml-configuration.md#settings) to accept
represented logins. Whole `EncryptedAssertion` messages and direct DigiD 3.7
responses are unsupported.

## Error responses

| Status | Meaning |
| --- | --- |
| `400` | SAML processing failed (`invalid_saml_response`), or the body could not be parsed (`{"detail":"There was an error parsing the body"}`). |
| `422` | Invalid JSON or request fields. |
| `503` | The receiver is disabled or unavailable (`saml_unavailable`). |
| `500` | Unexpected processing or serialization error (`Internal server error`). |

## Caller and deployment responsibilities

- **Request correlation:** `InResponseTo` identifies the request a response
  answers. In a TVS login, the authentication component sends an `AuthnRequest`
  and receives a SAML artifact, a reference to the authentication response. It
  then sends an `ArtifactResolve` to retrieve the `ArtifactResponse`, which
  contains the authentication `Response`.

  | Response field | Must match |
  | --- | --- |
  | `ArtifactResponse/@InResponseTo` | The original `ArtifactResolve/@ID` |
  | `Response/@InResponseTo` and `SubjectConfirmationData/@InResponseTo` | The original `AuthnRequest/@ID` |

  The receiver requires `InResponseTo` on both response layers and checks that
  the inner `Response` and its bearer `SubjectConfirmationData` agree. The
  component that sent the requests must compare these values with the original
  request IDs for that login. This endpoint does not receive those expected IDs.
- **Replay prevention:** Enforce one-time acceptance of assertions upstream.
  The receiver has no replay cache.
- **Bearer address:** If the integration relies on
  `SubjectConfirmationData/@Address`, validate it upstream. The receiver does
  not check this field.
