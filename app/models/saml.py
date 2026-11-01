from pydantic import BaseModel, ConfigDict, Field


class DecryptRequest(BaseModel):
    model_config = ConfigDict(extra="ignore", strict=True, hide_input_in_errors=True)

    saml_response: str = Field(min_length=1, repr=False)


class DecryptResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    personalId: str = Field(
        description="Identifier of the person whose data is requested."
    )
    authnContextClassRef: str
    representedByPersonalId: str | None = Field(
        default=None,
        description="Identifier of the acting representative. Omitted for self-authentication.",
    )
