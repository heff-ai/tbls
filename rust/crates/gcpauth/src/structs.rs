//! The Go structs the credential JSON is decoded into (field names, types and the
//! `reflect` names Go prints in `*json.UnmarshalTypeError`).

use crate::gojson::{FieldDef, StructDef, Ty};

const fn f(name: &'static str, ty: Ty) -> FieldDef {
    FieldDef {
        name,
        ty,
        embedded_in: None,
    }
}

const fn emb(name: &'static str, ty: Ty, in_: &'static str) -> FieldDef {
    FieldDef {
        name,
        ty,
        embedded_in: Some(in_),
    }
}

// ---- cloud.google.com/go/auth/internal/credsfile -------------------------------------

pub static FILE_TYPE_CHECKER: StructDef = StructDef {
    name: "fileTypeChecker",
    type_string: "credsfile.fileTypeChecker",
    fields: &[f("type", Ty::Str)],
};

pub static CONFIG_3LO: StructDef = StructDef {
    name: "Config3LO",
    type_string: "credsfile.Config3LO",
    fields: &[
        f("client_id", Ty::Str),
        f("client_secret", Ty::Str),
        f("redirect_uris", Ty::StrSlice),
        f("auth_uri", Ty::Str),
        f("token_uri", Ty::Str),
    ],
};

pub static CLIENT_CREDENTIALS_FILE: StructDef = StructDef {
    name: "ClientCredentialsFile",
    type_string: "credsfile.ClientCredentialsFile",
    fields: &[
        f("web", Ty::PtrStruct(&CONFIG_3LO)),
        f("installed", Ty::PtrStruct(&CONFIG_3LO)),
        f("universe_domain", Ty::Str),
    ],
};

pub static SERVICE_ACCOUNT_FILE: StructDef = StructDef {
    name: "ServiceAccountFile",
    type_string: "credsfile.ServiceAccountFile",
    fields: &[
        f("type", Ty::Str),
        f("project_id", Ty::Str),
        f("private_key_id", Ty::Str),
        f("private_key", Ty::Str),
        f("client_email", Ty::Str),
        f("client_id", Ty::Str),
        f("auth_uri", Ty::Str),
        f("token_uri", Ty::Str),
        f("universe_domain", Ty::Str),
    ],
};

pub static USER_CREDENTIALS_FILE: StructDef = StructDef {
    name: "UserCredentialsFile",
    type_string: "credsfile.UserCredentialsFile",
    fields: &[
        f("type", Ty::Str),
        f("client_id", Ty::Str),
        f("client_secret", Ty::Str),
        f("quota_project_id", Ty::Str),
        f("refresh_token", Ty::Str),
        f("universe_domain", Ty::Str),
    ],
};

pub static FORMAT: StructDef = StructDef {
    name: "Format",
    type_string: "credsfile.Format",
    fields: &[f("type", Ty::Str), f("subject_token_field_name", Ty::Str)],
};

pub static EXECUTABLE_CONFIG: StructDef = StructDef {
    name: "ExecutableConfig",
    type_string: "credsfile.ExecutableConfig",
    fields: &[
        f("command", Ty::Str),
        f("timeout_millis", Ty::Int("int")),
        f("output_file", Ty::Str),
    ],
};

pub static CERTIFICATE_CONFIG: StructDef = StructDef {
    name: "CertificateConfig",
    type_string: "credsfile.CertificateConfig",
    fields: &[
        f("use_default_certificate_config", Ty::Bool),
        f("certificate_config_location", Ty::Str),
        f("trust_chain_path", Ty::Str),
    ],
};

pub static CREDENTIAL_SOURCE: StructDef = StructDef {
    name: "CredentialSource",
    type_string: "credsfile.CredentialSource",
    fields: &[
        f("file", Ty::Str),
        f("url", Ty::Str),
        f("headers", Ty::StrMap),
        f("executable", Ty::PtrStruct(&EXECUTABLE_CONFIG)),
        f("certificate", Ty::PtrStruct(&CERTIFICATE_CONFIG)),
        f("environment_id", Ty::Str),
        f("region_url", Ty::Str),
        f("regional_cred_verification_url", Ty::Str),
        f("cred_verification_url", Ty::Str),
        f("imdsv2_session_token_url", Ty::Str),
        f("format", Ty::PtrStruct(&FORMAT)),
    ],
};

/// `externalaccount.AwsSecurityCredentials` (`var result *AwsSecurityCredentials`).
pub static AWS_SECURITY_CREDENTIALS: StructDef = StructDef {
    name: "AwsSecurityCredentials",
    type_string: "externalaccount.AwsSecurityCredentials",
    fields: &[
        f("AccessKeyID", Ty::Str),
        f("SecretAccessKey", Ty::Str),
        f("Token", Ty::Str),
    ],
};

pub static SA_IMPERSONATION_INFO: StructDef = StructDef {
    name: "ServiceAccountImpersonationInfo",
    type_string: "credsfile.ServiceAccountImpersonationInfo",
    fields: &[f("token_lifetime_seconds", Ty::Int("int"))],
};

pub static EXTERNAL_ACCOUNT_FILE: StructDef = StructDef {
    name: "ExternalAccountFile",
    type_string: "credsfile.ExternalAccountFile",
    fields: &[
        f("type", Ty::Str),
        f("client_id", Ty::Str),
        f("client_secret", Ty::Str),
        f("audience", Ty::Str),
        f("subject_token_type", Ty::Str),
        f("service_account_impersonation_url", Ty::Str),
        f("token_url", Ty::Str),
        f("credential_source", Ty::PtrStruct(&CREDENTIAL_SOURCE)),
        f("token_info_url", Ty::Str),
        f(
            "service_account_impersonation",
            Ty::PtrStruct(&SA_IMPERSONATION_INFO),
        ),
        f("quota_project_id", Ty::Str),
        f("workforce_pool_user_project", Ty::Str),
        f("universe_domain", Ty::Str),
    ],
};

pub static EXTERNAL_ACCOUNT_AUTHORIZED_USER_FILE: StructDef = StructDef {
    name: "ExternalAccountAuthorizedUserFile",
    type_string: "credsfile.ExternalAccountAuthorizedUserFile",
    fields: &[
        f("type", Ty::Str),
        f("audience", Ty::Str),
        f("client_id", Ty::Str),
        f("client_secret", Ty::Str),
        f("refresh_token", Ty::Str),
        f("token_url", Ty::Str),
        f("token_info_url", Ty::Str),
        f("revoke_url", Ty::Str),
        f("quota_project_id", Ty::Str),
        f("universe_domain", Ty::Str),
    ],
};

pub static IMPERSONATED_SA_FILE: StructDef = StructDef {
    name: "ImpersonatedServiceAccountFile",
    type_string: "credsfile.ImpersonatedServiceAccountFile",
    fields: &[
        f("type", Ty::Str),
        f("service_account_impersonation_url", Ty::Str),
        f("delegates", Ty::StrSlice),
        f("scopes", Ty::StrSlice),
        f("source_credentials", Ty::Raw),
        f("universe_domain", Ty::Str),
    ],
};

/// `credsfile.GDCHServiceAccountFile`.
pub static GDCH_SERVICE_ACCOUNT_FILE: StructDef = StructDef {
    name: "GDCHServiceAccountFile",
    type_string: "credsfile.GDCHServiceAccountFile",
    fields: &[
        f("type", Ty::Str),
        f("format_version", Ty::Str),
        f("project", Ty::Str),
        f("name", Ty::Str),
        f("ca_cert_path", Ty::Str),
        f("private_key_id", Ty::Str),
        f("private_key", Ty::Str),
        f("token_uri", Ty::Str),
        f("universe_domain", Ty::Str),
    ],
};

// ---- cloud.google.com/go/auth -----------------------------------------------------------

/// The anonymous `tokenRes` struct of `tokenProvider2LO.Token`.
pub static AUTH_2LO_TOKEN_RES: StructDef = StructDef {
    name: "",
    type_string: "struct { AccessToken string \"json:\\\"access_token\\\"\"; TokenType string \"json:\\\"token_type\\\"\"; IDToken string \"json:\\\"id_token\\\"\"; ExpiresIn int64 \"json:\\\"expires_in\\\"\" }",
    fields: &[
        f("access_token", Ty::Str),
        f("token_type", Ty::Str),
        f("id_token", Ty::Str),
        f("expires_in", Ty::Int("int64")),
    ],
};

pub static AUTH_TOKEN_JSON: StructDef = StructDef {
    name: "tokenJSON",
    type_string: "auth.tokenJSON",
    fields: &[
        f("access_token", Ty::Str),
        f("token_type", Ty::Str),
        f("refresh_token", Ty::Str),
        f("expires_in", Ty::Int("int")),
        f("error", Ty::Str),
        f("error_description", Ty::Str),
        f("error_uri", Ty::Str),
    ],
};

pub static AUTH_JWT_CLAIMS: StructDef = StructDef {
    name: "Claims",
    type_string: "jwt.Claims",
    fields: &[
        f("iss", Ty::Str),
        f("scope", Ty::Str),
        f("exp", Ty::Int("int64")),
        f("iat", Ty::Int("int64")),
        f("aud", Ty::Str),
        f("sub", Ty::Str),
    ],
};

/// `golang.org/x/oauth2/jws.ClaimSet` (`jws.Decode` of a token response's `id_token`).
pub static JWS_CLAIM_SET: StructDef = StructDef {
    name: "ClaimSet",
    type_string: "jws.ClaimSet",
    fields: &[
        f("iss", Ty::Str),
        f("scope", Ty::Str),
        f("aud", Ty::Str),
        f("exp", Ty::Int("int64")),
        f("iat", Ty::Int("int64")),
        f("typ", Ty::Str),
        f("sub", Ty::Str),
        f("prn", Ty::Str),
    ],
};

pub static METADATA_TOKEN_RESP: StructDef = StructDef {
    name: "metadataTokenResp",
    type_string: "credentials.metadataTokenResp",
    fields: &[
        f("access_token", Ty::Str),
        f("expires_in", Ty::Int("int")),
        f("token_type", Ty::Str),
    ],
};

pub static IMPERSONATE_TOKEN_RESPONSE: StructDef = StructDef {
    name: "impersonateTokenResponse",
    type_string: "impersonate.impersonateTokenResponse",
    fields: &[f("accessToken", Ty::Str), f("expireTime", Ty::Str)],
};

pub static STS_TOKEN_RESPONSE: StructDef = StructDef {
    name: "TokenResponse",
    type_string: "stsexchange.TokenResponse",
    fields: &[
        f("access_token", Ty::Str),
        f("issued_token_type", Ty::Str),
        f("token_type", Ty::Str),
        f("expires_in", Ty::Int("int")),
        f("scope", Ty::Str),
        f("refresh_token", Ty::Str),
    ],
};

pub static QUOTA_PROJECT: StructDef = StructDef {
    name: "",
    type_string: "struct { QuotaProject string \"json:\\\"quota_project_id\\\"\" }",
    fields: &[f("quota_project_id", Ty::Str)],
};

// ---- golang.org/x/oauth2 ----------------------------------------------------------------

/// `var f struct { Type string `json:"type"` }` in `CredentialsFromJSONWithTypeAndParams`.
pub static OAUTH2_TYPE_ONLY: StructDef = StructDef {
    name: "",
    type_string: "struct { Type string \"json:\\\"type\\\"\" }",
    fields: &[f("type", Ty::Str)],
};

/// `type cred struct` inside `ConfigFromJSON`.
pub static OAUTH2_CRED: StructDef = StructDef {
    name: "cred",
    type_string: "google.cred",
    fields: &[
        f("client_id", Ty::Str),
        f("client_secret", Ty::Str),
        f("redirect_uris", Ty::StrSlice),
        f("auth_uri", Ty::Str),
        f("token_uri", Ty::Str),
    ],
};

pub static OAUTH2_CONFIG_JSON: StructDef = StructDef {
    name: "",
    type_string: "struct { Web *google.cred \"json:\\\"web\\\"\"; Installed *google.cred \"json:\\\"installed\\\"\" }",
    fields: &[
        f("web", Ty::PtrStruct(&OAUTH2_CRED)),
        f("installed", Ty::PtrStruct(&OAUTH2_CRED)),
    ],
};

pub static OAUTH2_EXT_FORMAT: StructDef = StructDef {
    name: "Format",
    type_string: "externalaccount.Format",
    fields: &[f("type", Ty::Str), f("subject_token_field_name", Ty::Str)],
};

pub static OAUTH2_EXT_EXECUTABLE: StructDef = StructDef {
    name: "ExecutableConfig",
    type_string: "externalaccount.ExecutableConfig",
    fields: &[
        f("command", Ty::Str),
        f("timeout_millis", Ty::PtrInt),
        f("output_file", Ty::Str),
    ],
};

pub static OAUTH2_EXT_CREDENTIAL_SOURCE: StructDef = StructDef {
    name: "CredentialSource",
    type_string: "externalaccount.CredentialSource",
    fields: &[
        f("file", Ty::Str),
        f("url", Ty::Str),
        f("headers", Ty::StrMap),
        f("executable", Ty::PtrStruct(&OAUTH2_EXT_EXECUTABLE)),
        f("environment_id", Ty::Str),
        f("region_url", Ty::Str),
        f("regional_cred_verification_url", Ty::Str),
        f("imdsv2_session_token_url", Ty::Str),
        f("format", Ty::Struct(&OAUTH2_EXT_FORMAT)),
    ],
};

pub static OAUTH2_SA_IMPERSONATION_INFO: StructDef = StructDef {
    name: "serviceAccountImpersonationInfo",
    type_string: "google.serviceAccountImpersonationInfo",
    fields: &[f("token_lifetime_seconds", Ty::Int("int"))],
};

pub static OAUTH2_CREDENTIALS_FILE: StructDef = StructDef {
    name: "credentialsFile",
    type_string: "google.credentialsFile",
    fields: &[
        f("type", Ty::Str),
        f("client_email", Ty::Str),
        f("private_key_id", Ty::Str),
        f("private_key", Ty::Str),
        f("auth_uri", Ty::Str),
        f("token_uri", Ty::Str),
        f("project_id", Ty::Str),
        f("universe_domain", Ty::Str),
        f("client_secret", Ty::Str),
        f("client_id", Ty::Str),
        f("refresh_token", Ty::Str),
        f("audience", Ty::Str),
        f("subject_token_type", Ty::Str),
        f("token_url", Ty::Str),
        f("token_info_url", Ty::Str),
        f("service_account_impersonation_url", Ty::Str),
        f(
            "service_account_impersonation",
            Ty::Struct(&OAUTH2_SA_IMPERSONATION_INFO),
        ),
        f("delegates", Ty::StrSlice),
        f(
            "credential_source",
            Ty::Struct(&OAUTH2_EXT_CREDENTIAL_SOURCE),
        ),
        f("quota_project_id", Ty::Str),
        f("workforce_pool_user_project", Ty::Str),
        f("revoke_url", Ty::Str),
        f(
            "source_credentials",
            Ty::PtrStruct(&OAUTH2_CREDENTIALS_FILE),
        ),
    ],
};

/// The anonymous `tokenRes` of `jwtSource.Token`: embedded `oauth2.Token` plus `IDToken`.
pub static OAUTH2_JWT_TOKEN_RES: StructDef = StructDef {
    name: "",
    type_string: "struct { oauth2.Token; IDToken string \"json:\\\"id_token\\\"\" }",
    fields: &[
        emb("access_token", Ty::Str, "Token"),
        emb("token_type", Ty::Str, "Token"),
        emb("refresh_token", Ty::Str, "Token"),
        emb("expiry", Ty::Time, "Token"),
        emb("expires_in", Ty::Int("int64"), "Token"),
        f("id_token", Ty::Str),
    ],
};

/// `oauth2.Token` (metadata token decode in `computeSource.Token`).
pub static OAUTH2_TOKEN: StructDef = StructDef {
    name: "Token",
    type_string: "oauth2.Token",
    fields: &[
        f("access_token", Ty::Str),
        f("token_type", Ty::Str),
        f("refresh_token", Ty::Str),
        f("expiry", Ty::Time),
        f("expires_in", Ty::Int("int64")),
    ],
};

/// `golang.org/x/oauth2/internal.tokenJSON`.
pub static OAUTH2_TOKEN_JSON: StructDef = StructDef {
    name: "tokenJSON",
    type_string: "internal.tokenJSON",
    fields: &[
        f("access_token", Ty::Str),
        f("token_type", Ty::Str),
        f("refresh_token", Ty::Str),
        f("expires_in", Ty::ExpirationTime),
        f("error", Ty::Str),
        f("error_description", Ty::Str),
        f("error_uri", Ty::Str),
    ],
};

// ---- google.golang.org/api/impersonate ---------------------------------------------------

pub static API_GENERATE_ACCESS_TOKEN_RESP: StructDef = StructDef {
    name: "generateAccessTokenResp",
    type_string: "impersonate.generateAccessTokenResp",
    fields: &[f("accessToken", Ty::Str), f("expireTime", Ty::Str)],
};
