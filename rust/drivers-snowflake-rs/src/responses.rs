//! The Go response types gosnowflake decodes server answers into (field names, Go types),
//! for [`crate::gojson::check_type`] and field lookups.

use crate::gojson::GoType::{
    self, Any, Bool, Either, Float, Int, Map, Ptr, Raw, Slice, Str, Struct,
};
use crate::gojson::StructDef;

/// `snowflakeFileEncryption` (the PUT form of `encryptionWrapper`).
pub static FILE_ENCRYPTION: StructDef = StructDef {
    name: "snowflakeFileEncryption",
    type_string: "gosnowflake.snowflakeFileEncryption",
    fields: &[
        ("queryStageMasterKey", Str),
        ("queryId", Str),
        ("smkId", Int("int64")),
    ],
};
static FILE_ENCRYPTION_TYPE: GoType = Struct(&FILE_ENCRYPTION);
static FILE_ENCRYPTION_SLICE: GoType = Slice(
    &FILE_ENCRYPTION_TYPE,
    "[]gosnowflake.snowflakeFileEncryption",
);

pub static NAME_VALUE_PARAMETER: StructDef = StructDef {
    name: "nameValueParameter",
    type_string: "gosnowflake.nameValueParameter",
    fields: &[("name", Str), ("value", Any)],
};

static PARAMS: GoType = Struct(&NAME_VALUE_PARAMETER);
static PARAMS_SLICE: GoType = Slice(&PARAMS, "[]gosnowflake.nameValueParameter");

pub static AUTH_RESPONSE_SESSION_INFO: StructDef = StructDef {
    name: "authResponseSessionInfo",
    type_string: "gosnowflake.authResponseSessionInfo",
    fields: &[
        ("databaseName", Str),
        ("schemaName", Str),
        ("warehouseName", Str),
        ("roleName", Str),
    ],
};

pub static AUTH_RESPONSE_MAIN: StructDef = StructDef {
    name: "authResponseMain",
    type_string: "gosnowflake.authResponseMain",
    fields: &[
        ("token", Str),
        ("validityInSeconds", Int("time.Duration")),
        ("masterToken", Str),
        ("masterValidityInSeconds", Int("time.Duration")),
        ("mfaToken", Str),
        ("mfaTokenValidityInSeconds", Int("time.Duration")),
        ("idToken", Str),
        ("idTokenValidityInSeconds", Int("time.Duration")),
        ("displayUserName", Str),
        ("serverVersion", Str),
        ("firstLogin", Bool),
        ("remMeToken", Str),
        ("remMeValidityInSeconds", Int("time.Duration")),
        ("healthCheckInterval", Int("time.Duration")),
        ("newClientForUpgrade", Str),
        ("sessionId", Int("int64")),
        (
            "parameters",
            Slice(&PARAMS, "[]gosnowflake.nameValueParameter"),
        ),
        ("sessionInfo", Struct(&AUTH_RESPONSE_SESSION_INFO)),
        ("tokenUrl", Str),
        ("ssoUrl", Str),
        ("proofKey", Str),
    ],
};

pub static AUTH_RESPONSE: StructDef = StructDef {
    name: "authResponse",
    type_string: "gosnowflake.authResponse",
    fields: &[
        ("data", Struct(&AUTH_RESPONSE_MAIN)),
        ("message", Str),
        ("code", Str),
        ("success", Bool),
    ],
};
pub static AUTH_RESPONSE_TYPE: GoType = Struct(&AUTH_RESPONSE);

pub static FIELD_METADATA: StructDef = StructDef {
    name: "FieldMetadata",
    type_string: "query.FieldMetadata",
    fields: &[
        ("name", Str),
        ("type", Str),
        ("nullable", Bool),
        ("length", Int("int")),
        ("scale", Int("int")),
        ("precision", Int("int")),
        (
            "fields",
            Slice(&FIELD_METADATA_TYPE, "[]query.FieldMetadata"),
        ),
    ],
};
static FIELD_METADATA_TYPE: GoType = Struct(&FIELD_METADATA);

pub static ROW_TYPE: StructDef = StructDef {
    name: "ExecResponseRowType",
    type_string: "query.ExecResponseRowType",
    fields: &[
        ("name", Str),
        (
            "fields",
            Slice(&FIELD_METADATA_TYPE, "[]query.FieldMetadata"),
        ),
        ("byteLength", Int("int64")),
        ("length", Int("int64")),
        ("type", Str),
        ("precision", Int("int64")),
        ("scale", Int("int64")),
        ("nullable", Bool),
    ],
};
static ROW_TYPE_TYPE: GoType = Struct(&ROW_TYPE);

pub static CHUNK: StructDef = StructDef {
    name: "ExecResponseChunk",
    type_string: "query.ExecResponseChunk",
    fields: &[
        ("url", Str),
        ("rowCount", Int("int")),
        ("uncompressedSize", Int("int64")),
        ("compressedSize", Int("int64")),
    ],
};
static CHUNK_TYPE: GoType = Struct(&CHUNK);

static STRING_PTR: GoType = Ptr(&Str);
static ROW: GoType = Slice(&STRING_PTR, "[]*string");
static STRINGS: GoType = Slice(&Str, "[]string");

static CREDS: StructDef = StructDef {
    name: "execResponseCredentials",
    type_string: "gosnowflake.execResponseCredentials",
    fields: &[
        ("AWS_KEY_ID", Str),
        ("AWS_SECRET_KEY", Str),
        ("AWS_TOKEN", Str),
        ("AWS_ID", Str),
        ("AWS_KEY", Str),
        ("AZURE_SAS_TOKEN", Str),
        ("GCS_ACCESS_TOKEN", Str),
    ],
};

static STAGE_INFO: StructDef = StructDef {
    name: "execResponseStageInfo",
    type_string: "gosnowflake.execResponseStageInfo",
    fields: &[
        ("locationType", Str),
        ("location", Str),
        ("path", Str),
        ("region", Str),
        ("storageAccount", Str),
        ("isClientSideEncrypted", Bool),
        ("creds", Struct(&CREDS)),
        ("presignedUrl", Str),
        ("endPoint", Str),
        ("useS3RegionalUrl", Bool),
        ("useRegionalUrl", Bool),
        ("useVirtualUrl", Bool),
    ],
};

static SNOWFLAKE_RESULT: StructDef = StructDef {
    name: "snowflakeResult",
    type_string: "gosnowflake.snowflakeResult",
    fields: &[],
};
static SNOWFLAKE_ROWS: StructDef = StructDef {
    name: "snowflakeRows",
    type_string: "gosnowflake.snowflakeRows",
    fields: &[],
};
static SNOWFLAKE_RESULT_TYPE: GoType = Struct(&SNOWFLAKE_RESULT);
static SNOWFLAKE_ROWS_TYPE: GoType = Struct(&SNOWFLAKE_ROWS);

pub static EXEC_RESPONSE_DATA: StructDef = StructDef {
    name: "execResponseData",
    type_string: "gosnowflake.execResponseData",
    fields: &[
        (
            "parameters",
            Slice(&PARAMS, "[]gosnowflake.nameValueParameter"),
        ),
        (
            "rowtype",
            Slice(&ROW_TYPE_TYPE, "[]query.ExecResponseRowType"),
        ),
        ("rowset", Slice(&ROW, "[][]*string")),
        ("rowsetbase64", Str),
        ("total", Int("int64")),
        ("returned", Int("int64")),
        ("queryId", Str),
        ("sqlState", Str),
        ("databaseProvider", Str),
        ("finalDatabaseName", Str),
        ("finalSchemaName", Str),
        ("finalWarehouseName", Str),
        ("finalRoleName", Str),
        ("numberOfBinds", Int("int")),
        ("statementTypeId", Int("int64")),
        ("version", Int("int64")),
        ("chunks", Slice(&CHUNK_TYPE, "[]query.ExecResponseChunk")),
        ("qrmk", Str),
        ("chunkHeaders", Map(&Str, "map[string]string")),
        ("getResultUrl", Str),
        ("progressDesc", Str),
        ("queryAbortsAfterSecs", Int("time.Duration")),
        ("resultIds", Str),
        ("resultTypes", Str),
        ("queryResultFormat", Str),
        ("asyncResult", Ptr(&SNOWFLAKE_RESULT_TYPE)),
        ("asyncRows", Ptr(&SNOWFLAKE_ROWS_TYPE)),
        ("uploadInfo", Struct(&STAGE_INFO)),
        ("localLocation", Str),
        ("src_locations", Slice(&Str, "[]string")),
        ("parallel", Int("int64")),
        ("threshold", Int("int64")),
        ("autoCompress", Bool),
        ("overwrite", Bool),
        ("sourceCompression", Str),
        ("clientShowEncryptionParameter", Bool),
        (
            "encryptionMaterial",
            Either(
                &FILE_ENCRYPTION_SLICE,
                &FILE_ENCRYPTION_TYPE,
                "gosnowflake.encryptionWrapper",
            ),
        ),
        ("presignedUrls", Slice(&Str, "[]string")),
        ("stageInfo", Struct(&STAGE_INFO)),
        ("command", Str),
        ("kind", Str),
        ("operation", Str),
        ("queryContext", Raw),
    ],
};

pub static EXEC_RESPONSE: StructDef = StructDef {
    name: "execResponse",
    type_string: "gosnowflake.execResponse",
    fields: &[
        ("Data", Struct(&EXEC_RESPONSE_DATA)),
        ("message", Str),
        ("code", Str),
        ("success", Bool),
    ],
};
pub static EXEC_RESPONSE_TYPE: GoType = Struct(&EXEC_RESPONSE);

pub static RENEW_SESSION_RESPONSE_MAIN: StructDef = StructDef {
    name: "renewSessionResponseMain",
    type_string: "gosnowflake.renewSessionResponseMain",
    fields: &[
        ("sessionToken", Str),
        ("validityInSecondsST", Int("time.Duration")),
        ("masterToken", Str),
        ("validityInSecondsMT", Int("time.Duration")),
        ("sessionId", Int("int64")),
    ],
};

pub static RENEW_SESSION_RESPONSE: StructDef = StructDef {
    name: "renewSessionResponse",
    type_string: "gosnowflake.renewSessionResponse",
    fields: &[
        ("data", Struct(&RENEW_SESSION_RESPONSE_MAIN)),
        ("message", Str),
        ("code", Str),
        ("success", Bool),
    ],
};
pub static RENEW_SESSION_RESPONSE_TYPE: GoType = Struct(&RENEW_SESSION_RESPONSE);

pub static QUERY_CONTEXT_ENTRY: StructDef = StructDef {
    name: "queryContextEntry",
    type_string: "gosnowflake.queryContextEntry",
    fields: &[
        ("id", Int("int")),
        ("timestamp", Int("int64")),
        ("priority", Int("int")),
        ("context", Str),
    ],
};
static QUERY_CONTEXT_ENTRY_TYPE: GoType = Struct(&QUERY_CONTEXT_ENTRY);

pub static QUERY_CONTEXT: StructDef = StructDef {
    name: "queryContext",
    type_string: "gosnowflake.queryContext",
    fields: &[(
        "entries",
        Slice(&QUERY_CONTEXT_ENTRY_TYPE, "[]gosnowflake.queryContextEntry"),
    )],
};
pub static QUERY_CONTEXT_TYPE: GoType = Struct(&QUERY_CONTEXT);

// Keep the unused helpers referenced so every type above stays checked by the compiler.
#[allow(dead_code)]
static _UNUSED: [&GoType; 3] = [&PARAMS_SLICE, &STRINGS, &Float];
