//! Endpoint resolution as aws-sdk-go-v2 does it: the partitions table and rule functions
//! (`internal/endpoints/awsrulesfn` v1.48.0, `smithy-go/endpoints/private/rulesfn`), the
//! binary-decision-diagram evaluator (`smithy-go/endpoints/private/bdd`) and the generated
//! rule sets of DynamoDB v1.74.0, STS v1.52.0, SSO v1.39.5, SSO OIDC v1.44.5 and Signin v1.13.1 (node tables
//! and condition/result functions copied from their `endpoints.go`).

use gohttp::url;

/// `awsrulesfn.PartitionConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Partition {
    pub name: &'static str,
    pub dns_suffix: &'static str,
    pub dual_stack_dns_suffix: &'static str,
    pub supports_fips: bool,
    pub supports_dual_stack: bool,
}

struct PartitionDef {
    /// The literal prefix of `regionRegex` (`^<prefix>\-\w+\-\d+$`); the aws partition's
    /// regex has a set of prefixes.
    prefixes: &'static [&'static str],
    regions: &'static [&'static str],
    config: Partition,
}

const fn p(name: &'static str, dns: &'static str, dual: &'static str) -> Partition {
    Partition {
        name,
        dns_suffix: dns,
        dual_stack_dns_suffix: dual,
        supports_fips: true,
        supports_dual_stack: true,
    }
}

/// `partitions.go` (from `partitions.json`; every region override is empty).
static PARTITIONS: &[PartitionDef] = &[
    PartitionDef {
        prefixes: &["us", "eu", "ap", "sa", "ca", "me", "af", "il", "mx"],
        regions: &[
            "af-south-1",
            "ap-east-1",
            "ap-east-2",
            "ap-northeast-1",
            "ap-northeast-2",
            "ap-northeast-3",
            "ap-south-1",
            "ap-south-2",
            "ap-southeast-1",
            "ap-southeast-2",
            "ap-southeast-3",
            "ap-southeast-4",
            "ap-southeast-5",
            "ap-southeast-6",
            "ap-southeast-7",
            "aws-global",
            "ca-central-1",
            "ca-west-1",
            "eu-central-1",
            "eu-central-2",
            "eu-north-1",
            "eu-south-1",
            "eu-south-2",
            "eu-west-1",
            "eu-west-2",
            "eu-west-3",
            "il-central-1",
            "me-central-1",
            "me-south-1",
            "me-west-1",
            "mx-central-1",
            "sa-east-1",
            "sa-west-1",
            "us-east-1",
            "us-east-2",
            "us-west-1",
            "us-west-2",
        ],
        config: p("aws", "amazonaws.com", "api.aws"),
    },
    PartitionDef {
        prefixes: &["cn"],
        regions: &["aws-cn-global", "cn-north-1", "cn-northwest-1"],
        config: p("aws-cn", "amazonaws.com.cn", "api.amazonwebservices.com.cn"),
    },
    PartitionDef {
        prefixes: &["eusc-de"],
        regions: &["eusc-de-east-1"],
        config: p("aws-eusc", "amazonaws.eu", "api.amazonwebservices.eu"),
    },
    PartitionDef {
        prefixes: &["us-iso"],
        regions: &["aws-iso-global", "us-iso-east-1", "us-iso-west-1"],
        config: p("aws-iso", "c2s.ic.gov", "api.aws.ic.gov"),
    },
    PartitionDef {
        prefixes: &["us-isob"],
        regions: &["aws-iso-b-global", "us-isob-east-1", "us-isob-west-1"],
        config: p("aws-iso-b", "sc2s.sgov.gov", "api.aws.scloud"),
    },
    PartitionDef {
        prefixes: &["eu-isoe"],
        regions: &["aws-iso-e-global", "eu-isoe-west-1"],
        config: p("aws-iso-e", "cloud.adc-e.uk", "api.cloud-aws.adc-e.uk"),
    },
    PartitionDef {
        prefixes: &["us-isof"],
        regions: &["aws-iso-f-global", "us-isof-east-1", "us-isof-south-1"],
        config: p("aws-iso-f", "csp.hci.ic.gov", "api.aws.hci.ic.gov"),
    },
    PartitionDef {
        prefixes: &["us-gov"],
        regions: &["aws-us-gov-global", "us-gov-east-1", "us-gov-west-1"],
        config: p("aws-us-gov", "amazonaws.com", "api.aws"),
    },
];

/// `^<prefix>\-\w+\-\d+$` (Go regexp: `\w` is `[0-9A-Za-z_]`, `\d` is `[0-9]`).
fn matches_region_regex(prefix: &str, region: &str) -> bool {
    let Some(rest) = region
        .strip_prefix(prefix)
        .and_then(|r| r.strip_prefix('-'))
    else {
        return false;
    };
    let Some((word, digits)) = rest.split_once('-') else {
        return false;
    };
    !word.is_empty()
        && word.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        && !digits.is_empty()
        && digits.bytes().all(|c| c.is_ascii_digit())
}

/// `awsrulesfn.GetPartition`.
pub fn get_partition(region: &str) -> Partition {
    for p in PARTITIONS {
        if p.regions.contains(&region) {
            return p.config.clone();
        }
    }
    for p in PARTITIONS {
        if p.prefixes.iter().any(|x| matches_region_regex(x, region)) {
            return p.config.clone();
        }
    }
    PARTITIONS
        .first()
        .map(|p| p.config.clone())
        .unwrap_or(p("aws", "amazonaws.com", "api.aws"))
}

/// `smithyhttp.ValidHostLabel`.
pub fn valid_host_label(label: &str) -> bool {
    let l = label.len();
    l != 0
        && l <= 63
        && label
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
}

/// `rulesfn.IsValidHostLabel`.
pub fn is_valid_host_label(input: &str, allow_sub_domains: bool) -> bool {
    let labels: Vec<&str> = if allow_sub_domains {
        input.split('.').collect()
    } else {
        vec![input]
    };
    labels
        .iter()
        .all(|l| valid_host_label(l) && !l.starts_with('-') && !l.ends_with('-'))
}

/// `endpoints.MapFIPSRegion`.
pub fn map_fips_region(region: &str) -> String {
    if region.contains("-fips-") || region.contains("fips-") || region.contains("-fips") {
        region
            .replace("-fips-", "-")
            .replace("fips-", "")
            .replace("-fips", "")
    } else {
        region.to_string()
    }
}

/// `rulesfn.ParseURL` (only the authority is used by the rule sets here).
fn parse_url_authority(input: &str) -> Option<String> {
    let u = url::parse(input).ok()?;
    if !u.raw_query.is_empty() || (u.scheme != "http" && u.scheme != "https") {
        return None;
    }
    Some(u.host.replace('%', "%25"))
}

/// `awsrulesfn.ParseARN`: (service, region, account id).
fn parse_arn(input: &str) -> Option<(String, String, String)> {
    if !input.starts_with("arn:") {
        return None;
    }
    let s: Vec<&str> = input.splitn(6, ':').collect();
    if s.len() != 6 {
        return None;
    }
    let (partition, service, region, account, resource) =
        (s.get(1)?, s.get(2)?, s.get(3)?, s.get(4)?, s.get(5)?);
    if partition.is_empty() || service.is_empty() || resource.is_empty() {
        return None;
    }
    Some((service.to_string(), region.to_string(), account.to_string()))
}

/// `bdd.Evaluate`.
fn evaluate(nodes: &[i32], root: i32, mut cond: impl FnMut(i32) -> bool) -> i32 {
    const RESULT_OFFSET: i32 = 100_000_000;
    let mut r = root;
    loop {
        if r >= RESULT_OFFSET {
            return r - RESULT_OFFSET;
        }
        if r == 1 || r == -1 {
            return 0;
        }
        let complement = r < 0;
        let idx = r.unsigned_abs() as usize;
        let base = (idx - 1) * 3;
        let (Some(c), Some(hi), Some(lo)) =
            (nodes.get(base), nodes.get(base + 1), nodes.get(base + 2))
        else {
            return 0;
        };
        r = if complement != cond(*c) { *hi } else { *lo };
    }
}

/// A resolved endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub url: String,
    /// A signing region the rules set (auth scheme properties), if any.
    pub signing_region: Option<String>,
}

/// Errors are Go texts (`endpoint rule error, ...`, `Failed to parse uri: ...`).
pub type EpResult = Result<Endpoint, String>;

fn ep(url: String) -> EpResult {
    url::parse(&url).map_err(|_| format!("Failed to parse uri: {url}"))?;
    Ok(Endpoint {
        url,
        signing_region: None,
    })
}

fn rule_err(m: &str) -> EpResult {
    Err(format!("endpoint rule error, {m}"))
}

fn no_match() -> EpResult {
    Err("endpoint resolution failed: no matching rule".into())
}

/// DynamoDB's `EndpointParameters` (after `WithDefaults`).
#[derive(Debug, Clone, Default)]
pub struct DdbParams {
    pub region: Option<String>,
    pub use_dual_stack: bool,
    pub use_fips: bool,
    pub endpoint: Option<String>,
    pub account_id: Option<String>,
    pub account_id_endpoint_mode: Option<String>,
    pub resource_arn: Option<String>,
}

static DDB_NODES: [i32; 270] = [
    -1, 1, -1, 0, 6, 3, 1, 4, 100000035, 2, 100000001, 5, 3, 100000002, 100000004, 1, 85, 7, 2, 69,
    8, 3, 38, 9, 4, 10, 100000035, 5, 100000007, 11, 11, 12, 77, 12, 18, 13, 13, 18, 14, 14, 18,
    15, 15, 18, 16, 16, 18, 17, 32, 100000017, 77, 17, 37, 19, 18, 20, 25, 19, 21, 25, 20, 22, 25,
    21, 23, 25, 22, 24, 25, 23, 36, 25, 24, 26, 32, 25, 27, 32, 26, 28, 32, 27, 29, 32, 28, 30, 32,
    29, 31, 32, 30, 35, 32, 31, 33, 37, 33, 34, 100000026, 35, 100000033, 100000034, 35, 100000031,
    100000032, 35, 100000029, 100000030, 32, 100000027, 77, 4, 39, 100000035, 5, 100000006, 40, 9,
    41, 100000028, 11, 42, 68, 12, 48, 43, 13, 48, 44, 14, 48, 45, 15, 48, 46, 16, 48, 47, 32,
    100000017, 68, 17, 67, 49, 18, 50, 55, 19, 51, 55, 20, 52, 55, 21, 53, 55, 22, 54, 55, 23, 66,
    55, 24, 56, 62, 25, 57, 62, 26, 58, 62, 27, 59, 62, 28, 60, 62, 29, 61, 62, 30, 65, 62, 31, 63,
    67, 33, 64, 100000026, 35, 100000024, 100000025, 35, 100000022, 100000023, 35, 100000020,
    100000021, 32, 100000027, 68, 35, 100000018, 100000019, 3, 78, 70, 4, 71, 100000035, 5,
    100000005, 72, 6, 73, 100000016, 11, 74, 75, 32, 100000008, 75, 34, 77, 76, 35, 100000014,
    100000015, 35, 100000012, 100000013, 4, 79, 100000035, 5, 100000005, 80, 6, 81, 100000011, 9,
    82, 100000011, 11, 83, 84, 32, 100000008, 84, 35, 100000009, 100000010, 2, 100000001, 86, 3,
    100000002, 87, 4, 88, 100000004, 7, 89, 100000004, 8, 100000003, 90, 10, 100000003, 100000004,
];

/// DynamoDB's `resolver.ResolveEndpoint`.
pub fn resolve_dynamodb(p: &DdbParams) -> EpResult {
    #[derive(Default)]
    struct C {
        part: Option<Partition>,
        authority: Option<String>,
        arn2: Option<(String, String, String)>,
        first_arn: Option<String>,
        arn1: Option<(String, String, String)>,
    }
    let mut c = C::default();
    let region = p.region.clone().unwrap_or_default();
    let mode = p.account_id_endpoint_mode.clone().unwrap_or_default();
    let part = |c: &C| c.part.clone().unwrap_or_else(|| get_partition(""));
    let r = evaluate(&DDB_NODES, 2, |idx| match idx {
        0 => p.region.is_some(),
        1 => p.endpoint.is_some(),
        2 => p.use_fips,
        3 => p.use_dual_stack,
        4 => {
            c.part = Some(get_partition(&region));
            true
        }
        5 => region == "local",
        6 => part(&c).supports_fips,
        7 => match p.endpoint.as_deref().and_then(parse_url_authority) {
            Some(a) => {
                c.authority = Some(a);
                true
            }
            None => false,
        },
        8 => {
            c.authority.as_deref()
                == Some(&format!(
                    "dynamodb.{region}.{}",
                    part(&c).dual_stack_dns_suffix
                ))
        }
        9 => part(&c).supports_dual_stack,
        10 => {
            c.authority.as_deref()
                == Some(&format!(
                    "search-dynamodb.{region}.{}",
                    part(&c).dual_stack_dns_suffix
                ))
        }
        11 => p.account_id_endpoint_mode.is_some(),
        12 => region == "us-gov-east-1",
        13 => region == "cn-north-1",
        14 => region == "cn-northwest-1",
        15 => region == "us-gov-west-1",
        16 => part(&c).name == "aws",
        17 => mode == "disabled",
        18 => p.resource_arn.is_some(),
        19 => match p.resource_arn.as_deref().and_then(parse_arn) {
            Some(a) => {
                c.arn2 = Some(a);
                true
            }
            None => false,
        },
        20 => c.arn2.as_ref().is_some_and(|a| a.0 == "dynamodb"),
        21 => c.arn2.as_ref().is_some_and(|a| a.1 == region),
        22 => c
            .arn2
            .as_ref()
            .is_some_and(|a| is_valid_host_label(&a.2, false)),
        23 => c
            .arn2
            .as_ref()
            .is_some_and(|a| is_valid_host_label(&a.1, false)),
        // ResourceArnList is never bound by the operations this crate calls.
        24 | 25 => false,
        26 => match c.first_arn.as_deref().and_then(parse_arn) {
            Some(a) => {
                c.arn1 = Some(a);
                true
            }
            None => false,
        },
        27 => c.arn1.as_ref().is_some_and(|a| a.1 == region),
        28 => c.arn1.as_ref().is_some_and(|a| a.0 == "dynamodb"),
        29 => c
            .arn1
            .as_ref()
            .is_some_and(|a| is_valid_host_label(&a.2, false)),
        30 => c
            .arn1
            .as_ref()
            .is_some_and(|a| is_valid_host_label(&a.1, false)),
        31 => p.account_id.is_some(),
        32 => mode == "required",
        33 => is_valid_host_label(p.account_id.as_deref().unwrap_or_default(), false),
        34 => part(&c).name == "aws-us-gov",
        // IsSearchOperation is never set by the operations this crate calls.
        35 => false,
        _ => false,
    });
    let pt = part(&c);
    let (ds, dns) = (pt.dual_stack_dns_suffix, pt.dns_suffix);
    let acct2 = c.arn2.as_ref().map(|a| a.2.clone()).unwrap_or_default();
    let acct1 = c.arn1.as_ref().map(|a| a.2.clone()).unwrap_or_default();
    let acct = p.account_id.clone().unwrap_or_default();
    match r {
        0 => no_match(),
        1 => rule_err("Invalid Configuration: FIPS and custom endpoint are not supported"),
        2 => rule_err("Invalid Configuration: Dualstack and custom endpoint are not supported"),
        3 => rule_err(
            "Endpoint override is not supported for dual-stack endpoints. Please enable dual-stack functionality by enabling the configuration. For more details, see: https://docs.aws.amazon.com/sdkref/latest/guide/feature-endpoints.html",
        ),
        4 => ep(p.endpoint.clone().unwrap_or_default()),
        5 => rule_err("Invalid Configuration: FIPS and local endpoint are not supported"),
        6 => rule_err("Invalid Configuration: Dualstack and local endpoint are not supported"),
        7 => Ok(Endpoint {
            url: "http://localhost:8000".into(),
            signing_region: Some("us-east-1".into()),
        }),
        8 => rule_err(
            "Invalid Configuration: AccountIdEndpointMode is required and FIPS is enabled, but FIPS account endpoints are not supported",
        ),
        9 => ep(format!("https://search-dynamodb-fips.{region}.{ds}")),
        10 => ep(format!("https://dynamodb-fips.{region}.{ds}")),
        11 => rule_err(
            "FIPS and DualStack are enabled, but this partition does not support one or both",
        ),
        12 => ep(format!("https://search-dynamodb.{region}.{dns}")),
        13 => ep(format!("https://dynamodb.{region}.{dns}")),
        14 => ep(format!("https://search-dynamodb-fips.{region}.{dns}")),
        15 => ep(format!("https://dynamodb-fips.{region}.{dns}")),
        16 => rule_err("FIPS is enabled but this partition does not support FIPS"),
        17 => rule_err(
            "Invalid Configuration: AccountIdEndpointMode is required but account endpoints are not supported in this region",
        ),
        18 => ep(format!("https://search-dynamodb.{region}.{ds}")),
        19 => ep(format!("https://dynamodb.{region}.{ds}")),
        20 => ep(format!("https://{acct2}.search-ddb.{region}.{ds}")),
        21 => ep(format!("https://{acct2}.ddb.{region}.{ds}")),
        22 => ep(format!("https://{acct1}.search-ddb.{region}.{ds}")),
        23 => ep(format!("https://{acct1}.ddb.{region}.{ds}")),
        24 => ep(format!("https://{acct}.search-ddb.{region}.{ds}")),
        25 => ep(format!("https://{acct}.ddb.{region}.{ds}")),
        26 => rule_err("Credentials-sourced account ID parameter is invalid"),
        27 => rule_err(
            "AccountIdEndpointMode is required but no AccountID was provided or able to be loaded",
        ),
        28 => rule_err("DualStack is enabled but this partition does not support DualStack"),
        29 => ep(format!("https://{acct2}.search-ddb.{region}.{dns}")),
        30 => ep(format!("https://{acct2}.ddb.{region}.{dns}")),
        31 => ep(format!("https://{acct1}.search-ddb.{region}.{dns}")),
        32 => ep(format!("https://{acct1}.ddb.{region}.{dns}")),
        33 => ep(format!("https://{acct}.search-ddb.{region}.{dns}")),
        34 => ep(format!("https://{acct}.ddb.{region}.{dns}")),
        35 => rule_err("Invalid Configuration: Missing Region"),
        n => Err(format!("endpoint rule error, invalid result index: {n}")),
    }
}

/// The common parameters of the STS / SSO / SSO OIDC rule sets.
#[derive(Debug, Clone, Default)]
pub struct Params {
    pub region: Option<String>,
    pub use_dual_stack: bool,
    pub use_fips: bool,
    pub endpoint: Option<String>,
}

static STS_NODES: [i32; 93] = [
    -1, 1, -1, 0, 30, 3, 1, 4, 100000014, 2, 5, 100000014, 3, 25, 6, 4, 24, 7, 5, 100000001, 8, 6,
    9, 100000013, 7, 100000001, 10, 10, 100000001, 11, 11, 100000001, 12, 12, 100000001, 13, 13,
    100000001, 14, 14, 100000001, 15, 15, 100000001, 16, 16, 100000001, 17, 17, 100000001, 18, 18,
    100000001, 19, 19, 100000001, 20, 20, 100000001, 21, 21, 100000001, 22, 22, 100000001, 23, 23,
    100000001, 100000002, 8, 100000011, 100000012, 4, 28, 26, 9, 27, 100000010, 24, 100000008,
    100000009, 8, 29, 100000007, 9, 100000006, 100000007, 3, 100000003, 31, 4, 100000004,
    100000005,
];

/// STS's rule set (`UseGlobalEndpoint` is never bound: false).
pub fn resolve_sts(p: &Params) -> EpResult {
    let region = p.region.clone().unwrap_or_default();
    let mut part: Option<Partition> = None;
    let r = evaluate(&STS_NODES, 2, |idx| {
        let pt = || part.clone().unwrap_or_else(|| get_partition(""));
        match idx {
            0 => p.endpoint.is_some(),
            1 => p.region.is_some(),
            2 => {
                part = Some(get_partition(&region));
                true
            }
            3 => p.use_fips,
            4 => p.use_dual_stack,
            5 => region == "aws-global",
            6 => false,
            7 => region == "eu-central-1",
            8 => pt().supports_dual_stack,
            9 => pt().supports_fips,
            10 => region == "ap-south-1",
            11 => region == "eu-north-1",
            12 => region == "eu-west-1",
            13 => region == "eu-west-2",
            14 => region == "eu-west-3",
            15 => region == "sa-east-1",
            16 => region == "us-east-1",
            17 => region == "us-east-2",
            18 => region == "us-west-2",
            19 => region == "us-west-1",
            20 => region == "ca-central-1",
            21 => region == "ap-southeast-1",
            22 => region == "ap-northeast-1",
            23 => region == "ap-southeast-2",
            24 => pt().name == "aws-us-gov",
            _ => false,
        }
    });
    let pt = part.unwrap_or_else(|| get_partition(""));
    match r {
        0 => no_match(),
        1 => Ok(Endpoint {
            url: "https://sts.amazonaws.com".into(),
            signing_region: Some("us-east-1".into()),
        }),
        2 => Ok(Endpoint {
            url: format!("https://sts.{region}.{}", pt.dns_suffix),
            signing_region: Some(region.clone()),
        }),
        3 => rule_err("Invalid Configuration: FIPS and custom endpoint are not supported"),
        4 => rule_err("Invalid Configuration: Dualstack and custom endpoint are not supported"),
        5 => ep(p.endpoint.clone().unwrap_or_default()),
        6 => ep(format!(
            "https://sts-fips.{region}.{}",
            pt.dual_stack_dns_suffix
        )),
        7 => rule_err(
            "FIPS and DualStack are enabled, but this partition does not support one or both",
        ),
        8 => ep(format!("https://sts.{region}.amazonaws.com")),
        9 => ep(format!("https://sts-fips.{region}.{}", pt.dns_suffix)),
        10 => rule_err("FIPS is enabled but this partition does not support FIPS"),
        11 => ep(format!("https://sts.{region}.{}", pt.dual_stack_dns_suffix)),
        12 => rule_err("DualStack is enabled but this partition does not support DualStack"),
        13 => ep(format!("https://sts.{region}.{}", pt.dns_suffix)),
        14 => rule_err("Invalid Configuration: Missing Region"),
        n => Err(format!("endpoint rule error, invalid result index: {n}")),
    }
}

static SSO_NODES: [i32; 42] = [
    -1, 1, -1, 0, 13, 3, 1, 4, 100000012, 2, 5, 100000012, 3, 8, 6, 4, 7, 100000011, 5, 100000009,
    100000010, 4, 11, 9, 6, 10, 100000008, 7, 100000006, 100000007, 5, 12, 100000005, 6, 100000004,
    100000005, 3, 100000001, 14, 4, 100000002, 100000003,
];

/// SSO (`portal.sso`) and SSO OIDC (`oidc`) share one rule shape (same node table).
pub fn resolve_sso_like(host: &str, p: &Params) -> EpResult {
    let region = p.region.clone().unwrap_or_default();
    let mut part: Option<Partition> = None;
    let r = evaluate(&SSO_NODES, 2, |idx| {
        let pt = || part.clone().unwrap_or_else(|| get_partition(""));
        match idx {
            0 => p.endpoint.is_some(),
            1 => p.region.is_some(),
            2 => {
                part = Some(get_partition(&region));
                true
            }
            3 => p.use_fips,
            4 => p.use_dual_stack,
            5 => pt().supports_dual_stack,
            6 => pt().supports_fips,
            7 => pt().name == "aws-us-gov",
            _ => false,
        }
    });
    let pt = part.unwrap_or_else(|| get_partition(""));
    let (fips, plain) = match host {
        "portal.sso" => ("portal.sso-fips", "portal.sso"),
        _ => ("oidc-fips", "oidc"),
    };
    match r {
        0 => no_match(),
        1 => rule_err("Invalid Configuration: FIPS and custom endpoint are not supported"),
        2 => rule_err("Invalid Configuration: Dualstack and custom endpoint are not supported"),
        3 => ep(p.endpoint.clone().unwrap_or_default()),
        4 => ep(format!(
            "https://{fips}.{region}.{}",
            pt.dual_stack_dns_suffix
        )),
        5 => rule_err(
            "FIPS and DualStack are enabled, but this partition does not support one or both",
        ),
        6 => ep(format!("https://{plain}.{region}.amazonaws.com")),
        7 => ep(format!("https://{fips}.{region}.{}", pt.dns_suffix)),
        8 => rule_err("FIPS is enabled but this partition does not support FIPS"),
        9 => ep(format!(
            "https://{plain}.{region}.{}",
            pt.dual_stack_dns_suffix
        )),
        10 => rule_err("DualStack is enabled but this partition does not support DualStack"),
        11 => ep(format!("https://{plain}.{region}.{}", pt.dns_suffix)),
        12 => rule_err("Invalid Configuration: Missing Region"),
        n => Err(format!("endpoint rule error, invalid result index: {n}")),
    }
}

static SIGNIN_NODES: [i32; 120] = [
    -1, 1, -1, 0, 6, 3, 2, 36, 4, 4, 5, 100000027, 6, 100000004, 100000027, 1, 29, 7, 2, 36, 8, 3,
    9, 31, 4, 22, 10, 5, 19, 11, 7, 21, 12, 8, 100000007, 13, 10, 100000008, 14, 12, 100000009, 15,
    13, 100000010, 16, 14, 100000011, 17, 15, 100000012, 18, 16, 100000013, 100000016, 6,
    100000005, 20, 7, 21, 100000006, 17, 100000024, 100000025, 6, 100000004, 23, 7, 27, 24, 9,
    100000014, 25, 10, 100000015, 26, 11, 100000022, 100000023, 11, 28, 100000021, 17, 100000020,
    100000021, 2, 35, 30, 3, 39, 31, 4, 32, 100000027, 6, 100000004, 33, 7, 100000027, 34, 9,
    100000014, 100000027, 3, 39, 36, 4, 38, 37, 7, 100000018, 100000019, 6, 100000004, 100000017,
    5, 100000001, 40, 8, 100000002, 100000003,
];

/// Signin v1.13.1 `resolver.ResolveEndpoint` for `CreateOAuth2Token` (`IsControlPlane`
/// false, `IsOAuthEndpoint` unset).
pub fn resolve_signin(p: &Params) -> EpResult {
    let region = p.region.clone().unwrap_or_default();
    let mut part: Option<Partition> = None;
    let r = evaluate(&SIGNIN_NODES, 2, |idx| {
        let pt = || part.clone().unwrap_or_else(|| get_partition(""));
        match idx {
            0 => p.region.is_some(),
            1 => false,
            2 => p.endpoint.is_some(),
            3 => {
                part = Some(get_partition(&region));
                true
            }
            4 => p.use_fips,
            5 => pt().name == "aws",
            6 => false,
            7 => p.use_dual_stack,
            8 => pt().name == "aws-cn",
            9 => region == "us-gov-west-1",
            10 => pt().name == "aws-us-gov",
            11 => pt().supports_fips,
            12 => pt().name == "aws-iso",
            13 => pt().name == "aws-iso-b",
            14 => pt().name == "aws-iso-f",
            15 => pt().name == "aws-iso-e",
            16 => pt().name == "aws-eusc",
            17 => pt().supports_dual_stack,
            _ => false,
        }
    });
    let pt = part.unwrap_or_else(|| get_partition(""));
    let with_region = |mut e: Endpoint| {
        e.signing_region = Some(region.clone());
        e
    };
    match r {
        0 => no_match(),
        1 => ep(format!("https://signin.{region}.api.aws")).map(with_region),
        2 => ep(format!(
            "https://signin.{region}.api.amazonwebservices.com.cn"
        ))
        .map(with_region),
        3 => ep(format!(
            "https://signin.{region}.{}",
            pt.dual_stack_dns_suffix
        ))
        .map(with_region),
        4 => rule_err(
            "FIPS endpoints are not supported for OAuth operations. Disable FIPS or use a non-OAuth operation.",
        ),
        5 => ep(format!("https://{region}.oauth.signin.aws")).map(with_region),
        6 => ep(format!("https://{region}.signin.aws.amazon.com")),
        7 => ep(format!("https://{region}.signin.amazonaws.cn")),
        8 => ep(format!("https://{region}.signin.amazonaws-us-gov.com")),
        9 => ep(format!("https://{region}.signin.c2shome.ic.gov")),
        10 => ep(format!("https://{region}.signin.sc2shome.sgov.gov")),
        11 => ep(format!("https://{region}.signin.csphome.hci.ic.gov")),
        12 => ep(format!("https://{region}.signin.csphome.adc-e.uk")),
        13 => ep(format!("https://{region}.signin.amazonaws-eusc.eu")),
        14 => ep("https://signin-fips.amazonaws-us-gov.com".to_string()),
        15 => ep(format!("https://{region}.signin-fips.amazonaws-us-gov.com")),
        16 => ep(format!("https://{region}.signin.{}", pt.dns_suffix)),
        17 => rule_err("Invalid Configuration: FIPS and custom endpoint are not supported"),
        18 => rule_err("Invalid Configuration: Dualstack and custom endpoint are not supported"),
        19 => ep(p.endpoint.clone().unwrap_or_default()),
        20 => ep(format!(
            "https://signin-fips.{region}.{}",
            pt.dual_stack_dns_suffix
        )),
        21 => rule_err(
            "FIPS and DualStack are enabled, but this partition does not support one or both",
        ),
        22 => ep(format!("https://signin-fips.{region}.{}", pt.dns_suffix)),
        23 => rule_err("FIPS is enabled but this partition does not support FIPS"),
        24 => ep(format!(
            "https://signin.{region}.{}",
            pt.dual_stack_dns_suffix
        )),
        25 => rule_err("DualStack is enabled but this partition does not support DualStack"),
        26 => ep(format!("https://signin.{region}.{}", pt.dns_suffix)),
        27 => rule_err("Invalid Configuration: Missing Region"),
        n => Err(format!("endpoint rule error, invalid result index: {n}")),
    }
}

/// `smithyhttp.JoinPath`.
pub fn join_path(a: &str, b: &str) -> String {
    let mut a = if a.is_empty() {
        "/".to_string()
    } else if !a.starts_with('/') {
        format!("/{a}")
    } else {
        a.to_string()
    };
    let b = b.strip_prefix('/').unwrap_or(b);
    if !b.is_empty() && a.len() > 1 && !a.ends_with('/') {
        a.push('/');
    }
    a + b
}

/// `smithyhttp.ValidateEndpointHost`.
pub fn validate_endpoint_host(host: &str) -> Result<(), String> {
    let mut errors = String::new();
    let (hostname, port) = if host.contains(':') {
        match split_host_port(host) {
            Ok((h, p)) => (h, p),
            Err(e) => {
                errors.push_str(&format!("\n endpoint {host}, failed to parse, got {e}"));
                (String::new(), String::new())
            }
        }
    } else {
        (host.to_string(), String::new())
    };
    if host.contains(':') {
        let ok = port.parse::<i64>().is_ok_and(|p| (0..=65535).contains(&p)) && go_atoi_ok(&port);
        if !ok {
            errors.push_str(&format!(
                "port number should be in range [0-65535], got {port}"
            ));
        }
    }
    let labels: Vec<&str> = hostname.split('.').collect();
    let n = labels.len();
    for (i, l) in labels.iter().enumerate() {
        let last = i + 1 == n;
        if (last && !l.is_empty() && !valid_host_label(l)) || (!last && !valid_host_label(l)) {
            errors.push_str(
                "\nendpoint host domain labels must match \"[a-zA-Z0-9-]{1,63}\", but found: ",
            );
            errors.push_str(l);
        }
    }
    if hostname.is_empty() && !port.is_empty() {
        errors.push_str("\nendpoint host with port must not be empty");
    }
    if hostname.len() > 255 {
        errors.push_str(&format!(
            "\nendpoint host must be less than 255 characters, but was {}",
            hostname.len()
        ));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!("invalid endpoint host{errors}"))
    }
}

/// `strconv.Atoi` accepts an optional sign and decimal digits.
fn go_atoi_ok(s: &str) -> bool {
    let d = s.strip_prefix(['+', '-']).unwrap_or(s);
    !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit())
}

/// `net.SplitHostPort`: (host, port) or Go's `*net.AddrError` text.
pub fn split_host_port(hostport: &str) -> Result<(String, String), String> {
    let addr_err = |why: &str| Err(format!("address {hostport}: {why}"));
    let Some(i) = hostport.rfind(':') else {
        return addr_err("missing port in address");
    };
    let b = hostport.as_bytes();
    let (host, j, k);
    if b.first() == Some(&b'[') {
        let Some(end) = hostport.find(']') else {
            return addr_err("missing ']' in address");
        };
        if end + 1 == hostport.len() {
            return addr_err("missing port in address");
        } else if end + 1 != i {
            if b.get(end + 1) == Some(&b':') {
                return addr_err("too many colons in address");
            }
            return addr_err("missing port in address");
        }
        host = hostport.get(1..end).unwrap_or_default();
        j = 1;
        k = end + 1;
    } else {
        host = hostport.get(..i).unwrap_or_default();
        if host.contains(':') {
            return addr_err("too many colons in address");
        }
        j = 0;
        k = 0;
    }
    if hostport.get(j..).unwrap_or_default().contains('[') {
        return addr_err("unexpected '[' in address");
    }
    if hostport.get(k..).unwrap_or_default().contains(']') {
        return addr_err("unexpected ']' in address");
    }
    Ok((
        host.to_string(),
        hostport.get(i + 1..).unwrap_or_default().to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ddb(region: &str) -> DdbParams {
        DdbParams {
            region: Some(region.into()),
            account_id_endpoint_mode: Some("preferred".into()),
            ..DdbParams::default()
        }
    }

    #[test]
    fn partitions() {
        assert_eq!(get_partition("ap-northeast-1").name, "aws");
        assert_eq!(get_partition("us-gov-west-1").name, "aws-us-gov");
        assert_eq!(get_partition("cn-north-9").name, "aws-cn");
        assert_eq!(get_partition("us-iso-east-9").name, "aws-iso");
        assert_eq!(get_partition("us-isob-x-1").name, "aws-iso-b");
        assert_eq!(get_partition("eusc-de-x-1").name, "aws-eusc");
        assert_eq!(get_partition("xx-yy-1").name, "aws");
        assert!(!matches_region_regex("us", "us-iso-east-1"));
    }

    #[test]
    fn dynamodb_rules() {
        assert_eq!(
            resolve_dynamodb(&ddb("ap-northeast-1")).map(|e| e.url),
            Ok("https://dynamodb.ap-northeast-1.amazonaws.com".into())
        );
        let mut p = ddb("us-east-1");
        p.account_id = Some("123456789012".into());
        assert_eq!(
            resolve_dynamodb(&p).map(|e| e.url),
            Ok("https://123456789012.ddb.us-east-1.amazonaws.com".into())
        );
        p.use_fips = true;
        assert_eq!(
            resolve_dynamodb(&p).map(|e| e.url),
            Ok("https://dynamodb-fips.us-east-1.amazonaws.com".into())
        );
        let l = resolve_dynamodb(&ddb("local")).expect("local");
        assert_eq!(l.url, "http://localhost:8000");
        assert_eq!(l.signing_region.as_deref(), Some("us-east-1"));
        let mut p = ddb("us-east-1");
        p.endpoint = Some("http://localhost:1".into());
        p.use_fips = true;
        assert_eq!(
            resolve_dynamodb(&p),
            Err("endpoint rule error, Invalid Configuration: FIPS and custom endpoint are not supported".into())
        );
        assert_eq!(
            resolve_dynamodb(&DdbParams::default()),
            Err("endpoint rule error, Invalid Configuration: Missing Region".into())
        );
    }

    #[test]
    fn other_rules() {
        let p = Params {
            region: Some("eu-west-1".into()),
            ..Params::default()
        };
        assert_eq!(
            resolve_sts(&p).map(|e| e.url),
            Ok("https://sts.eu-west-1.amazonaws.com".into())
        );
        assert_eq!(
            resolve_sso_like("portal.sso", &p).map(|e| e.url),
            Ok("https://portal.sso.eu-west-1.amazonaws.com".into())
        );
        assert_eq!(
            resolve_sso_like("oidc", &p).map(|e| e.url),
            Ok("https://oidc.eu-west-1.amazonaws.com".into())
        );
        let g = Params {
            region: Some("aws-global".into()),
            ..Params::default()
        };
        assert_eq!(
            resolve_sts(&g).map(|e| e.url),
            Ok("https://sts.amazonaws.com".into())
        );
    }

    #[test]
    fn helpers() {
        assert_eq!(join_path("", "/"), "/");
        assert_eq!(join_path("/base", "/"), "/base");
        assert_eq!(map_fips_region("fips-us-east-1"), "us-east-1");
        assert!(validate_endpoint_host("localhost:8000").is_ok());
        assert_eq!(
            validate_endpoint_host("bad_host"),
            Err("invalid endpoint host\nendpoint host domain labels must match \"[a-zA-Z0-9-]{1,63}\", but found: bad_host".into())
        );
    }
}
