#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
//! Differential proof of the Go-library building blocks against Go 1.27.3 outputs recorded
//! in tests/fixtures/expected/batch_*.json: `encoding/json` Unmarshal/Decoder into the
//! credential structs (syntax and type errors, field matching), `time.Parse(time.RFC3339)`
//! and `github.com/k1LoW/duration.Parse`.

use std::path::Path;

use base64::Engine;
use gcpauth::gojson::{self, DecodeError, Rec, StructDef, Ty, Val};
use gcpauth::structs::*;
use serde_json::Value;

fn load(name: &str) -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/expected")
        .join(format!("batch_{name}.json"));
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn rec_matches(rec: &Rec, def: &StructDef, go: &Value) -> bool {
    if go.is_null() {
        return true;
    }
    for f in def.fields {
        let g = &go[f.name];
        let ok = match (
            f.ty,
            rec.vals.iter().find(|(n, _)| *n == f.name).map(|(_, v)| v),
        ) {
            (Ty::Str, Some(Val::Str(s))) => g.as_str() == Some(s.as_str()),
            (Ty::Bool, Some(Val::Bool(b))) => g.as_bool() == Some(*b),
            (Ty::Int(_), Some(Val::Int(i))) => g.as_i64() == Some(*i),
            (Ty::StrSlice, Some(Val::StrSlice(v))) => match v {
                None => g.is_null(),
                Some(v) => g.as_array().is_some_and(|a| {
                    a.iter().map(|x| x.as_str()).collect::<Vec<_>>()
                        == v.iter().map(|s| Some(s.as_str())).collect::<Vec<_>>()
                }),
            },
            (Ty::StrMap, Some(Val::StrMap(m))) => match m {
                None => g.is_null(),
                Some(m) => {
                    let o = g.as_object();
                    o.is_some_and(|o| {
                        o.len() == m.len()
                            && m.iter()
                                .all(|(k, v)| o.get(k).and_then(Value::as_str) == Some(v))
                    })
                }
            },
            (Ty::PtrStruct(d), Some(Val::PtrStruct(r))) => match r {
                None => g.is_null(),
                Some(r) => rec_matches(r, d, g),
            },
            (Ty::Struct(d), Some(Val::Struct(r))) => rec_matches(r, d, g),
            (Ty::Raw, Some(Val::Raw(r))) => match r {
                None => g.is_null(),
                Some(b) => serde_json::from_slice::<Value>(b).ok().as_ref() == Some(g),
            },
            _ => false,
        };
        if !ok {
            eprintln!("field {} differs: go {g}", f.name);
            return false;
        }
    }
    true
}

fn target(t: &str) -> &'static StructDef {
    match t {
        "typeOnly" => &OAUTH2_TYPE_ONLY,
        "ServiceAccountFile" => &SERVICE_ACCOUNT_FILE,
        "ClientCredentialsFile" => &CLIENT_CREDENTIALS_FILE,
        "ExternalAccountFile" => &EXTERNAL_ACCOUNT_FILE,
        "ImpersonatedServiceAccountFile" => &IMPERSONATED_SA_FILE,
        "tokenJSON" => &AUTH_TOKEN_JSON,
        "metadataTokenResp" => &METADATA_TOKEN_RESP,
        _ => panic!("unknown target {t}"),
    }
}

/// The probe decodes into copies of the structs declared in package main; the library
/// structs live in other packages, so Go's type names differ only in the package.
fn probe_type_name(t: &str) -> String {
    t.replace("credsfile.", "main.")
        .replace("credentials.metadataTokenResp", "main.metadataTokenResp")
        .replace("auth.tokenJSON", "main.tokenJSON")
}

#[test]
fn json_matches_go() {
    let (mut ok, mut unsupported, mut bad) = (0, 0, Vec::new());
    for name in [
        "json_typeonly",
        "json_sa",
        "json_cc",
        "json_ea",
        "json_isa",
        "json_tokenjson",
        "decoder_md",
    ] {
        let b = load(name);
        let def = target(b["target"].as_str().unwrap());
        let decoder = b["kind"] == "decoder";
        for (i, r) in b["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .zip(b["results"].as_array().unwrap())
        {
            let input = base64::engine::general_purpose::STANDARD
                .decode(i.as_str().unwrap())
                .unwrap();
            let r = r.as_str().unwrap();
            // The probe decodes `var f *T; json.Unmarshal(b, &f)` for the credsfile types.
            let ptr_root = matches!(
                b["target"].as_str().unwrap(),
                "ServiceAccountFile"
                    | "ClientCredentialsFile"
                    | "ExternalAccountFile"
                    | "ImpersonatedServiceAccountFile"
            );
            let got = if decoder {
                gojson::decoder_decode_struct(&input, def)
            } else if ptr_root {
                gojson::unmarshal_struct_ptr(&input, def)
            } else {
                gojson::unmarshal_struct(&input, def)
            };
            let matched = match (&got, r.strip_prefix("ok "), r.strip_prefix("err ")) {
                (Ok(rec), Some(j), _) => rec_matches(rec, def, &serde_json::from_str(j).unwrap()),
                (Err(DecodeError::Go(t)), _, Some(e)) => probe_type_name(t) == e,
                (Err(DecodeError::Unsupported(_)), _, _) => {
                    unsupported += 1;
                    continue;
                }
                _ => false,
            };
            if matched {
                ok += 1;
            } else {
                bad.push(format!(
                    "{name} {:?}: go {r:?} rust {got:?}",
                    String::from_utf8_lossy(&input)
                ));
            }
        }
    }
    eprintln!(
        "json: {ok} match, {unsupported} unsupported, {} mismatches",
        bad.len()
    );
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn rfc3339_matches_go() {
    let b = load("rfc3339");
    let (mut ok, mut bad) = (0, Vec::new());
    for (i, r) in b["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .zip(b["results"].as_array().unwrap())
    {
        let got = match gcpauth::gotime::parse_rfc3339(i.as_str().unwrap()) {
            // Go prints t.UnixNano(), which wraps outside int64.
            Ok(t) => format!("ok {}", t.0 as i64),
            Err(Some(e)) => format!("err {e}"),
            Err(None) => "unsupported".into(),
        };
        if got == r.as_str().unwrap() {
            ok += 1;
        } else {
            bad.push(format!("{i}: go {r} rust {got}"));
        }
    }
    eprintln!("rfc3339: {ok} match, {} mismatches", bad.len());
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn duration_matches_go() {
    let b = load("duration");
    let (mut ok, mut bad) = (0, Vec::new());
    for (i, r) in b["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .zip(b["results"].as_array().unwrap())
    {
        let got = match gcpauth::duration::parse(i.as_str().unwrap()) {
            Ok(d) => format!("ok {d}"),
            Err(e) => format!("err {e}"),
        };
        if got == r.as_str().unwrap() {
            ok += 1;
        } else {
            bad.push(format!("{i}: go {r} rust {got}"));
        }
    }
    eprintln!("duration: {ok} match, {} mismatches", bad.len());
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
