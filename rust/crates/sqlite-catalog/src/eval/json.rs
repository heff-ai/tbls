//! JSON functions of json.c (placeholder).
use super::value::V;
use super::{Engine, SrcRow};
use crate::Error;

pub(super) fn each_rows(_eng: &Engine, name: &str, _argv: &[V]) -> Result<Vec<SrcRow>, Error> {
    Err(Error::Internal(format!("{name}")))
}
