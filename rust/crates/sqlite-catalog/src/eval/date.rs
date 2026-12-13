//! The date and time functions of date.c.

use super::unsupported;
use super::value::V;
use crate::Error;

pub fn call(name: &str, _args: &[V]) -> Result<V, Error> {
    Err(unsupported(format!("the SQL function {name}()")))
}
