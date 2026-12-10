//! `cargo run --example xlsx -- <schema.json> <out.xlsx> [config.yml]`: the workbook
//! `tbls out -t xlsx` writes for a schema JSON (with `ModifySchema` when a config is given).

use config_rs::{Config, ConfigOption};
use schema_rs::Schema;

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let (Some(schema), Some(out)) = (args.get(1), args.get(2)) else {
        return Err("usage: xlsx <schema.json> <out.xlsx> [config.yml]".into());
    };
    let mut c = Config::new().map_err(|e| e.to_string())?;
    let text = std::fs::read(schema).map_err(|e| e.to_string())?;
    let mut s = Schema::load_json(&text).map_err(|e| e.to_string())?;
    if let Some(cfg) = args.get(3) {
        let opts = [ConfigOption::Distance(0)];
        c.load(cfg, &opts).map_err(|e| e.to_string())?;
        c.modify_schema(&mut s).map_err(|e| e.to_string())?;
    }
    let bytes = output_xlsx_rs::output_schema(&c, &s).map_err(|e| e.to_string())?;
    std::fs::write(out, bytes).map_err(|e| e.to_string())
}
