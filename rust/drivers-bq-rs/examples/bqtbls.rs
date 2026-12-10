//! A stand-in for `tbls out -t json <dsn> [-c cfg]` and `tbls doc [-c cfg] <dsn> <dir>`
//! restricted to `bq://` DSNs, for the end-to-end comparison with the Go binary (see
//! README "Proof"). Errors are printed like tbls (`fmt.Println(err)`, exit 1); a decline
//! prints `UNSUPPORTED: <reason>` on stderr and exits 3.

use config_rs::{Config, ConfigOption};
use datasource_rs::Analysis;
use schema_rs::Error;

fn run(args: &[String]) -> Result<Vec<u8>, Error> {
    let mut cfg_path = String::new();
    let mut pos = Vec::new();
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        if a == "-c" {
            cfg_path = it.next().cloned().unwrap_or_default();
        } else {
            pos.push(a.clone());
        }
    }
    let cmd = pos.first().cloned().unwrap_or_default();
    let mut c = Config::new()?;
    let mut options = vec![ConfigOption::DsnUrl(
        pos.get(1).cloned().unwrap_or_default(),
    )];
    if cmd == "doc" {
        options.push(ConfigOption::DocPath(
            pos.get(2).cloned().unwrap_or_default(),
        ));
    }
    c.load(&cfg_path, &options)?;
    let dsn = datasource_rs::Dsn::new(c.dsn.url.clone());
    let analysis = datasource_rs::analyze(&dsn).map_err(|e| match e {
        datasource_rs::Error::Go(m) => Error::Go(m),
        datasource_rs::Error::Unsupported(m) => Error::Unsupported(m),
    })?;
    let mut s = match analysis {
        Analysis::Bigquery {
            project_id,
            dataset_id,
            schema_name,
            env,
        } => drivers_bq_rs::analyze_bigquery(&project_id, &dataset_id, &schema_name, &env)?,
        _ => return Err(Error::Unsupported("not a bq:// DSN".into())),
    };
    c.modify_schema(&mut s)?;
    if cmd == "doc" {
        let mut out = Vec::new();
        let env = output_md_rs::GoEnv::process();
        if c.need_to_generate_er_images() {
            return Err(Error::Unsupported(
                "ER images: use er.format mermaid or er.skip (output-gviz-rs is not linked here)"
                    .into(),
            ));
        }
        output_md_rs::doc(&s, &c, true, false, None, &env, &mut out)?;
        return Ok(out);
    }
    Ok(s.to_json_output(false))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match run(&args) {
        Ok(out) => {
            use std::io::Write;
            let _ = std::io::stdout().write_all(&out);
        }
        Err(Error::Go(m)) => {
            println!("{m}");
            std::process::exit(1);
        }
        Err(Error::Unsupported(u)) => {
            eprintln!("UNSUPPORTED: {u}");
            std::process::exit(3);
        }
    }
}
