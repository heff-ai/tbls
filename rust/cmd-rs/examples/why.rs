//! Debug aid: prints what the port answers for `tbls <command> <args...>`, or why it declines.
fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = argv.split_first() else {
        return;
    };
    let spec = cmd_rs::specs::of(cmd).expect("command");
    let Some(p) = cmd_rs::flags::parse(spec, rest) else {
        println!("flags: declined");
        return;
    };
    let a = match cmd.as_str() {
        "out" => cmd_rs::commands::out(&p),
        "ls" => cmd_rs::commands::ls(&p),
        _ => return,
    };
    match a {
        Ok(d) => println!("code {} ({} bytes)", d.code, d.stdout.len()),
        Err(e) => println!("{e:?}"),
    }
}
