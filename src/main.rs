mod etw;
mod net;
mod tui;

use std::collections::HashMap;
use std::env;

use net::enumerate_connections;
use rs_net_radar::{Command, SortMode, USAGE, format_plain_table, parse_args, sort_conns};

fn cmd_once() -> Result<(), String> {
    let mut cache = HashMap::new();
    let conns = enumerate_connections(&mut cache)?;
    let mut refs: Vec<_> = conns.iter().collect();
    sort_conns(&mut refs, SortMode::Process);
    let note = if etw::is_elevated() {
        "note: bandwidth rates require live sampling (run `net-radar` for TUI)"
    } else {
        "run as admin for per-process bandwidth"
    };
    print!("{}", format_plain_table(&refs, Some(note)));
    Ok(())
}

fn run() -> Result<(), String> {
    match parse_args(env::args().skip(1))? {
        Command::Help => {
            print!("{USAGE}");
            Ok(())
        }
        Command::Once => cmd_once(),
        Command::Tui => tui::run_tui(),
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
