mod boundary;
mod control;
mod l2;
mod manifest;
mod policy;
mod transport;

use std::env;
use std::fs;
use std::process;

fn usage() {
    eprintln!(
        "mf-broker (rust)\n  manifest\n  conformance\n  boundary-check --config <file>\n  transport-status\n  transport-serve --listen <endpoint> --trust <file> --state-dir <dir>\n  transport-send --endpoint <endpoint> --envelope-file <file>\n  transport-deliver --endpoint <endpoint> --envelope-file <file> --state-dir <dir>\n  transport-outbox --state-dir <dir> [--id <envelope-id>]\n  transport-receipt-apply --state-dir <dir> --trust <file> --receipt-file <file>\n  transport-receipt-state --state-dir <dir> --msg-id <uuidv7>\n  transport-journal-maintain --state-dir <dir> [--journal-policy <file>] [--apply] [--now <RFC3339 UTC>]\n  transport-spool --state-dir <dir>\n  --version"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        return;
    }
    match args[0].as_str() {
        "manifest" => match serde_json::to_string_pretty(&manifest::get()) {
            Ok(s) => println!("{s}"),
            Err(err) => {
                eprintln!("cannot serialize manifest: {err}");
                process::exit(3);
            }
        },
        "conformance" => process::exit(control::run()),
        "boundary-check" => {
            let idx = args
                .iter()
                .position(|a| a == "--config")
                .and_then(|i| args.get(i + 1));
            let Some(file) = idx else {
                eprintln!("boundary-check requires --config <file>");
                process::exit(3);
            };
            let text = match fs::read_to_string(file) {
                Ok(t) => t,
                Err(err) => {
                    eprintln!("cannot read config: {err}");
                    process::exit(3);
                }
            };
            let cfg: boundary::Config = match serde_json::from_str(&text) {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("invalid config JSON: {err}");
                    process::exit(3);
                }
            };
            match boundary::check_config(&cfg) {
                Ok(result) => match serde_json::to_string_pretty(&result) {
                    Ok(s) => {
                        println!("{s}");
                        if !result.ok {
                            process::exit(2);
                        }
                    }
                    Err(err) => {
                        eprintln!("cannot serialize result: {err}");
                        process::exit(3);
                    }
                },
                Err(err) => {
                    eprintln!("invalid config: {err}");
                    process::exit(2);
                }
            }
        }
        command if command.starts_with("transport-") => {
            process::exit(transport::run_cli(&args));
        }
        "--version" | "version" => println!("{}", manifest::get().impl_info.version),
        "--help" | "-h" => usage(),
        _ => {
            usage();
            process::exit(3);
        }
    }
}
