// M3.2 QUIC bench client (Windows slice).
//
// This binary is bench tooling, not a new transport path: it reuses the real
// mf/0 Client (hello, envelope frame, ack) and keeps one stream per connection.
// The matrix driver supplies pre-signed envelopes on disk so the timed loop is
// transport-only (signing happens before the timer, outside this process).

use std::env;
use std::fs;
use std::process;
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mf_broker::transport::client::{Client, ConnectOptions};
use serde_json::Value;

struct Options {
    endpoint: String,
    ca: String,
    client_cert: String,
    client_key: String,
    envelopes: String,
    connections: usize,
    messages_per_connection: usize,
    warmup: usize,
    connect_concurrency: usize,
    out: String,
}

struct Semaphore {
    permits: Mutex<usize>,
    available: Condvar,
}

impl Semaphore {
    fn new(permits: usize) -> Self {
        Self {
            permits: Mutex::new(permits.max(1)),
            available: Condvar::new(),
        }
    }

    fn acquire(&self) {
        let mut permits = self.permits.lock().unwrap();
        while *permits == 0 {
            permits = self.available.wait(permits).unwrap();
        }
        *permits -= 1;
    }

    fn release(&self) {
        let mut permits = self.permits.lock().unwrap();
        *permits += 1;
        self.available.notify_one();
    }
}

fn arg_value(args: &[String], name: &str) -> Option<String> {
    let mut index = 0;
    while index < args.len() {
        if args[index] == name {
            return args.get(index + 1).cloned();
        }
        if let Some(rest) = args[index].strip_prefix(&format!("{name}=")) {
            return Some(rest.to_string());
        }
        index += 1;
    }
    None
}

fn required(args: &[String], name: &str) -> Result<String, String> {
    arg_value(args, name).ok_or_else(|| format!("missing {name}"))
}

fn parse_options(args: &[String]) -> Result<Options, String> {
    let connections = arg_value(args, "--connections")
        .unwrap_or_else(|| "1".to_string())
        .parse::<usize>()
        .map_err(|err| format!("invalid --connections: {err}"))?;
    let messages_per_connection = arg_value(args, "--messages-per-connection")
        .unwrap_or_else(|| "1".to_string())
        .parse::<usize>()
        .map_err(|err| format!("invalid --messages-per-connection: {err}"))?;
    let warmup = arg_value(args, "--warmup")
        .unwrap_or_else(|| "0".to_string())
        .parse::<usize>()
        .map_err(|err| format!("invalid --warmup: {err}"))?;
    let connect_concurrency = arg_value(args, "--connect-concurrency")
        .unwrap_or_else(|| "16".to_string())
        .parse::<usize>()
        .map_err(|err| format!("invalid --connect-concurrency: {err}"))?;
    Ok(Options {
        endpoint: required(args, "--endpoint")?,
        ca: required(args, "--ca")?,
        client_cert: required(args, "--client-cert")?,
        client_key: required(args, "--client-key")?,
        envelopes: required(args, "--envelopes")?,
        connections,
        messages_per_connection,
        warmup,
        connect_concurrency,
        out: required(args, "--out")?,
    })
}

fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

fn connect(options: &Options) -> Result<Client, String> {
    Client::connect(&ConnectOptions {
        endpoint: options.endpoint.clone(),
        tls: false,
        tls_ca: options.ca.clone(),
        tls_server_name: String::new(),
        tls_client_cert: options.client_cert.clone(),
        tls_client_key: options.client_key.clone(),
        timeout: Duration::from_secs(30),
        capabilities: Vec::new(),
    })
    .map_err(|err| format!("QUIC connect failed: {err}"))
}

fn send_accepted(client: &mut Client, envelope: &[u8]) -> Result<(), String> {
    let ack = client
        .send_envelope(envelope, 1)
        .map_err(|err| format!("send failed: {err}"))?;
    let state = ack
        .get("payload")
        .and_then(|payload| payload.get("state"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if state != "accepted" {
        return Err(format!("ack state is {state:?}, want \"accepted\""));
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let options = match parse_options(&args) {
        Ok(options) => options,
        Err(err) => {
            eprintln!("mf-quic-bench (rust): {err}");
            process::exit(2);
        }
    };
    if let Err(err) = run(&options) {
        eprintln!("mf-quic-bench (rust): {err}");
        process::exit(1);
    }
}

fn run(options: &Options) -> Result<(), String> {
    let pool = fs::read_to_string(&options.envelopes)
        .map_err(|err| format!("cannot read {}: {err}", options.envelopes))?;
    let envelopes: Vec<String> = pool
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect();
    let required = options.warmup + options.connections * options.messages_per_connection;
    if envelopes.len() < required {
        return Err(format!(
            "{} envelopes on disk, {required} required",
            envelopes.len()
        ));
    }

    if options.warmup > 0 {
        let mut client = connect(options)?;
        for index in 0..options.warmup {
            send_accepted(&mut client, envelopes[index].as_bytes())
                .map_err(|err| format!("warmup {index}: {err}"))?;
        }
        client.close();
    }

    let shared = Arc::new(envelopes);
    let barrier = Arc::new(Barrier::new(options.connections + 1));
    let semaphore = Arc::new(Semaphore::new(options.connect_concurrency));
    let results: Arc<Mutex<Vec<Result<(f64, Vec<f64>), String>>>> =
        Arc::new(Mutex::new(Vec::with_capacity(options.connections)));
    let mut handles = Vec::with_capacity(options.connections);
    for index in 0..options.connections {
        let shared = Arc::clone(&shared);
        let barrier = Arc::clone(&barrier);
        let semaphore = Arc::clone(&semaphore);
        let results = Arc::clone(&results);
        let endpoint = options.endpoint.clone();
        let ca = options.ca.clone();
        let client_cert = options.client_cert.clone();
        let client_key = options.client_key.clone();
        let warmup = options.warmup;
        let messages = options.messages_per_connection;
        handles.push(thread::spawn(move || {
            let local = Options {
                endpoint,
                ca,
                client_cert,
                client_key,
                envelopes: String::new(),
                connections: 0,
                messages_per_connection: 0,
                warmup: 0,
                connect_concurrency: 1,
                out: String::new(),
            };
            semaphore.acquire();
            let begin = Instant::now();
            let connected = connect(&local);
            let connect_ms = round3(begin.elapsed().as_secs_f64() * 1000.0);
            semaphore.release();
            let mut client = match connected {
                Ok(client) => client,
                Err(err) => {
                    // Every thread must reach the barrier exactly once, even on
                    // a failed connect, or the main thread would wait forever.
                    barrier.wait();
                    results.lock().unwrap().push(Err(err));
                    return;
                }
            };
            barrier.wait();
            let offset = warmup + index * messages;
            let mut latencies = Vec::with_capacity(messages);
            let mut failure: Option<String> = None;
            for message in 0..messages {
                let send_begin = Instant::now();
                let envelope = shared[offset + message].as_bytes();
                match send_accepted(&mut client, envelope) {
                    Ok(()) => latencies.push(round3(send_begin.elapsed().as_secs_f64() * 1000.0)),
                    Err(err) => {
                        failure = Some(format!("connection {index} message {message}: {err}"));
                        break;
                    }
                }
            }
            client.close();
            let outcome = match failure {
                Some(err) => Err(err),
                None => Ok((connect_ms, latencies)),
            };
            results.lock().unwrap().push(outcome);
        }));
    }

    let load_start = Instant::now();
    barrier.wait();
    for handle in handles {
        handle.join().map_err(|_| "client thread panicked".to_string())?;
    }
    let load_elapsed_ms = round3(load_start.elapsed().as_secs_f64() * 1000.0);

    let collected = results.lock().unwrap();
    let mut connect_ms = Vec::with_capacity(collected.len());
    let mut ack_ms = Vec::new();
    for outcome in collected.iter() {
        let (connect, latencies) = outcome.clone()?;
        connect_ms.push(connect);
        ack_ms.extend(latencies);
    }
    ack_ms.sort_by(|left, right| left.partial_cmp(right).unwrap_or(std::cmp::Ordering::Equal));
    let messages = ack_ms.len();
    let output = serde_json::json!({
        "ok": true,
        "connect_ms": connect_ms,
        "ack_ms": ack_ms,
        "load_elapsed_ms": load_elapsed_ms,
        "messages": messages,
    });
    let raw = serde_json::to_string_pretty(&output)
        .map_err(|err| format!("cannot serialize result: {err}"))?;
    fs::write(&options.out, raw).map_err(|err| format!("cannot write {}: {err}", options.out))?;
    println!(
        "MF_BENCH_CLIENT_OK {} messages={} elapsed_ms={:.3}",
        options.endpoint, messages, load_elapsed_ms
    );
    Ok(())
}
