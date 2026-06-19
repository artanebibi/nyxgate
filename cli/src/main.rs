//! nyxgate CLI: drives the Python crypto scripts and renders their JSON.

use std::env;
use std::path::PathBuf;
use std::process::{exit, Command};

use serde_json::Value;

mod tui;

/// Project root = nearest dir containing `crypto/`. Try the cwd first, then walk
/// up from the executable (covers `cargo run` and the `./nyxgate` symlink).
fn project_root() -> PathBuf {
    if let Ok(cwd) = env::current_dir() {
        if cwd.join("crypto").is_dir() {
            return cwd;
        }
    }
    if let Ok(exe) = env::current_exe() {
        for ancestor in exe.ancestors() {
            if ancestor.join("crypto").is_dir() {
                return ancestor.to_path_buf();
            }
        }
    }
    PathBuf::from(".")
}

fn python_script(name: &str) -> PathBuf {
    project_root().join("crypto").join(name)
}

/// Run a Python script with arguments and parse its JSON stdout.
fn run_python(script: &str, args: &[&str]) -> Value {
    let script_path = python_script(script);

    let output = Command::new("python3")
        .arg(&script_path)
        .args(args)
        .current_dir(project_root())
        .output()
        .unwrap_or_else(|e| {
            eprintln!("✗ Failed to run python3: {e}");
            eprintln!("  Make sure python3 is installed and on PATH.");
            exit(1);
        });

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if !stderr.trim().is_empty() {
        eprintln!("[python stderr]\n{}", stderr.trim());
    }

    match serde_json::from_str::<Value>(stdout.trim()) {
        Ok(v) => v,
        Err(_) => {
            eprintln!("✗ Unexpected (non-JSON) output from {script}:");
            eprintln!("{}", stdout.trim());
            exit(1);
        }
    }
}

/// Like run_python but returns errors instead of exiting: the TUI has to render
/// failures itself rather than tear down the terminal.
fn invoke_python(script: &str, args: &[&str]) -> Result<Value, String> {
    let script_path = python_script(script);
    let output = Command::new("python3")
        .arg(&script_path)
        .args(args)
        .current_dir(project_root())
        .output()
        .map_err(|e| format!("Failed to run python3: {e}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    match serde_json::from_str::<Value>(stdout.trim()) {
        Ok(v) => Ok(v),
        Err(_) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !stderr.trim().is_empty() {
                Err(format!("python error:\n{}", stderr.trim()))
            } else {
                Err(format!("unexpected (non-JSON) output: {}", stdout.trim()))
            }
        }
    }
}

/// Exit non-zero if the operation did not succeed, so the CLI is scriptable.
fn exit_for(result: &Value) {
    match result["status"].as_str() {
        Some("success") => exit(0),
        _ => exit(1),
    }
}

fn render_result(result: &Value) {
    let status = result["status"].as_str().unwrap_or("unknown");

    match status {
        "success" => {
            println!("✓ {}", result["message"].as_str().unwrap_or("Done."));
            for key in &[
                "public_key", "master_key", "key_file", "output_file", "user",
                "attributes", "user_attributes", "policy", "original_size_bytes",
                "encrypted_size_bytes", "size_bytes",
            ] {
                if let Some(val) = result.get(*key) {
                    if !val.is_null() {
                        println!("  {:<22} {}", format!("{}:", key), val);
                    }
                }
            }
        }
        "denied" => {
            println!("✗ {}", result["message"].as_str().unwrap_or("Access denied."));
            if let Some(attrs) = result["user_attributes"].as_array() {
                let list: Vec<&str> = attrs.iter().filter_map(|a| a.as_str()).collect();
                println!("  Your attributes:  {:?}", list);
            }
            if let Some(policy) = result["required_policy"].as_str() {
                println!("  Required policy:  {}", policy);
            }
        }
        "error" => {
            println!("✗ {}", result["message"].as_str().unwrap_or("An error occurred."));
        }
        _ => println!("? Unknown status: {}", status),
    }
}

fn print_help() {
    println!();
    println!("nyxgate: CP-ABE Secure File Sharing");
    println!("────────────────────────────────────");
    println!();
    println!("COMMANDS:");
    println!("  (no command)  or  tui");
    println!("      Launch the interactive terminal UI (colored, guided).");
    println!();
    println!("  setup");
    println!("      Initialize the system (generates public + master key). Run once.");
    println!();
    println!("  keygen --user <name> --attrs <attr1> [attr2 ...]");
    println!("      Generate an attribute key for a user.");
    println!("      Example: nyxgate keygen --user alice --attrs doctor hospitalA");
    println!();
    println!("  encrypt --file <path> --policy <policy> [--output <name>]");
    println!("      Encrypt a file with an access policy.");
    println!("      Example: nyxgate encrypt --file report.pdf --policy \"doctor and hospitalA\"");
    println!();
    println!("  decrypt --file <path.enc> --user <name> [--output-dir <dir>]");
    println!("      Decrypt a file (only if attributes satisfy the policy).");
    println!("      Example: nyxgate decrypt --file storage/report.pdf.enc --user alice");
    println!();
    println!("  policy --file <path.enc>");
    println!("      Show the access policy of an encrypted file without decrypting it.");
    println!();
    println!("  access --file <path.enc>");
    println!("      Show which users CAN open a file (no decryption performed).");
    println!();
    println!("  help");
    println!("      Show this help message.");
    println!();
    println!("NOTE: attribute names must be alphanumeric (no spaces or underscores).");
    println!();
}

/// Value following a `--flag`, if present.
fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .map(|s| s.as_str())
}

fn cmd_setup() {
    println!("Initializing system...");
    let result = run_python("authority.py", &[]);
    render_result(&result);
    exit_for(&result);
}

fn cmd_keygen(args: &[String]) {
    let mut user = None;
    let mut attrs: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--user" => {
                i += 1;
                if i < args.len() {
                    user = Some(args[i].as_str());
                }
            }
            "--attrs" => {
                i += 1;
                while i < args.len() && !args[i].starts_with("--") {
                    attrs.push(args[i].as_str());
                    i += 1;
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }

    let Some(user) = user else {
        eprintln!("✗ Missing --user <username>");
        exit(1);
    };
    if attrs.is_empty() {
        eprintln!("✗ Missing --attrs <attr1> [attr2 ...]");
        exit(1);
    }

    let mut py_args = vec!["--user", user, "--attrs"];
    py_args.extend(attrs);
    let result = run_python("keygen.py", &py_args);
    render_result(&result);
    exit_for(&result);
}

fn cmd_encrypt(args: &[String]) {
    let (Some(file), Some(policy)) = (flag_value(args, "--file"), flag_value(args, "--policy"))
    else {
        eprintln!("✗ Usage: nyxgate encrypt --file <path> --policy <policy>");
        exit(1);
    };

    let mut py_args = vec!["--file", file, "--policy", policy];
    if let Some(out) = flag_value(args, "--output") {
        py_args.push("--output");
        py_args.push(out);
    }

    println!("Encrypting file: {file}");
    let result = run_python("encrypt.py", &py_args);
    render_result(&result);
    exit_for(&result);
}

fn cmd_decrypt(args: &[String]) {
    let (Some(file), Some(user)) = (flag_value(args, "--file"), flag_value(args, "--user"))
    else {
        eprintln!("✗ Usage: nyxgate decrypt --file <path.enc> --user <name>");
        exit(1);
    };

    let mut py_args = vec!["--file", file, "--user", user];
    if let Some(dir) = flag_value(args, "--output-dir") {
        py_args.push("--output-dir");
        py_args.push(dir);
    }

    println!("Decrypting file: {file} as user: {user}");
    let result = run_python("decrypt.py", &py_args);
    render_result(&result);
    exit_for(&result);
}

fn cmd_access(args: &[String]) {
    let Some(file) = flag_value(args, "--file") else {
        eprintln!("✗ Usage: nyxgate access --file <path.enc>");
        exit(1);
    };

    let result = run_python("access.py", &["--file", file]);
    if result["status"].as_str() == Some("success") {
        println!("Access matrix for: {}", result["original_filename"].as_str().unwrap_or("?"));
        println!("  Policy: {}", result["policy"].as_str().unwrap_or("?"));
        println!();
        if let Some(users) = result["users"].as_array() {
            for u in users {
                let allowed = u["allowed"].as_bool().unwrap_or(false);
                let mark = if allowed { "✓ CAN OPEN" } else { "✗ denied  " };
                let attrs: Vec<&str> = u["attributes"].as_array()
                    .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                    .unwrap_or_default();
                println!("  {}  {:<10} [{}]", mark, u["user"].as_str().unwrap_or("?"), attrs.join(", "));
            }
        }
        println!("\n  (computed from policy metadata only, nothing was decrypted)");
    } else {
        render_result(&result);
    }
    exit_for(&result);
}

fn cmd_policy(args: &[String]) {
    let Some(file) = flag_value(args, "--file") else {
        eprintln!("✗ Usage: nyxgate policy --file <path.enc>");
        exit(1);
    };

    // path goes in as argv, not spliced into the source, so a crafted filename
    // can't inject code into the snippet
    let snippet = "import pickle, json, sys; \
         d = pickle.load(open(sys.argv[1], 'rb')); \
         print(json.dumps({'status': 'success', 'policy': d['policy'], \
         'original_filename': d['original_filename']}))";

    let output = Command::new("python3")
        .arg("-c")
        .arg(snippet)
        .arg(file)
        .current_dir(project_root())
        .output()
        .unwrap_or_else(|e| {
            eprintln!("✗ Failed to run python3: {e}");
            exit(1);
        });

    let stdout = String::from_utf8_lossy(&output.stdout);
    match serde_json::from_str::<Value>(stdout.trim()) {
        Ok(v) => {
            println!("Policy for: {file}");
            println!("  Original file:  {}", v["original_filename"].as_str().unwrap_or("?"));
            println!("  Access policy:  {}", v["policy"].as_str().unwrap_or("?"));
        }
        Err(_) => {
            eprintln!("✗ Could not read policy from file: {file}");
            exit(1);
        }
    }
}

fn main() {
    let all_args: Vec<String> = env::args().collect();

    // no subcommand: launch the TUI
    if all_args.len() < 2 {
        if let Err(e) = tui::run(project_root()) {
            eprintln!("✗ TUI error: {e}");
            exit(1);
        }
        exit(0);
    }

    let command = all_args[1].as_str();
    let rest = &all_args[2..];

    match command {
        "tui" => {
            if let Err(e) = tui::run(project_root()) {
                eprintln!("✗ TUI error: {e}");
                exit(1);
            }
        }
        "setup" => cmd_setup(),
        "keygen" => cmd_keygen(rest),
        "encrypt" => cmd_encrypt(rest),
        "decrypt" => cmd_decrypt(rest),
        "access" => cmd_access(rest),
        "policy" => cmd_policy(rest),
        "help" | "--help" | "-h" => print_help(),
        other => {
            eprintln!("✗ Unknown command: '{other}'. Run 'nyxgate help' for usage.");
            exit(1);
        }
    }
}
