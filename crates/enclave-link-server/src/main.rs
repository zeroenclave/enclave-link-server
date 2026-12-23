use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;

use enclave_link_server::{admin, config::Config, server};

const USAGE: &str = "usage: enclave-link-server <serve|health|set-password|version>

set-password [--totp-off]   sets a new password for the admin page, without the old one

Environment: ELS_DATA_DIR (default /data), ELS_SYNC_PORT (443), ELS_ADMIN_PORT (8443),
ELS_PUBLIC_URL, ELS_TLS=self|acme, ELS_ADMIN_FROM=lan|any";

/// Asks twice on a terminal, else reads one line from stdin.
fn read_password() -> io::Result<String> {
    if !io::stdin().is_terminal() {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        return Ok(line.trim_end_matches(['\r', '\n']).to_owned());
    }
    let pw = rpassword::prompt_password("New admin password: ")?;
    if pw != rpassword::prompt_password("Repeat: ")? {
        return Err(io::Error::other("the passwords do not match"));
    }
    Ok(pw)
}

fn set_password(mut dir: PathBuf) -> io::Result<()> {
    // Installed with install.sh: the unit sets ELS_DATA_DIR, a shell does not.
    let installed = PathBuf::from("/var/lib/enclave-link-server");
    if std::env::var_os("ELS_DATA_DIR").is_none() && !dir.exists() && installed.exists() {
        dir = installed;
    }
    let totp_off = std::env::args().skip(2).any(|a| a == "--totp-off");
    let totp = admin::set_password(&dir, &read_password()?, totp_off)?;
    println!("Admin password set. Open sessions end, no restart needed.");
    if totp {
        println!("The TOTP code is still required; --totp-off turns it off.");
    }
    Ok(())
}

fn main() -> ExitCode {
    let cmd = std::env::args().nth(1).unwrap_or_default();
    let cfg = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    match cmd.as_str() {
        "serve" => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            match rt.block_on(server::serve(cfg)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "health" => {
            if server::health(&cfg) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        "set-password" => match set_password(cfg.data_dir) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        "version" | "--version" => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
