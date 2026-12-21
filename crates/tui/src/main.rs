use netd_tui::{default_endpoint, run};
use std::ffi::OsString;
use std::io;
use std::path::PathBuf;

const USAGE: &str = "\
Usage: netd-tui [--socket PATH]

      --socket   IPC endpoint (default: $NETD_SOCKET or $XDG_RUNTIME_DIR/netd.sock)
  -h, --help     show this help";

#[derive(Debug, PartialEq, Eq)]
struct Options {
    socket: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Run(Options),
    Help,
}

fn parse_args(
    args: impl IntoIterator<Item = OsString>,
    default_socket: PathBuf,
) -> Result<Mode, String> {
    let mut socket = default_socket;
    let mut args = args.into_iter();

    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--socket") => socket = PathBuf::from(args.next().ok_or("--socket needs a path")?),
            Some("-h" | "--help") => return Ok(Mode::Help),
            Some(other) => return Err(format!("unknown argument: {other}")),
            None => return Err(format!("invalid argument: {}", arg.to_string_lossy())),
        }
    }

    Ok(Mode::Run(Options { socket }))
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let mode = match parse_args(std::env::args_os().skip(1), default_endpoint()) {
        Ok(mode) => mode,
        Err(err) => {
            eprintln!("netd-tui: {err}\n\n{USAGE}");
            std::process::exit(2);
        }
    };

    let Mode::Run(options) = mode else {
        println!("{USAGE}");
        return Ok(());
    };

    run(options.socket).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_socket_help_and_rejects_bad_args() {
        let default = PathBuf::from("/tmp/netd.sock");
        assert_eq!(
            parse_args(
                [OsString::from("--socket"), OsString::from("/tmp/x.sock")],
                default.clone()
            )
            .unwrap(),
            Mode::Run(Options {
                socket: PathBuf::from("/tmp/x.sock")
            })
        );
        assert_eq!(
            parse_args([OsString::from("-h")], default.clone()).unwrap(),
            Mode::Help
        );
        assert!(parse_args([OsString::from("--nope")], default.clone()).is_err());
        assert!(parse_args([OsString::from("--socket")], default).is_err());
    }
}
