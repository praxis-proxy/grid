//! `praxis`: the praxis-ai server, with its AI filters and response-store
//! provisioning, and none of the grid wiring.
//!
//! gateway-controller starts its pods as `praxis --config <path>`. Built as its own
//! package so its praxis-ai features do not reach `grid-gateway`.

/// glibc keeps freed stream buffers resident; musl returns them and needs no change.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Printed when the arguments are not a config path.
const USAGE: &str = "usage: praxis [--config <path> | -c <path>]";

fn main() {
    praxis_ai::install_crypto_provider();
    let explicit = config_arg(std::env::args().skip(1))
        .unwrap_or_else(|err| praxis_ai::fatal(&err))
        .or_else(|| std::env::var("PRAXIS_CONFIG").ok());
    let config_path = praxis_ai::resolve_config_path(explicit.as_deref());
    let config = praxis_ai::load_config(explicit.as_deref()).unwrap_or_else(|err| praxis_ai::fatal(&err));
    let _tracing_guard = praxis_ai::init_tracing(&config).unwrap_or_else(|err| praxis_ai::fatal(&err));
    tracing::info!("starting praxis standalone");
    praxis_ai::run_server(config, config_path)
}

/// Config path from the arguments after the program name.
///
/// # Errors
///
/// Returns the usage line for anything other than one `--config` or `-c` flag.
fn config_arg<I: IntoIterator<Item = String>>(args: I) -> Result<Option<String>, String> {
    let mut args = args.into_iter();
    let path = match args.next() {
        None => return Ok(None),
        Some(flag) if flag == "--config" || flag == "-c" => args.next(),
        Some(arg) => arg.strip_prefix("--config=").map(str::to_owned),
    };
    match (path, args.next()) {
        (Some(path), None) if !path.is_empty() && !path.starts_with('-') => Ok(Some(path)),
        _ => Err(USAGE.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::{USAGE, config_arg};

    fn parse(args: &[&str]) -> Result<Option<String>, String> {
        config_arg(args.iter().map(|arg| (*arg).to_owned()))
    }

    #[test]
    fn config_flag_forms() {
        assert_eq!(parse(&[]), Ok(None), "no args");
        for args in [&["--config", "a.yaml"][..], &["-c", "a.yaml"], &["--config=a.yaml"]] {
            assert_eq!(parse(args), Ok(Some("a.yaml".to_owned())), "{args:?}");
        }
    }

    #[test]
    fn rejects_other_args() {
        for args in [
            &["--config"][..],
            &["--config", "-t"],
            &["a.yaml"],
            &["-c", "a", "b"],
            &["--config="],
        ] {
            assert_eq!(parse(args), Err(USAGE.to_owned()), "{args:?}");
        }
    }
}
