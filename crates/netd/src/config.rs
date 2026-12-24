//! Daemon configuration from a TOML file, with environment overrides.
//!
//! Precedence, lowest first: built-in defaults, config file,
//! `NETPROBE_*` variables. The config file itself is found by `--config`,
//! then `$NETPROBE_CONFIG`, then `$XDG_CONFIG_HOME/netprobe/config.toml`,
//! then `~/.config/netprobe/config.toml`.

use net_core::TargetId;
use serde::Deserialize;
use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;
use worker::sockets::SocketFilter;

/// Operator tuning for the daemon, validated at load time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaemonConfig {
    pub probe_interval: Duration,
    pub probe_timeout: Duration,
    pub max_resolvers: usize,
    pub extra_resolvers: Vec<SocketAddr>,
    pub targets: Vec<(TargetId, String)>,
    pub socket_filter: SocketFilter,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            probe_interval: Duration::from_secs(1),
            probe_timeout: Duration::from_millis(750),
            max_resolvers: 4,
            extra_resolvers: Vec::new(),
            targets: Vec::new(),
            socket_filter: SocketFilter::default(),
        }
    }
}

/// Legacy `NETPROBE_*` values. `Some` means the variable was set, even to an
/// empty string, so precedence stays testable without touching the process
/// environment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnvOverrides {
    pub allow: Option<String>,
    pub block: Option<String>,
    pub socket_limit: Option<String>,
    pub targets: Option<String>,
}

impl EnvOverrides {
    pub fn from_env() -> Self {
        Self {
            allow: std::env::var("NETPROBE_ALLOW").ok(),
            block: std::env::var("NETPROBE_BLOCK").ok(),
            socket_limit: std::env::var("NETPROBE_SOCKET_LIMIT").ok(),
            targets: std::env::var("NETPROBE_TARGETS").ok(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct FileConfig {
    probe_interval_secs: Option<u64>,
    probe_timeout_ms: Option<u64>,
    max_resolvers: Option<usize>,
    resolvers: Vec<String>,
    targets: Vec<String>,
    filter: FilterConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct FilterConfig {
    allow: Vec<String>,
    block: Vec<String>,
    limit: Option<usize>,
}

/// Parse TOML text into a typed config, then apply environment overrides.
pub fn parse_str(text: &str, env: &EnvOverrides) -> Result<DaemonConfig, String> {
    let file: FileConfig = toml::from_str(text).map_err(|err| err.to_string())?;
    let mut config = file.into_config()?;
    apply_env(&mut config, env);
    Ok(config)
}

impl FileConfig {
    fn into_config(self) -> Result<DaemonConfig, String> {
        let defaults = DaemonConfig::default();
        let probe_interval = positive_secs("probe_interval_secs", self.probe_interval_secs)?
            .map(Duration::from_secs)
            .unwrap_or(defaults.probe_interval);
        let probe_timeout = positive_secs("probe_timeout_ms", self.probe_timeout_ms)?
            .map(Duration::from_millis)
            .unwrap_or(defaults.probe_timeout);
        let max_resolvers = match self.max_resolvers {
            Some(0) => return Err("max_resolvers must be at least 1".to_string()),
            Some(value) => value,
            None => defaults.max_resolvers,
        };
        let mut config = DaemonConfig {
            probe_interval,
            probe_timeout,
            max_resolvers,
            ..defaults
        };

        for entry in &self.resolvers {
            config.extra_resolvers.push(parse_resolver(entry)?);
        }
        for entry in &self.targets {
            let parsed = crate::parse_custom_targets(entry);
            if parsed.is_empty() {
                return Err(format!(
                    "targets entry {entry:?} is not 'host:port' or 'label=host:port'"
                ));
            }
            config.targets.extend(parsed);
        }

        config.socket_filter.allow = clean_list(&self.filter.allow);
        config
            .socket_filter
            .block
            .extend(clean_list(&self.filter.block));
        if let Some(limit) = self.filter.limit {
            config.socket_filter.limit = limit;
        }
        Ok(config)
    }
}

fn positive_secs(name: &str, value: Option<u64>) -> Result<Option<u64>, String> {
    match value {
        Some(0) => Err(format!("{name} must be at least 1")),
        other => Ok(other),
    }
}

fn parse_resolver(entry: &str) -> Result<SocketAddr, String> {
    let entry = entry.trim();
    entry
        .parse::<SocketAddr>()
        .or_else(|_| entry.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
        .map_err(|_| format!("resolvers entry {entry:?} is not an IP or IP:port"))
}

fn clean_list(items: &[String]) -> Vec<String> {
    items
        .iter()
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

/// Environment beats the file per setting. Allow, limit, and targets are
/// replaced. Block entries are added, matching the old `NETPROBE_BLOCK`
/// behavior of extending the built-in defaults.
pub fn apply_env(config: &mut DaemonConfig, env: &EnvOverrides) {
    if let Some(allow) = &env.allow {
        config.socket_filter.allow = split_list(allow);
    }
    if let Some(block) = &env.block {
        config.socket_filter.block.extend(split_list(block));
    }
    if let Some(limit) = &env.socket_limit {
        // The legacy variable has always been lenient about bad numbers.
        if let Ok(limit) = limit.trim().parse() {
            config.socket_filter.limit = limit;
        }
    }
    if let Some(targets) = &env.targets {
        config.targets = crate::parse_custom_targets(targets);
    }
}

/// Pick the config file path. The boolean marks paths the user asked for
/// explicitly, which must exist. A discovered default may be absent.
pub fn resolve_config_path(
    flag: Option<&Path>,
    env_config: Option<&Path>,
    xdg_config_home: Option<&OsString>,
    home: Option<&OsString>,
) -> (Option<PathBuf>, bool) {
    if let Some(path) = flag {
        return (Some(path.to_path_buf()), true);
    }
    if let Some(path) = env_config.filter(|path| !path.as_os_str().is_empty()) {
        return (Some(path.to_path_buf()), true);
    }
    match default_config_path(xdg_config_home, home) {
        Some(path) => (Some(path), false),
        None => (None, false),
    }
}

pub fn default_config_path(
    xdg_config_home: Option<&OsString>,
    home: Option<&OsString>,
) -> Option<PathBuf> {
    if let Some(dir) = xdg_config_home.filter(|dir| !dir.is_empty()) {
        return Some(PathBuf::from(dir).join("netprobe").join("config.toml"));
    }
    let home = home.filter(|dir| !dir.is_empty())?;
    Some(
        PathBuf::from(home)
            .join(".config")
            .join("netprobe")
            .join("config.toml"),
    )
}

/// Load the daemon config. Returns the path actually read, if any, so the
/// caller can forward it to a background child.
pub fn load(
    path: Option<&Path>,
    required: bool,
    env: &EnvOverrides,
) -> Result<(Option<PathBuf>, DaemonConfig), String> {
    let Some(path) = path else {
        let mut config = DaemonConfig::default();
        apply_env(&mut config, env);
        return Ok((None, config));
    };
    if !required && !path.exists() {
        let mut config = DaemonConfig::default();
        apply_env(&mut config, env);
        return Ok((None, config));
    }
    let text = std::fs::read_to_string(path).map_err(|err| format!("{}: {err}", path.display()))?;
    let config = parse_str(&text, env).map_err(|err| format!("{}: {err}", path.display()))?;
    Ok((Some(path.to_path_buf()), config))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_env() -> EnvOverrides {
        EnvOverrides::default()
    }

    #[test]
    fn empty_file_gives_defaults() {
        let config = parse_str("", &no_env()).unwrap();
        assert_eq!(config, DaemonConfig::default());
    }

    #[test]
    fn file_values_become_typed_config() {
        let text = "\
probe_interval_secs = 5
probe_timeout_ms = 250
max_resolvers = 2
resolvers = [\"9.9.9.9\", \"1.1.1.1:5353\"]
targets = [\"cs2=1.2.3.4:27015\"]

[filter]
allow = [\"cs2\", \" Spotify \"]
block = [\"qbittorrent\"]
limit = 3
";
        let config = parse_str(text, &no_env()).unwrap();
        assert_eq!(config.probe_interval, Duration::from_secs(5));
        assert_eq!(config.probe_timeout, Duration::from_millis(250));
        assert_eq!(config.max_resolvers, 2);
        assert_eq!(
            config.extra_resolvers,
            vec![
                "9.9.9.9:53".parse().unwrap(),
                "1.1.1.1:5353".parse().unwrap(),
            ]
        );
        assert_eq!(
            config.targets,
            vec![(TargetId::game("cs2"), "1.2.3.4:27015".to_string())]
        );
        assert_eq!(config.socket_filter.allow, vec!["cs2", "Spotify"]);
        assert!(config
            .socket_filter
            .block
            .iter()
            .any(|name| name == "qbittorrent"));
        assert!(config
            .socket_filter
            .block
            .iter()
            .any(|name| name == "mDNSResponder"));
        assert_eq!(config.socket_filter.limit, 3);
    }

    #[test]
    fn environment_overrides_file_and_extends_block() {
        let text = "\
targets = [\"cs2=1.2.3.4:27015\"]

[filter]
allow = [\"from-file\"]
block = [\"from-file-block\"]
limit = 3
";
        let env = EnvOverrides {
            allow: Some("one, two".to_string()),
            block: Some("from-env-block".to_string()),
            socket_limit: Some("9".to_string()),
            targets: Some("game=9.9.9.9:443".to_string()),
        };
        let config = parse_str(text, &env).unwrap();
        assert_eq!(config.socket_filter.allow, vec!["one", "two"]);
        assert_eq!(config.socket_filter.limit, 9);
        assert_eq!(
            config.targets,
            vec![(TargetId::game("game"), "9.9.9.9:443".to_string())]
        );
        let block = config.socket_filter.block;
        let file_at = block
            .iter()
            .position(|name| name == "from-file-block")
            .unwrap();
        let env_at = block
            .iter()
            .position(|name| name == "from-env-block")
            .unwrap();
        assert!(file_at < env_at);
    }

    #[test]
    fn invalid_files_are_rejected() {
        for text in [
            "probe_interval_secs = 0\n",
            "probe_timeout_ms = 0\n",
            "max_resolvers = 0\n",
            "resolvers = [\"nope\"]\n",
            "targets = [\"bad\"]\n",
            "unknown_key = 1\n",
            "[filter]\nunknown_key = 1\n",
            "probe_interval_secs =\n",
        ] {
            assert!(
                parse_str(text, &no_env()).is_err(),
                "should reject: {text:?}"
            );
        }
        let err = parse_str("probe_interval_secs = 0\n", &no_env()).unwrap_err();
        assert!(err.contains("probe_interval_secs"), "{err}");
    }

    #[test]
    fn config_path_precedence() {
        let flag = Path::new("/tmp/flag.toml");
        let env_path = Path::new("/tmp/env.toml");
        let xdg = OsString::from("/xdg");
        let home = OsString::from("/home/tester");

        assert_eq!(
            resolve_config_path(Some(flag), Some(env_path), Some(&xdg), Some(&home)),
            (Some(flag.to_path_buf()), true)
        );
        assert_eq!(
            resolve_config_path(None, Some(env_path), Some(&xdg), Some(&home)),
            (Some(env_path.to_path_buf()), true)
        );
        assert_eq!(
            resolve_config_path(None, None, Some(&xdg), Some(&home)),
            (Some(PathBuf::from("/xdg/netprobe/config.toml")), false)
        );
        assert_eq!(
            resolve_config_path(None, None, Some(&OsString::new()), Some(&home)),
            (
                Some(PathBuf::from("/home/tester/.config/netprobe/config.toml")),
                false
            )
        );
        assert_eq!(
            resolve_config_path(None, Some(Path::new("")), None, None),
            (None, false)
        );
    }

    #[test]
    fn missing_default_is_fine_missing_required_is_not() {
        let missing = std::env::temp_dir().join("netprobe-config-test-missing.toml");
        let _ = std::fs::remove_file(&missing);

        let (path, config) = load(Some(&missing), false, &no_env()).unwrap();
        assert_eq!(path, None);
        assert_eq!(config, DaemonConfig::default());
        assert!(load(Some(&missing), true, &no_env()).is_err());
    }

    #[test]
    fn load_reads_a_real_file() {
        let path =
            std::env::temp_dir().join(format!("netprobe-config-test-{}.toml", std::process::id()));
        std::fs::write(&path, "probe_interval_secs = 7\n").unwrap();
        let (loaded, config) = load(Some(&path), true, &no_env()).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(loaded, Some(path));
        assert_eq!(config.probe_interval, Duration::from_secs(7));
    }
}
