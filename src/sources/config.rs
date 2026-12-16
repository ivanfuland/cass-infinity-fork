//! Configuration types for remote sources.
//!
//! This module defines the data structures for configuring remote sources
//! that cass can sync agent sessions from. Configuration is stored in TOML
//! format at `~/.config/cass/sources.toml` (or XDG equivalent).
//!
//! # Example Configuration
//!
//! ```toml
//! [[sources]]
//! name = "laptop"
//! type = "ssh"
//! host = "user@laptop.local"
//! paths = ["~/.claude/projects", "~/.cursor"]
//! sync_schedule = "manual"
//!
//! [[sources]]
//! name = "workstation"
//! type = "ssh"
//! host = "user@work.example.com"
//! paths = ["~/.claude/projects"]
//! sync_schedule = "daily"
//!
//! # Path mappings rewrite remote paths to local equivalents
//! [[sources.path_mappings]]
//! from = "/home/user/projects"
//! to = "/Users/me/projects"
//!
//! # Agent-specific mappings only apply when viewing specific agent sessions
//! [[sources.path_mappings]]
//! from = "/opt/work"
//! to = "/Volumes/Work"
//! agents = ["claude-code"]
//!
//! # Disable noisy connectors globally, including the built-in local source.
//! disabled_agents = ["openclaw"]
//! ```

use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

use super::provenance::SourceKind;

// Re-export types from franken_agent_detection.
pub use franken_agent_detection::{PathMapping, Platform};

const BUILT_IN_LOCAL_SOURCE_NAME: &str = "local";
const RESERVED_REMOTE_SOURCE_SUFFIX: &str = "-ssh";

pub(crate) fn source_name_key(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

pub(crate) fn source_names_equal(lhs: &str, rhs: &str) -> bool {
    source_name_key(lhs) == source_name_key(rhs)
}

pub(crate) fn agent_name_key(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace('-', "_")
}

fn normalize_agent_config_name(name: &str) -> Option<String> {
    let normalized = match agent_name_key(name).as_str() {
        "claude_code" => "claude".to_string(),
        "open_claw" => "openclaw".to_string(),
        other => other.to_string(),
    };
    (!normalized.is_empty()).then_some(normalized)
}

fn agent_config_names_equal(lhs: &str, rhs: &str) -> bool {
    match (
        normalize_agent_config_name(lhs),
        normalize_agent_config_name(rhs),
    ) {
        (Some(lhs), Some(rhs)) => lhs == rhs,
        _ => false,
    }
}

fn path_mapping_applies_to_agent(mapping: &PathMapping, agent: Option<&str>) -> bool {
    match (
        mapping.agents.as_ref(),
        agent.and_then(|value| {
            let trimmed = value.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        }),
    ) {
        (Some(agents), _) if agents.is_empty() => false,
        (None, _) | (Some(_), None) => true,
        (Some(agents), Some(actual)) => agents
            .iter()
            .any(|allowed| agent_config_names_equal(allowed, actual)),
    }
}

/// Errors that can occur when loading or saving source configuration.
#[derive(Error, Debug)]
pub enum ConfigError {
    #[error("Failed to read config file: {0}")]
    Read(#[from] std::io::Error),

    #[error("Failed to parse config file: {0}")]
    Parse(#[from] toml::de::Error),

    #[error("Failed to serialize config: {0}")]
    Serialize(#[from] toml::ser::Error),

    #[error("Could not determine config directory")]
    NoConfigDir,

    #[error("Validation error: {0}")]
    Validation(String),

    #[error("Session allowlist error: {0}")]
    SessionAllowlist(String),
}

/// Root configuration containing all source definitions.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SourcesConfig {
    /// List of configured sources.
    #[serde(default)]
    pub sources: Vec<SourceDefinition>,

    /// Connectors to skip during indexing even if their files exist locally or
    /// in configured remote mirrors.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_agents: Vec<String>,

    /// Optional JSONL allowlist file restricting which sessions may be ingested.
    /// Supports `~` expansion. When configured, missing, unreadable, or malformed
    /// files fail closed instead of falling back to full-disk indexing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_allowlist_file: Option<PathBuf>,
}

/// Positive allowlist loaded from `SourcesConfig::session_allowlist_file`.
///
/// Matches a candidate session if either `(agent_slug, exact external_id)` or
/// `(agent_slug, canonical_uuid(external_id))` is enrolled.
#[derive(Debug, Clone, Default)]
pub struct SessionAllowlist {
    source_path: PathBuf,
    entry_count: usize,
    exact_ids: std::collections::HashSet<(String, String)>,
    canonical_uuids: std::collections::HashSet<(String, String)>,
}

#[derive(Debug, Deserialize)]
struct AllowlistLine {
    agent: String,
    session_id: String,
    #[serde(default)]
    external_id: Option<String>,
}

/// Normalize agent names in allowlist files and connector slugs to a common key.
pub fn normalize_allowlist_agent_slug(name: &str) -> String {
    match agent_name_key(name).as_str() {
        "claude" | "claude_code" => "claude_code".to_string(),
        "pi" | "pi_agent" => "pi_agent".to_string(),
        "agy" | "antigravity" => "antigravity".to_string(),
        "codex" => "codex".to_string(),
        other => other.to_string(),
    }
}

fn is_canonical_uuid_36(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        let is_dash = matches!(idx, 8 | 13 | 18 | 23);
        if is_dash {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn extract_uuid_36(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if is_canonical_uuid_36(trimmed) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

/// Extract a canonical lowercase UUID from a connector `external_id` or `session_id`.
///
/// Exact observed formats:
/// - `antigravity`: `<uuid>`
/// - `pi_agent`: `<uuid>` (or `<timestamp>_<uuid>[.jsonl]`)
/// - `claude_code`: `<project-dir>/<uuid>.jsonl`
/// - `codex`: `YYYY/MM/DD/rollout-<ts>-<uuid>[.jsonl]`
pub fn canonical_uuid_for_external_id(agent_slug: &str, raw_id: &str) -> Option<String> {
    let agent = normalize_allowlist_agent_slug(agent_slug);
    let trimmed = raw_id.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(uuid) = extract_uuid_36(trimmed) {
        return Some(uuid);
    }

    let basename = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(trimmed);
    let stem = basename.strip_suffix(".jsonl").unwrap_or(basename);

    match agent.as_str() {
        "claude_code" => extract_uuid_36(stem),
        "pi_agent" => {
            if let Some(uuid) = extract_uuid_36(stem) {
                return Some(uuid);
            }
            if let Some((_, tail)) = stem.rsplit_once('_') {
                return extract_uuid_36(tail);
            }
            None
        }
        "codex" => {
            if let Some(uuid) = extract_uuid_36(stem) {
                return Some(uuid);
            }
            if stem.len() >= 37 {
                let split = stem.len() - 36;
                if stem.as_bytes()[split - 1] == b'-' {
                    return extract_uuid_36(&stem[split..]);
                }
            }
            None
        }
        _ => extract_uuid_36(stem),
    }
}

impl SessionAllowlist {
    /// Load and strictly validate a JSONL session allowlist file.
    pub fn load_from_path(raw_path: &Path) -> Result<Self, ConfigError> {
        let raw_str = raw_path.to_string_lossy();
        if raw_str.trim().is_empty() {
            return Err(ConfigError::SessionAllowlist(
                "session_allowlist_file cannot be empty".to_string(),
            ));
        }
        let expanded = expand_home_prefix(raw_path);
        let content = std::fs::read_to_string(&expanded).map_err(|err| {
            ConfigError::SessionAllowlist(format!(
                "failed to read session_allowlist_file '{}': {err}",
                expanded.display()
            ))
        })?;
        Self::parse_jsonl(&content, expanded)
    }

    pub fn parse_jsonl(content: &str, source_path: PathBuf) -> Result<Self, ConfigError> {
        let mut exact_ids = std::collections::HashSet::new();
        let mut canonical_uuids = std::collections::HashSet::new();
        let mut entry_count = 0usize;

        for (idx, raw_line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let entry: AllowlistLine = serde_json::from_str(trimmed).map_err(|err| {
                ConfigError::SessionAllowlist(format!(
                    "invalid JSONL in '{}' at line {line_no}: {err}",
                    source_path.display()
                ))
            })?;
            let agent = normalize_allowlist_agent_slug(&entry.agent);
            if agent.is_empty() {
                return Err(ConfigError::SessionAllowlist(format!(
                    "empty agent in '{}' at line {line_no}",
                    source_path.display()
                )));
            }
            let session_id = entry.session_id.trim();
            if session_id.is_empty() {
                return Err(ConfigError::SessionAllowlist(format!(
                    "empty session_id in '{}' at line {line_no}",
                    source_path.display()
                )));
            }

            exact_ids.insert((agent.clone(), session_id.to_string()));
            if let Some(uuid) = canonical_uuid_for_external_id(&agent, session_id) {
                canonical_uuids.insert((agent.clone(), uuid));
            }
            if let Some(ext) = entry.external_id.as_deref().map(str::trim) {
                if !ext.is_empty() {
                    exact_ids.insert((agent.clone(), ext.to_string()));
                    if let Some(uuid) = canonical_uuid_for_external_id(&agent, ext) {
                        canonical_uuids.insert((agent.clone(), uuid));
                    }
                }
            }
            entry_count += 1;
        }

        Ok(Self {
            source_path,
            entry_count,
            exact_ids,
            canonical_uuids,
        })
    }

    pub fn source_path(&self) -> &Path {
        &self.source_path
    }

    pub fn entry_count(&self) -> usize {
        self.entry_count
    }

    /// Return true iff the candidate `(agent_slug, external_id)` is allowed.
    pub fn allows(&self, agent_slug: &str, external_id: Option<&str>) -> bool {
        let Some(ext) = external_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        let agent = normalize_allowlist_agent_slug(agent_slug);
        if agent.is_empty() {
            return false;
        }
        if self.exact_ids.contains(&(agent.clone(), ext.to_string())) {
            return true;
        }
        canonical_uuid_for_external_id(&agent, ext)
            .is_some_and(|uuid| self.canonical_uuids.contains(&(agent, uuid)))
    }
}

/// Definition of a single source (local or remote).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SourceDefinition {
    /// Friendly name for this source (e.g., "laptop", "workstation").
    /// This becomes the `source_id` used throughout the system.
    pub name: String,

    /// Connection type (local, ssh, etc.).
    #[serde(rename = "type", default)]
    pub source_type: SourceKind,

    /// Remote host for SSH connections (e.g., "user@laptop.local").
    #[serde(default)]
    pub host: Option<String>,

    /// Paths to sync from this source.
    /// For SSH sources, these are remote paths.
    /// Supports ~ expansion.
    #[serde(default)]
    pub paths: Vec<String>,

    /// When to automatically sync this source.
    #[serde(default)]
    pub sync_schedule: SyncSchedule,

    /// Path mappings for workspace rewriting.
    /// Maps remote paths to local equivalents.
    /// Example: "/home/user/projects" -> "/Users/me/projects"
    #[serde(default)]
    pub path_mappings: Vec<PathMapping>,

    /// Platform hint for default paths (macos, linux).
    #[serde(default)]
    pub platform: Option<Platform>,

    /// Force a full (watermark-ignoring) scan of this source's roots on every
    /// index pass. For cross-machine sources delivered by a third-party transport
    /// (NAS / cloud sync) whose files keep their *origin* mtime — which would
    /// otherwise fall below the connector watermark and be skipped. Canonical
    /// dedupe (UNIQUE(source_id, agent_id, external_id)) prevents repeats, the
    /// same protection configured remote mirror roots already rely on.
    #[serde(default)]
    pub full_scan: bool,

    /// The machine the sessions in this source were produced on. **Required**
    /// for every configured source root: it is written to
    /// `conversations.identity_host` for rows ingested from this root, so two
    /// machines that happen to share an absolute session path stay two
    /// conversations (PR8 spec §S4, hard constraint 8).
    ///
    /// No derivation and no default: an explicit value is the whole point, so a
    /// `sources.toml` entry that omits it is rejected at load with a migration
    /// hint rather than silently inheriting a guess. Must match
    /// `^[A-Za-z0-9._-]{1,64}$`.
    #[serde(default)]
    pub origin_host: String,

    /// The root is read-only for ingest: nothing under its directory tree may be
    /// created or modified — not even a lock or watermark sidecar (PR8 hard
    /// constraint 10). Only meaningful for `local` sources; an `ssh` source's
    /// mirror is written by cass itself, so `readonly` is rejected there.
    #[serde(default)]
    pub readonly: bool,

    /// Overrides `data_dir/remotes/<name>/mirror` as this source's mirror root,
    /// and becomes the authorization root `prepare_local_sync_root` checks
    /// against (PR8 hard constraint 11). Must be absolute or `~`-prefixed; read
    /// the expanded value through [`SourceDefinition::effective_mirror_dir`].
    /// Only meaningful for `ssh` sources.
    #[serde(default)]
    pub mirror_dir: Option<PathBuf>,
}

impl SourceDefinition {
    /// Create a new local source definition.
    pub fn local(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            source_type: SourceKind::Local,
            // The machine-local root is fixed to "local" (PR8 spec §S4). This is
            // a Rust constructor, not the TOML path: a `sources.toml` entry that
            // omits `origin_host` still fails validation.
            origin_host: BUILT_IN_LOCAL_SOURCE_NAME.to_string(),
            ..Default::default()
        }
    }

    /// Create a new SSH source definition.
    ///
    /// The source's own name is used as its `origin_host` — for the documented
    /// `ivanmac` case the source name *is* the machine identity. Holds for
    /// programmatic construction only; `sources.toml` never derives this field.
    pub fn ssh(name: impl Into<String>, host: impl Into<String>) -> Self {
        let name = name.into();
        Self {
            origin_host: name.clone(),
            name,
            source_type: SourceKind::Ssh,
            host: Some(host.into()),
            ..Default::default()
        }
    }

    /// Check if this source requires SSH connectivity.
    pub fn is_remote(&self) -> bool {
        matches!(self.source_type, SourceKind::Ssh)
    }

    /// Validate the source definition.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_structure()?;
        self.validate_paths()
    }

    pub(crate) fn validate_name(&self) -> Result<(), ConfigError> {
        validate_source_name(&self.name)
    }

    pub(crate) fn validate_origin_host(&self) -> Result<(), ConfigError> {
        if self.origin_host.trim().is_empty() {
            // The legacy-shape failure: a `sources.toml` written before PR8 has
            // no `origin_host`. Say exactly what to add, in the file's own
            // syntax, instead of letting a raw serde "missing field" through.
            return Err(ConfigError::Validation(format!(
                "source '{}' is missing the required field `origin_host`; add `origin_host = \"{}\"` to [[sources]] `{}`",
                self.name, self.name, self.name
            )));
        }

        if !is_valid_origin_host(&self.origin_host) {
            return Err(ConfigError::Validation(format!(
                "source '{}' has an invalid `origin_host` '{}': must match ^[A-Za-z0-9._-]{{1,{MAX_ORIGIN_HOST_LEN}}}$",
                self.name, self.origin_host
            )));
        }

        Ok(())
    }

    /// The mirror root this source actually uses, with `~` expanded.
    ///
    /// `None` when the source keeps the built-in `data_dir/remotes/<name>/mirror`
    /// layout, in which case the caller falls back to that.
    pub fn effective_mirror_dir(&self) -> Option<PathBuf> {
        self.mirror_dir.as_deref().map(expand_home_prefix)
    }

    fn validate_mirror_dir(&self) -> Result<(), ConfigError> {
        let Some(dir) = self.mirror_dir.as_deref() else {
            return Ok(());
        };

        let raw = dir.to_string_lossy();
        if !dir.is_absolute() && !raw.starts_with('~') {
            return Err(ConfigError::Validation(format!(
                "source '{}' has a relative `mirror_dir` '{}': must be an absolute path or start with `~`",
                self.name, raw
            )));
        }

        Ok(())
    }

    /// Validate the source's own structure.
    ///
    /// Ordering is deliberate: the PR8 checks (`origin_host`, `readonly`,
    /// `mirror_dir`) run *after* every check that predates them, so an input that
    /// was already invalid before PR8 keeps reporting the same first error it
    /// used to — a whitespace SSH host alias still says "SSH host cannot contain
    /// whitespace" even though such an alias also fails the `origin_host`
    /// character set. New fields must not re-rank old failures.
    pub(crate) fn validate_structure(&self) -> Result<(), ConfigError> {
        self.validate_name()?;

        if self.is_remote() && self.host.is_none() {
            return Err(ConfigError::Validation("SSH sources require a host".into()));
        }

        if self.is_remote()
            && let Some(host) = self.host.as_deref()
        {
            validate_ssh_host(host)?;
        }

        for (idx, mapping) in self.path_mappings.iter().enumerate() {
            if mapping.from.trim().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "path_mappings[{idx}].from cannot be empty"
                )));
            }

            if mapping.to.trim().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "path_mappings[{idx}].to cannot be empty"
                )));
            }

            if let Some(agents) = mapping.agents.as_ref() {
                if agents.is_empty() {
                    return Err(ConfigError::Validation(format!(
                        "path_mappings[{idx}].agents cannot be empty"
                    )));
                }

                if agents.iter().any(|agent| agent.trim().is_empty()) {
                    return Err(ConfigError::Validation(format!(
                        "path_mappings[{idx}].agents cannot contain empty agent names"
                    )));
                }
            }
        }

        // -- PR8 additions, kept after every pre-existing check (see above) --

        self.validate_origin_host()?;

        // `readonly` says "ingest must not write under this root". For an ssh
        // source the mirror directory is cass's own scratch space, so the flag
        // would either be a no-op or would break sync; reject the combination
        // rather than ignore it (PR8 spec §S4).
        if self.is_remote() && self.readonly {
            return Err(ConfigError::Validation(format!(
                "source '{}' sets `readonly = true` on a type = \"ssh\" source; ssh mirrors are written by cass itself, so `readonly` only applies to type = \"local\"",
                self.name
            )));
        }

        if !self.is_remote() && self.mirror_dir.is_some() {
            return Err(ConfigError::Validation(format!(
                "source '{}' sets `mirror_dir` on a type = \"local\" source; `mirror_dir` only applies to type = \"ssh\" sources",
                self.name
            )));
        }

        self.validate_mirror_dir()?;

        Ok(())
    }

    fn validate_paths(&self) -> Result<(), ConfigError> {
        for (idx, path) in self.paths.iter().enumerate() {
            validate_source_path_entry(idx, path)?;
        }

        Ok(())
    }

    /// Apply path mapping to rewrite a workspace path.
    ///
    /// Uses longest-prefix matching. If an agent is specified,
    /// only mappings that apply to that agent are considered.
    pub fn rewrite_path(&self, path: &str) -> String {
        self.rewrite_path_for_agent(path, None)
    }

    /// Apply path mapping for a specific agent.
    ///
    /// Uses longest-prefix matching, filtering by agent.
    pub fn rewrite_path_for_agent(&self, path: &str, agent: Option<&str>) -> String {
        // Sort by prefix length descending for longest-prefix match
        let mut mappings: Vec<_> = self
            .path_mappings
            .iter()
            .filter(|m| path_mapping_applies_to_agent(m, agent))
            .collect();
        mappings.sort_by_key(|m| std::cmp::Reverse(m.from.len()));

        for mapping in mappings {
            if let Some(rewritten) = mapping.apply(path) {
                return rewritten;
            }
        }

        path.to_string()
    }
}

/// Adjust an auto-generated remote source name to avoid reserved built-in IDs.
pub(crate) fn normalize_generated_remote_source_name(name: &str) -> String {
    let name = name.trim();
    if source_names_equal(name, BUILT_IN_LOCAL_SOURCE_NAME) {
        format!("{name}{RESERVED_REMOTE_SOURCE_SUFFIX}")
    } else {
        name.to_string()
    }
}

fn has_dot_components(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
}

/// Longest accepted `origin_host`; bounded so the value stays a usable label in
/// the manifest and `conversations.identity_host`.
const MAX_ORIGIN_HOST_LEN: usize = 64;

/// `^[A-Za-z0-9._-]{1,64}$` — the character set a machine label may use. Kept as
/// a predicate rather than a regex so the check has no dependency and cannot
/// drift from the documented pattern.
pub(crate) fn is_valid_origin_host(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ORIGIN_HOST_LEN
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// Expand a leading `~` against the current user's home.
///
/// Used for `mirror_dir`, which may be written either absolute or `~`-prefixed.
/// A value with no leading `~` is returned unchanged; an unresolvable home
/// leaves the `~` in place (the caller then fails its own existence checks
/// rather than silently writing somewhere unexpected).
fn expand_home_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let Some(rest) = raw.strip_prefix('~') else {
        return path.to_path_buf();
    };

    let Some(home) = dirs::home_dir() else {
        return path.to_path_buf();
    };

    let rest = rest.strip_prefix('/').unwrap_or(rest);
    if rest.is_empty() {
        home
    } else {
        home.join(rest)
    }
}

/// Normalize a configured path for duplicate-root comparison.
///
/// Expands `~`, drops a trailing separator, and canonicalizes the part that
/// exists on disk. A path that does not exist yet compares literally — the
/// check is about two sources claiming one directory, and a not-yet-synced
/// mirror must still be detectable.
pub(crate) fn normalize_source_path_for_comparison(path: &str) -> PathBuf {
    let expanded = expand_home_prefix(Path::new(path));
    let trimmed = if expanded.as_os_str().len() > 1 {
        let trailing_trimmed = expanded
            .to_string_lossy()
            .trim_end_matches('/')
            .to_string();
        PathBuf::from(trailing_trimmed)
    } else {
        expanded.clone()
    };

    trimmed
        .canonicalize()
        .unwrap_or_else(|_| trimmed.clone())
}

fn validate_source_name(name: &str) -> Result<(), ConfigError> {
    if name.trim().is_empty() {
        return Err(ConfigError::Validation(
            "Source name cannot be empty".into(),
        ));
    }

    if name.trim() != name {
        return Err(ConfigError::Validation(
            "Source name cannot have leading or trailing whitespace".into(),
        ));
    }

    if source_names_equal(name, BUILT_IN_LOCAL_SOURCE_NAME) {
        return Err(ConfigError::Validation(format!(
            "Source name '{}' is reserved for the built-in local source",
            BUILT_IN_LOCAL_SOURCE_NAME
        )));
    }

    if name.contains('/') || name.contains('\\') {
        return Err(ConfigError::Validation(
            "Source name cannot contain path separators".into(),
        ));
    }

    if has_dot_components(Path::new(name)) {
        return Err(ConfigError::Validation(
            "Source name cannot be '.' or '..'".into(),
        ));
    }

    Ok(())
}

fn validate_ssh_host(host: &str) -> Result<(), ConfigError> {
    let trimmed = host.trim();

    if trimmed.is_empty() {
        return Err(ConfigError::Validation("SSH host cannot be empty".into()));
    }

    if trimmed != host {
        return Err(ConfigError::Validation(
            "SSH host cannot have leading or trailing whitespace".into(),
        ));
    }

    let host = trimmed;

    if host.starts_with('-') {
        return Err(ConfigError::Validation(
            "SSH host cannot start with '-' (would be parsed as an ssh option)".into(),
        ));
    }

    if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ConfigError::Validation(
            "SSH host cannot contain whitespace or control characters".into(),
        ));
    }

    if !ssh_host_has_safe_token_chars(host) {
        return Err(ConfigError::Validation(
            "SSH host may only contain ASCII letters, digits, '.', '-', '_', and '@'".into(),
        ));
    }

    validate_optional_user_host_shape(host).map_err(ConfigError::Validation)?;

    Ok(())
}

pub(crate) fn source_path_entry_error(index: usize, path: &str) -> Option<String> {
    if path.trim().is_empty() {
        return Some(format!("paths[{index}] cannot be empty"));
    }

    if path.trim() != path {
        return Some(format!(
            "paths[{index}] cannot have leading or trailing whitespace"
        ));
    }

    if path.chars().any(char::is_control) {
        return Some(format!("paths[{index}] cannot contain control characters"));
    }

    None
}

fn validate_source_path_entry(index: usize, path: &str) -> Result<(), ConfigError> {
    match source_path_entry_error(index, path) {
        Some(message) => Err(ConfigError::Validation(message)),
        None => Ok(()),
    }
}

pub(crate) fn ssh_host_has_safe_token_chars(host: &str) -> bool {
    host.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@'))
}

pub(crate) fn validate_optional_user_host_shape(host: &str) -> Result<(), String> {
    match host.split_once('@') {
        Some((user, hostname)) if user.is_empty() || hostname.is_empty() => {
            Err("SSH host must not have an empty user or hostname around '@'".into())
        }
        Some((_, hostname)) if hostname.contains('@') => {
            Err("SSH host must contain at most one '@' separator".into())
        }
        _ => Ok(()),
    }
}

/// Sync schedule for remote sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SyncSchedule {
    /// Only sync when explicitly requested.
    #[default]
    Manual,
    /// Sync every hour.
    Hourly,
    /// Sync once per day.
    Daily,
}

const SYNC_SCHEDULE_MANUAL: &str = "manual";
const SYNC_SCHEDULE_HOURLY: &str = "hourly";
const SYNC_SCHEDULE_DAILY: &str = "daily";

impl std::fmt::Display for SyncSchedule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Manual => SYNC_SCHEDULE_MANUAL,
            Self::Hourly => SYNC_SCHEDULE_HOURLY,
            Self::Daily => SYNC_SCHEDULE_DAILY,
        })
    }
}

impl SourcesConfig {
    /// Load configuration from the default location.
    ///
    /// Returns an empty config if the file doesn't exist.
    pub fn load() -> Result<Self, ConfigError> {
        let config_path = Self::config_path()?;

        if !config_path.exists() {
            return Ok(Self::default());
        }

        let content = std::fs::read_to_string(&config_path)?;
        let config: Self = toml::from_str(&content)?;

        config.validate_for_load()?;

        Ok(config)
    }

    /// Load configuration from a specific path.
    pub fn load_from(path: &PathBuf) -> Result<Self, ConfigError> {
        if !path.exists() {
            return Ok(Self::default());
        }

        let content = std::fs::read_to_string(path)?;
        let config: Self = toml::from_str(&content)?;
        config.validate_for_load()?;

        Ok(config)
    }

    /// Save configuration to the default location.
    pub fn save(&self) -> Result<(), ConfigError> {
        let config_path = Self::config_path()?;

        // Create parent directories if needed
        if let Some(parent) = config_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        self.validate()?;
        let content = toml::to_string_pretty(self)?;
        let _: SourcesConfig = toml::from_str(&content)?;
        let temp_path = write_sources_config_temp_file(&config_path, content.as_bytes())?;
        replace_file_from_temp(&temp_path, &config_path)?;

        Ok(())
    }

    /// Save configuration to a specific path.
    pub fn save_to(&self, path: &Path) -> Result<(), ConfigError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        self.validate()?;
        let content = toml::to_string_pretty(self)?;
        let _: SourcesConfig = toml::from_str(&content)?;
        let temp_path = write_sources_config_temp_file(path, content.as_bytes())?;
        replace_file_from_temp(&temp_path, path)?;

        Ok(())
    }

    /// Get the default configuration file path.
    ///
    /// Uses XDG conventions:
    /// - Primary: `$XDG_CONFIG_HOME/cass/sources.toml`
    /// - Fallback: platform-specific config dir (e.g., `~/.config/cass/sources.toml` on Linux)
    pub fn config_path() -> Result<PathBuf, ConfigError> {
        config_path_from_parts(
            dotenvy::var("XDG_CONFIG_HOME").ok().map(PathBuf::from),
            dirs::config_dir(),
            dirs::home_dir(),
        )
    }

    /// Validate all sources in the configuration.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_with_path_entries(true)
    }

    fn validate_for_load(&self) -> Result<(), ConfigError> {
        self.validate_with_path_entries(false)
    }

    fn validate_with_path_entries(&self, validate_paths: bool) -> Result<(), ConfigError> {
        // Check for duplicate names
        let mut seen_names = std::collections::HashSet::new();
        for source in &self.sources {
            if validate_paths {
                source.validate()?;
            } else {
                source.validate_structure()?;
            }

            if !seen_names.insert(source_name_key(&source.name)) {
                return Err(ConfigError::Validation(format!(
                    "Duplicate source name: {}",
                    source.name
                )));
            }
        }

        self.validate_no_duplicate_source_paths()?;

        for (idx, agent) in self.disabled_agents.iter().enumerate() {
            if normalize_agent_config_name(agent).is_none() {
                return Err(ConfigError::Validation(format!(
                    "disabled_agents[{idx}] cannot be empty"
                )));
            }
        }

        if self.session_allowlist_file.is_some() {
            self.load_session_allowlist()?;
        }

        Ok(())
    }

    /// Load the configured session allowlist file, if any.
    /// Fails closed when configured with a missing, unreadable, or malformed file.
    pub fn load_session_allowlist(&self) -> Result<Option<SessionAllowlist>, ConfigError> {
        match self.session_allowlist_file.as_deref() {
            Some(path) => SessionAllowlist::load_from_path(path).map(Some),
            None => Ok(None),
        }
    }

    /// Reject two **local** sources that register the same normalized path.
    ///
    /// Two configured roots over one local directory would ingest the same files
    /// twice under two `source_id`s, which is exactly the double-counting PR8's
    /// identity keys exist to prevent. Normalization is
    /// [`normalize_source_path_for_comparison`], so `~/.codex/sessions`,
    /// `/home/me/.codex/sessions/` and a symlinked equivalent all collide
    /// (PR8 spec §S4, hard constraint 9).
    ///
    /// `ssh` sources are deliberately out of scope: their `paths` are *remote*
    /// paths, and two machines each holding `~/.claude/projects` is the ordinary
    /// multi-host case, not a conflict — PR8's identity model exists precisely so
    /// that same-path sessions from different `origin_host`s stay two
    /// conversations (spec §S1/S4).
    fn validate_no_duplicate_source_paths(&self) -> Result<(), ConfigError> {
        let mut seen: std::collections::HashMap<PathBuf, &str> = std::collections::HashMap::new();

        for source in self.sources.iter().filter(|source| !source.is_remote()) {
            for path in &source.paths {
                let normalized = normalize_source_path_for_comparison(path);
                if let Some(previous) = seen.insert(normalized.clone(), &source.name) {
                    return Err(ConfigError::Validation(format!(
                        "sources '{}' and '{}' register the same path '{}'",
                        previous,
                        source.name,
                        normalized.display()
                    )));
                }
            }
        }

        Ok(())
    }

    /// Find a source by name.
    pub fn find_source(&self, name: &str) -> Option<&SourceDefinition> {
        self.sources
            .iter()
            .find(|s| source_names_equal(&s.name, name))
    }

    /// Find a source by name (mutable).
    pub fn find_source_mut(&mut self, name: &str) -> Option<&mut SourceDefinition> {
        self.sources
            .iter_mut()
            .find(|s| source_names_equal(&s.name, name))
    }

    /// Add a new source. Returns error if name already exists.
    pub fn add_source(&mut self, source: SourceDefinition) -> Result<(), ConfigError> {
        source.validate()?;

        if self
            .sources
            .iter()
            .any(|s| source_names_equal(&s.name, &source.name))
        {
            return Err(ConfigError::Validation(format!(
                "Source '{}' already exists",
                source.name
            )));
        }

        self.sources.push(source);
        Ok(())
    }

    /// Remove a source by name. Returns true if found and removed.
    pub fn remove_source(&mut self, name: &str) -> bool {
        let initial_len = self.sources.len();
        self.sources.retain(|s| !source_names_equal(&s.name, name));
        self.sources.len() < initial_len
    }

    /// Get all remote sources (SSH type).
    pub fn remote_sources(&self) -> impl Iterator<Item = &SourceDefinition> {
        self.sources.iter().filter(|s| s.is_remote())
    }

    pub fn configured_disabled_agents(&self) -> Vec<String> {
        let mut disabled = self
            .disabled_agents
            .iter()
            .filter_map(|agent| normalize_agent_config_name(agent))
            .collect::<Vec<_>>();
        disabled.sort();
        disabled.dedup();
        disabled
    }

    pub fn is_agent_disabled(&self, agent: &str) -> bool {
        let Some(normalized) = normalize_agent_config_name(agent) else {
            return false;
        };
        self.disabled_agents
            .iter()
            .filter_map(|candidate| normalize_agent_config_name(candidate))
            .any(|candidate| candidate == normalized)
    }

    pub fn exclude_agent_from_indexing(&mut self, agent: &str) -> Result<bool, ConfigError> {
        let normalized = normalize_agent_config_name(agent)
            .ok_or_else(|| ConfigError::Validation("agent name cannot be empty".into()))?;
        if self.is_agent_disabled(&normalized) {
            return Ok(false);
        }
        self.disabled_agents.push(normalized);
        Ok(true)
    }

    pub fn include_agent_in_indexing(&mut self, agent: &str) -> Result<bool, ConfigError> {
        let normalized = normalize_agent_config_name(agent)
            .ok_or_else(|| ConfigError::Validation("agent name cannot be empty".into()))?;
        let initial_len = self.disabled_agents.len();
        self.disabled_agents.retain(|existing| {
            normalize_agent_config_name(existing).as_deref() != Some(&normalized)
        });
        Ok(self.disabled_agents.len() != initial_len)
    }
}

fn config_path_from_parts(
    xdg_config_home: Option<PathBuf>,
    platform_config_dir: Option<PathBuf>,
    home_dir: Option<PathBuf>,
) -> Result<PathBuf, ConfigError> {
    // Respect XDG_CONFIG_HOME first (important for testing and Linux users).
    if let Some(xdg_config) = xdg_config_home {
        return Ok(xdg_config.join("cass").join("sources.toml"));
    }

    // Check the platform-specific config dir (e.g. ~/Library/Application Support/ on macOS).
    let platform_path = platform_config_dir.map(|p| p.join("cass").join("sources.toml"));
    if let Some(ref path) = platform_path
        && path.exists()
    {
        return Ok(path.clone());
    }

    // Fallback: check ~/.config/cass/sources.toml for users who follow XDG
    // conventions without setting XDG_CONFIG_HOME.
    if let Some(home) = home_dir {
        let dot_config_path = home.join(".config").join("cass").join("sources.toml");
        if dot_config_path.exists() {
            return Ok(dot_config_path);
        }
    }

    // Neither exists: return the platform path for creation (original behavior).
    platform_path.ok_or(ConfigError::NoConfigDir)
}

fn default_memory_files() -> Vec<String> {
    [
        "USER.md",
        "SOUL.md",
        "MEMORY.md",
        "IDENTITY.md",
        "TOOLS.md",
        "WORKSPACE.md",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn default_injection_only_files() -> Vec<String> {
    ["CLAUDE.local.md", "claude-system.md"]
        .into_iter()
        .map(String::from)
        .collect()
}

fn default_workspace_scoped_files() -> Vec<String> {
    ["CLAUDE.md", "AGENTS.md"]
        .into_iter()
        .map(String::from)
        .collect()
}

fn default_project_read_documents() -> Vec<String> {
    [
        "exec", "status", "memory", "user", "soul", "identity", "tools", "workspace",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

/// Path allow-list for锚点2 `context_file_read` (PR6 spec v4.3 §2.1, plan v4
/// 参数冻结; 任务书 #111). Loaded via [`ExcludedContextPaths::load`] --
/// matching logic (predicate P) lives in `docs/excluded-rules.md` R2 and
/// `src/indexer/exclusion.rs` (T2), not here: this module only loads the
/// four path/document-name arrays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExcludedContextPaths {
    /// Global memory filenames, matched only under the cc-workspace repo
    /// root or a `.worktrees/<x>/` root beneath it.
    #[serde(default = "default_memory_files")]
    pub memory_files: Vec<String>,

    /// Filenames that only ever appear in the injection chain, matched at
    /// any path.
    #[serde(default = "default_injection_only_files")]
    pub injection_only_files: Vec<String>,

    /// Filenames that are ordinary project docs elsewhere but injection
    /// artifacts under the cc-workspace repo/worktree root.
    #[serde(default = "default_workspace_scoped_files")]
    pub workspace_scoped_files: Vec<String>,

    /// `mcp__ccw-control-plane__project_read` `document` parameter values
    /// the control-plane gateway serves.
    #[serde(default = "default_project_read_documents")]
    pub project_read_documents: Vec<String>,
}

impl Default for ExcludedContextPaths {
    fn default() -> Self {
        Self {
            memory_files: default_memory_files(),
            injection_only_files: default_injection_only_files(),
            workspace_scoped_files: default_workspace_scoped_files(),
            project_read_documents: default_project_read_documents(),
        }
    }
}

const EXCLUDED_CONTEXT_PATHS_FILENAME: &str = "excluded_context_paths.toml";
const EXCLUDED_CONTEXT_PATHS_BUILTIN_DEFAULT: &str =
    include_str!("../../config/excluded_context_paths.toml");

impl ExcludedContextPaths {
    /// Load the excluded-context path lists.
    ///
    /// Lookup order (same as [`SourcesConfig::config_path`]):
    /// `$XDG_CONFIG_HOME/cass/excluded_context_paths.toml` -> platform
    /// config dir equivalent -> built-in default (the four arrays embedded
    /// from `config/excluded_context_paths.toml` at compile time). A field
    /// omitted from an override file falls back to its built-in default
    /// value (per-field `serde(default = ...)`); a file that fails to parse
    /// as TOML, or that gives a field the wrong shape (e.g. a string where
    /// an array is required), is a [`ConfigError`].
    pub fn load() -> Result<Self, ConfigError> {
        Self::load_from_candidate(excluded_context_paths_path(
            dotenvy::var("XDG_CONFIG_HOME").ok().map(PathBuf::from),
            dirs::config_dir(),
            dirs::home_dir(),
        ))
    }

    /// R2-N10 (任务书 #119b): `Path::exists()` returns `false` both for "the
    /// file genuinely does not exist" and for "an ancestor directory is not
    /// traversable" (permission denied) -- indistinguishable to the caller,
    /// so a config file that exists but sits behind an unreadable directory
    /// silently fell back to the built-in default rule list, exactly the
    /// false-widening `ExcludedContextPaths` exists to prevent (same
    /// fail-loud contract as #118b's N8). `fs::metadata` surfaces the two
    /// cases separately: `NotFound` still falls through to the built-in
    /// default (that tier is real, not an error); every other error (most
    /// commonly `PermissionDenied`) is now a `ConfigError`.
    fn load_from_candidate(candidate: Option<PathBuf>) -> Result<Self, ConfigError> {
        let content = match candidate {
            Some(path) => match std::fs::metadata(&path) {
                Ok(_) => std::fs::read_to_string(&path)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => EXCLUDED_CONTEXT_PATHS_BUILTIN_DEFAULT.to_string(),
                Err(e) => return Err(e.into()),
            },
            None => EXCLUDED_CONTEXT_PATHS_BUILTIN_DEFAULT.to_string(),
        };

        let parsed: Self = toml::from_str(&content)?;
        Ok(parsed)
    }

    /// P0/C5 (2026-10-15 execution contract v2): the strict tier walk the
    /// source-fidelity preparation uses to discover the operator's live rule
    /// file once, before that run freezes it into a private copy.
    ///
    /// Parsing and per-field defaults are the same as [`Self::load`]; only the
    /// *path selection* is tightened, and the legacy entry keeps its own
    /// semantics unchanged.
    ///
    /// A configured `XDG_CONFIG_HOME` is the single candidate and never falls
    /// through to a platform or home tier. Without it the tiers are walked in
    /// order and each one decides its own turn through `fs::metadata`: a real
    /// `NotFound` moves on to the next tier, while `PermissionDenied` and every
    /// other error stop the load. `Path::exists()` reports both of those as
    /// absent, which would silently widen a narrowed rule set -- exactly the
    /// false default [`Self::load_from_candidate`] was fixed to stop.
    pub fn load_for_source_fidelity() -> Result<Self, ConfigError> {
        Self::load_for_source_fidelity_from_parts(
            dotenvy::var("XDG_CONFIG_HOME").ok().map(PathBuf::from),
            dirs::config_dir(),
            dirs::home_dir(),
        )
    }

    /// The tier walk above, with every ambient input supplied by the caller.
    ///
    /// Production reaches it through [`Self::load_for_source_fidelity`]; the
    /// tests pass synthetic tiers, so both the discovering entry and the
    /// selection core are covered without touching a process-wide environment
    /// variable.
    fn load_for_source_fidelity_from_parts(
        xdg_config_home: Option<PathBuf>,
        platform_config_dir: Option<PathBuf>,
        home_dir: Option<PathBuf>,
    ) -> Result<Self, ConfigError> {
        let candidate =
            excluded_context_paths_fidelity_candidate(xdg_config_home, platform_config_dir, home_dir)?;
        let content = match candidate {
            Some(path) => std::fs::read_to_string(&path)?,
            None => EXCLUDED_CONTEXT_PATHS_BUILTIN_DEFAULT.to_string(),
        };

        let parsed: Self = toml::from_str(&content)?;
        Ok(parsed)
    }
}

/// P0/C5: the one live rule file the fidelity preparation freezes.
///
/// The tiers are the same ones [`excluded_context_paths_path`] resolves, but a
/// tier decides its own turn through `fs::metadata` rather than
/// `Path::exists()`, so "genuinely missing" and "present but unreadable" are
/// different outcomes: the first continues to the next tier, the second is an
/// error. An explicit `XDG_CONFIG_HOME` *is* the tier list, so it can never
/// fall through to the platform or home tier.
fn excluded_context_paths_fidelity_candidate(
    xdg_config_home: Option<PathBuf>,
    platform_config_dir: Option<PathBuf>,
    home_dir: Option<PathBuf>,
) -> Result<Option<PathBuf>, ConfigError> {
    let mut tiers: Vec<PathBuf> = Vec::new();
    match xdg_config_home {
        Some(xdg_config) => {
            tiers.push(xdg_config.join("cass").join(EXCLUDED_CONTEXT_PATHS_FILENAME));
        }
        None => {
            if let Some(platform) = platform_config_dir {
                tiers.push(platform.join("cass").join(EXCLUDED_CONTEXT_PATHS_FILENAME));
            }
            if let Some(home) = home_dir {
                tiers.push(
                    home.join(".config")
                        .join("cass")
                        .join(EXCLUDED_CONTEXT_PATHS_FILENAME),
                );
            }
        }
    }

    for tier in tiers {
        match std::fs::metadata(&tier) {
            Ok(_) => return Ok(Some(tier)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(None)
}

/// Resolve the excluded-context path config file location. Mirrors
/// [`config_path_from_parts`] exactly except for the filename and the
/// "nothing found" case: `SourcesConfig::config_path` errors with
/// `NoConfigDir` there (a sources.toml is meaningful when absent -- an empty
/// config), but for the excluded-context list "nothing found" is not an
/// error, it is the built-in-default tier, so this returns `Option` instead
/// of `Result` and lets the caller fall through.
fn excluded_context_paths_path(
    xdg_config_home: Option<PathBuf>,
    platform_config_dir: Option<PathBuf>,
    home_dir: Option<PathBuf>,
) -> Option<PathBuf> {
    if let Some(xdg_config) = xdg_config_home {
        return Some(xdg_config.join("cass").join(EXCLUDED_CONTEXT_PATHS_FILENAME));
    }

    let platform_path =
        platform_config_dir.map(|p| p.join("cass").join(EXCLUDED_CONTEXT_PATHS_FILENAME));
    if let Some(ref path) = platform_path
        && path.exists()
    {
        return Some(path.clone());
    }

    if let Some(home) = home_dir {
        let dot_config_path = home
            .join(".config")
            .join("cass")
            .join(EXCLUDED_CONTEXT_PATHS_FILENAME);
        if dot_config_path.exists() {
            return Some(dot_config_path);
        }
    }

    platform_path
}

/// Get preset paths for a given platform.
///
/// These are the default agent session directories for each platform.
pub fn get_preset_paths(preset: &str) -> Result<Vec<String>, ConfigError> {
    match preset {
        "macos-defaults" | "macos" => Ok(vec![
            "~/.claude/projects".into(),
            "~/.codex/sessions".into(),
            "~/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev".into(),
            "~/Library/Application Support/Code/User/globalStorage/rooveterinaryinc.roo-cline"
                .into(),
            "~/Library/Application Support/Cursor/User/globalStorage/saoudrizwan.claude-dev".into(),
            "~/Library/Application Support/Cursor/User/globalStorage/rooveterinaryinc.roo-cline"
                .into(),
            "~/Library/Application Support/com.openai.chat".into(),
            "~/.gemini/tmp".into(),
            "~/.gemini/antigravity-cli".into(),
            "~/.pi/agent/sessions".into(),
            "~/Library/Application Support/opencode/storage".into(),
            "~/.continue/sessions".into(),
            "~/.aider.chat.history.md".into(),
            "~/.goose/sessions".into(),
        ]),
        "linux-defaults" | "linux" => Ok(vec![
            "~/.claude/projects".into(),
            "~/.codex/sessions".into(),
            "~/.config/Code/User/globalStorage/saoudrizwan.claude-dev".into(),
            "~/.config/Code/User/globalStorage/rooveterinaryinc.roo-cline".into(),
            "~/.config/Cursor/User/globalStorage/saoudrizwan.claude-dev".into(),
            "~/.config/Cursor/User/globalStorage/rooveterinaryinc.roo-cline".into(),
            "~/.gemini/tmp".into(),
            "~/.gemini/antigravity-cli".into(),
            "~/.pi/agent/sessions".into(),
            "~/.local/share/opencode/storage".into(),
            "~/.continue/sessions".into(),
            "~/.aider.chat.history.md".into(),
            "~/.goose/sessions".into(),
        ]),
        _ => Err(ConfigError::Validation(format!(
            "Unknown preset: '{}'. Valid presets: macos-defaults, linux-defaults",
            preset
        ))),
    }
}

// =============================================================================
// SSH Config Discovery
// =============================================================================

/// Discovered SSH host from ~/.ssh/config
#[derive(Debug, Clone)]
pub struct DiscoveredHost {
    /// Host alias from SSH config
    pub name: String,
    /// Hostname or IP address
    pub hostname: Option<String>,
    /// Username
    pub user: Option<String>,
    /// Port (defaults to 22)
    pub port: Option<u16>,
    /// Identity file path
    pub identity_file: Option<String>,
}

impl DiscoveredHost {
    /// Get the SSH connection string (user@host or just host)
    pub fn connection_string(&self) -> String {
        if let Some(user) = &self.user {
            format!("{}@{}", user, self.name)
        } else {
            self.name.clone()
        }
    }
}

/// Discover SSH hosts from ~/.ssh/config.
///
/// Parses the SSH config file and returns a list of discovered hosts
/// that could be used as remote sources.
pub fn discover_ssh_hosts() -> Vec<DiscoveredHost> {
    let ssh_config_path = dirs::home_dir()
        .map(|h| h.join(".ssh").join("config"))
        .unwrap_or_default();

    if !ssh_config_path.exists() {
        return Vec::new();
    }

    let content = match std::fs::read_to_string(&ssh_config_path) {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };

    parse_ssh_config(&content)
}

/// Parse SSH config file content into discovered hosts.
fn parse_ssh_config(content: &str) -> Vec<DiscoveredHost> {
    let mut hosts = Vec::new();
    let mut current_hosts: Vec<DiscoveredHost> = Vec::new();

    for line in content.lines() {
        let line = line.trim();

        // Skip comments and empty lines
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // Parse key-value pairs
        let (key, value) = if let Some(idx) = line.find(|c: char| c.is_whitespace() || c == '=') {
            let k = &line[..idx];
            let v = line[idx..].trim_start_matches(|c: char| c.is_whitespace() || c == '=');
            (k.to_lowercase(), v)
        } else {
            continue;
        };

        match key.as_str() {
            "host" => {
                hosts.append(&mut current_hosts);
                current_hosts = value
                    .split_whitespace()
                    .filter(|name| {
                        !name.starts_with('!') && !name.contains('*') && !name.contains('?')
                    })
                    .map(|name| DiscoveredHost {
                        name: name.to_string(),
                        hostname: None,
                        user: None,
                        port: None,
                        identity_file: None,
                    })
                    .collect();
            }
            "hostname" => {
                for host in &mut current_hosts {
                    host.hostname = Some(value.to_string());
                }
            }
            "user" => {
                for host in &mut current_hosts {
                    host.user = Some(value.to_string());
                }
            }
            "port" => {
                for host in &mut current_hosts {
                    host.port = value.parse().ok();
                }
            }
            "identityfile" => {
                for host in &mut current_hosts {
                    host.identity_file = Some(value.to_string());
                }
            }
            _ => {}
        }
    }

    // Don't forget the last host block.
    hosts.append(&mut current_hosts);

    hosts
}

// =============================================================================
// Source Configuration Generator
// =============================================================================

use std::collections::HashSet;

use colored::Colorize;

use super::probe::HostProbeResult;

/// Result of merging a source into existing configuration.
#[derive(Debug, Clone)]
pub enum MergeResult {
    /// Source was added successfully.
    Added(SourceDefinition),
    /// Source already exists with this name.
    AlreadyExists(String),
}

/// Reason why a source was skipped during config generation.
#[derive(Debug, Clone)]
pub enum SkipReason {
    /// Already configured in sources.toml.
    AlreadyConfigured,
    /// Another selected host generates the same source name.
    GeneratedNameConflict(String),
    /// Generated source definition failed validation.
    InvalidSourceDefinition(String),
    /// Probe failed (unreachable, timeout, etc.).
    ProbeFailure(String),
    /// User deselected this host.
    UserDeselected,
}

/// Information about a backup created before config modification.
#[derive(Debug, Clone)]
pub struct BackupInfo {
    /// Path to the backup file (None if no existing config).
    pub backup_path: Option<PathBuf>,
    /// Path to the config file.
    pub config_path: PathBuf,
}

/// Preview of configuration changes before writing.
#[derive(Debug, Clone)]
pub struct ConfigPreview {
    /// Sources that will be added.
    pub sources_to_add: Vec<SourceDefinition>,
    /// Sources that were skipped with reasons.
    pub sources_skipped: Vec<(String, SkipReason)>,
}

impl ConfigPreview {
    /// Create a new empty preview.
    pub fn new() -> Self {
        Self {
            sources_to_add: Vec::new(),
            sources_skipped: Vec::new(),
        }
    }

    /// Display the preview to the user.
    pub fn display(&self) {
        println!();
        println!("{}", "Configuration Preview".bold().underline());

        if self.sources_to_add.is_empty() {
            println!("  {}", "No new sources to add.".dimmed());
        } else {
            println!("  The following will be added to sources.toml:\n");

            for source in &self.sources_to_add {
                println!("  {}:", source.name.cyan());
                println!("    {}:", "Paths".dimmed());
                for path in &source.paths {
                    println!("      {}", path);
                }
                if !source.path_mappings.is_empty() {
                    println!("    {}:", "Mappings".dimmed());
                    for mapping in &source.path_mappings {
                        println!("      {} → {}", mapping.from, mapping.to);
                    }
                }
                println!();
            }
        }

        if !self.sources_skipped.is_empty() {
            println!("  {}:", "Skipped".dimmed());
            for (name, reason) in &self.sources_skipped {
                let reason_str = match reason {
                    SkipReason::AlreadyConfigured => "already configured",
                    SkipReason::GeneratedNameConflict(source_name) => {
                        println!(
                            "    {} - {}",
                            name.dimmed(),
                            format!("conflicts with generated source name '{source_name}'")
                                .dimmed()
                        );
                        continue;
                    }
                    SkipReason::InvalidSourceDefinition(e) => e.as_str(),
                    SkipReason::ProbeFailure(e) => e.as_str(),
                    SkipReason::UserDeselected => "not selected",
                };
                println!("    {} - {}", name.dimmed(), reason_str.dimmed());
            }
        }
    }

    /// Check if there are any sources to add.
    pub fn has_changes(&self) -> bool {
        !self.sources_to_add.is_empty()
    }

    /// Get the count of sources to add.
    pub fn add_count(&self) -> usize {
        self.sources_to_add.len()
    }
}

impl Default for ConfigPreview {
    fn default() -> Self {
        Self::new()
    }
}

/// Generator for creating source configurations from probe results.
///
/// Takes probe results and generates appropriate `SourceDefinition` objects
/// with intelligent path and mapping defaults.
pub struct SourceConfigGenerator {
    /// Local home directory for mapping generation.
    local_home: PathBuf,
}

impl SourceConfigGenerator {
    /// Create a new config generator.
    pub fn new() -> Self {
        Self {
            local_home: dirs::home_dir().unwrap_or_else(|| PathBuf::from("~")),
        }
    }

    /// Generate a complete SourceDefinition from a probe result.
    ///
    /// # Arguments
    /// * `host_name` - The SSH config host alias
    /// * `probe` - The probe result containing system and agent info
    pub fn generate_source(&self, host_name: &str, probe: &HostProbeResult) -> SourceDefinition {
        let paths = self.generate_paths(probe);
        let path_mappings = self.generate_mappings(probe);
        let platform = self.detect_platform(probe);
        let name = normalize_generated_remote_source_name(host_name);

        // The wizard's source name *is* the machine identity for a freshly added
        // host (the documented `ivanmac` source has `host = "ivanmac"` and
        // `origin_host = "ivanmac"`), so it seeds `origin_host`. The operator can
        // still edit the generated entry to name the machine differently.
        let origin_host = name.clone();

        SourceDefinition {
            name,
            source_type: SourceKind::Ssh,
            host: Some(host_name.to_string()), // Use SSH alias
            paths,
            sync_schedule: SyncSchedule::Manual,
            path_mappings,
            platform,
            full_scan: false,
            origin_host,
            readonly: false,
            mirror_dir: None,
        }
    }

    /// Generate paths based on detected agent data.
    ///
    /// Only includes paths where agent data was actually detected,
    /// rather than guessing all possible paths.
    fn generate_paths(&self, probe: &HostProbeResult) -> Vec<String> {
        let mut paths = Vec::new();

        for agent in &probe.detected_agents {
            // Use the detected path directly
            paths.push(agent.path.clone());
        }

        // Deduplicate while preserving order
        let mut seen = HashSet::new();
        paths.retain(|p| seen.insert(p.clone()));

        paths
    }

    /// Generate path mappings for workspace rewriting.
    ///
    /// Creates mappings from remote paths to local equivalents:
    /// - Remote home/projects → Local home/projects
    /// - /data/projects → Local home/projects (common server pattern)
    fn generate_mappings(&self, probe: &HostProbeResult) -> Vec<PathMapping> {
        let mut mappings = Vec::new();

        // Get remote home from system info
        if let Some(ref sys_info) = probe.system_info {
            // Normalize remote_home by trimming trailing slashes to avoid double slashes
            let remote_home = sys_info.remote_home.trim_end_matches('/');

            // Don't create mappings if remote_home is empty or root
            if !remote_home.is_empty() && remote_home != "/" {
                // Map remote home/projects to local home/projects
                let remote_projects = format!("{}/projects", remote_home);
                let local_projects = self.local_home.join("projects");

                mappings.push(PathMapping::new(
                    remote_projects,
                    local_projects.to_string_lossy().to_string(),
                ));

                // Also map remote home directly (more general fallback)
                mappings.push(PathMapping::new(
                    remote_home,
                    self.local_home.to_string_lossy().to_string(),
                ));
            }
        }

        // Check for /data/projects pattern (common on servers)
        let has_data_projects = probe
            .detected_agents
            .iter()
            .any(|a| a.path.starts_with("/data/"));

        if has_data_projects {
            let local_projects = self.local_home.join("projects");
            mappings.push(PathMapping::new(
                "/data/projects",
                local_projects.to_string_lossy().to_string(),
            ));
        }

        mappings
    }

    /// Detect platform from probe results.
    fn detect_platform(&self, probe: &HostProbeResult) -> Option<Platform> {
        probe
            .system_info
            .as_ref()
            .and_then(|si| match si.os.to_lowercase().as_str() {
                "darwin" => Some(Platform::Macos),
                "linux" => Some(Platform::Linux),
                "windows" => Some(Platform::Windows),
                _ => None,
            })
    }

    /// Generate a ConfigPreview from probe results.
    ///
    /// # Arguments
    /// * `probes` - List of (host_name, probe_result) tuples for selected hosts
    /// * `already_configured` - Set of normalized source-name keys already configured
    pub fn generate_preview(
        &self,
        probes: &[(&str, &HostProbeResult)],
        already_configured: &HashSet<String>,
    ) -> ConfigPreview {
        let mut preview = ConfigPreview::new();
        let configured_name_keys: HashSet<_> = already_configured
            .iter()
            .map(|name| source_name_key(name))
            .collect();
        let mut preview_name_keys = configured_name_keys.clone();

        for (host_name, probe) in probes {
            // Skip if probe failed
            if !probe.reachable {
                let reason = probe
                    .error
                    .clone()
                    .unwrap_or_else(|| "unreachable".to_string());
                preview
                    .sources_skipped
                    .push((host_name.to_string(), SkipReason::ProbeFailure(reason)));
                continue;
            }

            // Generate source definition before duplicate checks so we compare
            // using the same canonical naming rules as the saved config.
            let source = self.generate_source(host_name, probe);
            let source_name_key = source_name_key(&source.name);
            if configured_name_keys.contains(&source_name_key) {
                preview
                    .sources_skipped
                    .push((source.name.clone(), SkipReason::AlreadyConfigured));
                continue;
            }
            if let Err(err) = source.validate() {
                preview.sources_skipped.push((
                    host_name.to_string(),
                    SkipReason::InvalidSourceDefinition(err.to_string()),
                ));
                continue;
            }
            if !preview_name_keys.insert(source_name_key) {
                preview.sources_skipped.push((
                    host_name.to_string(),
                    SkipReason::GeneratedNameConflict(source.name.clone()),
                ));
                continue;
            }
            preview.sources_to_add.push(source);
        }

        preview
    }
}

impl Default for SourceConfigGenerator {
    fn default() -> Self {
        Self::new()
    }
}

impl SourcesConfig {
    /// Write configuration with backup.
    ///
    /// Creates a uniquely named backup of the existing config (if any)
    /// before writing the new configuration atomically.
    pub fn write_with_backup(&self) -> Result<BackupInfo, ConfigError> {
        let config_path = Self::config_path()?;

        // Create parent directories if needed
        if let Some(parent) = config_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        // Create backup if file exists
        let backup_path = if config_path.exists() {
            let backup = unique_backup_path(&config_path);
            std::fs::copy(&config_path, &backup)?;
            Some(backup)
        } else {
            None
        };

        // Validate config before writing (round-trip check included below)
        self.validate()?;
        let toml_str = toml::to_string_pretty(self)?;
        let parsed: SourcesConfig = toml::from_str(&toml_str)?;
        parsed.validate()?;

        // Write atomically (temp file + rename)
        let temp_path = write_sources_config_temp_file(&config_path, toml_str.as_bytes())?;
        replace_file_from_temp(&temp_path, &config_path)?;

        Ok(BackupInfo {
            backup_path,
            config_path,
        })
    }

    /// Merge a source into the configuration.
    ///
    /// Returns `MergeResult::Added` if the source was added,
    /// or `MergeResult::AlreadyExists` if a source with the same name exists.
    pub fn merge_source(&mut self, source: SourceDefinition) -> Result<MergeResult, ConfigError> {
        // Validate the source first
        source.validate()?;

        // Check if already exists
        if self
            .sources
            .iter()
            .any(|s| source_names_equal(&s.name, &source.name))
        {
            return Ok(MergeResult::AlreadyExists(source.name));
        }

        let added = source.clone();
        self.sources.push(source);
        Ok(MergeResult::Added(added))
    }

    /// Merge multiple sources from a preview.
    ///
    /// Returns a tuple of (added_count, skipped_names).
    pub fn merge_preview(
        &mut self,
        preview: &ConfigPreview,
    ) -> Result<(usize, Vec<String>), ConfigError> {
        let mut added = 0;
        let mut skipped = Vec::new();

        for source in &preview.sources_to_add {
            match self.merge_source(source.clone())? {
                MergeResult::Added(_) => added += 1,
                MergeResult::AlreadyExists(name) => skipped.push(name),
            }
        }

        Ok((added, skipped))
    }

    /// Get set of configured source names.
    pub fn configured_names(&self) -> HashSet<String> {
        self.sources.iter().map(|s| s.name.clone()).collect()
    }

    /// Get normalized source-name keys for duplicate detection and lookups.
    pub fn configured_name_keys(&self) -> HashSet<String> {
        self.sources
            .iter()
            .map(|s| source_name_key(&s.name))
            .collect()
    }
}

fn replace_file_from_temp(temp_path: &Path, final_path: &Path) -> Result<(), std::io::Error> {
    #[cfg(windows)]
    {
        match std::fs::rename(temp_path, final_path) {
            Ok(()) => sync_parent_directory(final_path),
            Err(first_err)
                if path_entry_exists(final_path)
                    && matches!(
                        first_err.kind(),
                        std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::PermissionDenied
                    ) =>
            {
                let backup_path = unique_replace_backup_path(final_path);
                std::fs::rename(final_path, &backup_path).map_err(|backup_err| {
                    std::io::Error::other(format!(
                        "failed preparing backup {} before replacing {}: first error: {}; backup error: {}",
                        backup_path.display(),
                        final_path.display(),
                        first_err,
                        backup_err
                    ))
                })?;
                match std::fs::rename(temp_path, final_path) {
                    Ok(()) => sync_parent_directory(final_path),
                    Err(second_err) => {
                        let restore_result = std::fs::rename(&backup_path, final_path);
                        match restore_result {
                            Ok(()) => {
                                sync_parent_directory(final_path).map_err(|sync_err| {
                                    std::io::Error::other(format!(
                                        "failed replacing {} with {}: first error: {}; second error: {}; restored original file but failed syncing parent directory: {}",
                                        final_path.display(),
                                        temp_path.display(),
                                        first_err,
                                        second_err,
                                        sync_err
                                    ))
                                })?;
                                Err(std::io::Error::new(
                                    second_err.kind(),
                                    format!(
                                        "failed replacing {} with {}: first error: {}; second error: {}; restored original file",
                                        final_path.display(),
                                        temp_path.display(),
                                        first_err,
                                        second_err
                                    ),
                                ))
                            }
                            Err(restore_err) => Err(std::io::Error::other(format!(
                                "failed replacing {} with {}: first error: {}; second error: {}; restore error: {}; temp file retained at {}",
                                final_path.display(),
                                temp_path.display(),
                                first_err,
                                second_err,
                                restore_err,
                                temp_path.display()
                            ))),
                        }
                    }
                }
            }
            Err(rename_err) => Err(rename_err),
        }
    }

    #[cfg(not(windows))]
    {
        std::fs::rename(temp_path, final_path)?;
        sync_parent_directory(final_path)
    }
}

#[cfg(any(windows, test))]
fn path_entry_exists(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

#[cfg(not(windows))]
fn sync_parent_directory(path: &Path) -> Result<(), std::io::Error> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    std::fs::File::open(parent)?.sync_all()
}

#[cfg(windows)]
fn sync_parent_directory(_path: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

fn unique_atomic_temp_path(path: &Path) -> PathBuf {
    unique_atomic_sidecar_path(path, "tmp", "sources.toml")
}

fn write_sources_config_temp_file(path: &Path, contents: &[u8]) -> Result<PathBuf, std::io::Error> {
    for _ in 0..100 {
        let temp_path = unique_atomic_temp_path(path);
        match write_sources_config_temp_file_at(&temp_path, contents) {
            Ok(()) => return Ok(temp_path),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!(
            "failed to allocate unique sources config temp path for {}",
            path.display()
        ),
    ))
}

fn write_sources_config_temp_file_at(path: &Path, contents: &[u8]) -> Result<(), std::io::Error> {
    use std::io::Write;

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

fn unique_backup_path(path: &Path) -> PathBuf {
    static NEXT_NONCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let nonce = NEXT_NONCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("sources.toml");

    path.with_file_name(format!(
        "{file_name}.backup.{}.{}.{}",
        std::process::id(),
        timestamp,
        nonce
    ))
}

#[cfg(windows)]
fn unique_replace_backup_path(path: &Path) -> PathBuf {
    unique_atomic_sidecar_path(path, "bak", "sources.toml")
}

fn unique_atomic_sidecar_path(path: &Path, suffix: &str, fallback_name: &str) -> PathBuf {
    static NEXT_NONCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let nonce = NEXT_NONCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(fallback_name);

    path.with_file_name(format!(
        ".{file_name}.{suffix}.{}.{}.{}",
        std::process::id(),
        timestamp,
        nonce
    ))
}

#[cfg(test)]
mod tests {

    /// R3-N6 (任务书 #129): `id -u` == 0. Used to skip tests whose premise is
    /// "a permission bit blocks the caller" -- root bypasses those bits, and
    /// the crate has no `libc`/`nix` dependency to read euid directly.
    #[cfg(unix)]
    fn running_as_root() -> bool {
        std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|output| String::from_utf8(output.stdout).ok())
            .map(|uid| uid.trim() == "0")
            .unwrap_or(false)
    }
    use super::*;

    #[test]
    fn source_definition_parses_full_scan_flag() {
        let toml_src = r#"
[[sources]]
name = "test-machine"
type = "local"
paths = ["/mnt/histories/test-machine"]
full_scan = true
"#;
        let config: SourcesConfig = toml::from_str(toml_src).unwrap();
        assert!(config.sources[0].full_scan, "full_scan=true must parse");
    }

    #[test]
    fn source_definition_full_scan_defaults_false() {
        let toml_src = r#"
[[sources]]
name = "laptop"
type = "local"
paths = ["/mnt/histories/laptop"]
"#;
        let config: SourcesConfig = toml::from_str(toml_src).unwrap();
        assert!(
            !config.sources[0].full_scan,
            "omitted full_scan must default false"
        );
    }

    #[test]
    fn test_empty_config_default() {
        let config = SourcesConfig::default();
        assert!(config.sources.is_empty());
    }

    #[test]
    fn test_replace_file_from_temp_overwrites_existing_file() {
        let temp = tempfile::tempdir().expect("tempdir");
        let final_path = temp.path().join("sources.toml");
        let first_tmp = temp.path().join("first.tmp");
        let second_tmp = temp.path().join("second.tmp");

        std::fs::write(&first_tmp, "first = true\n").expect("write first temp");
        replace_file_from_temp(&first_tmp, &final_path).expect("initial replace");
        assert_eq!(
            std::fs::read_to_string(&final_path).expect("read first final"),
            "first = true\n"
        );

        std::fs::write(&second_tmp, "second = true\n").expect("write second temp");
        replace_file_from_temp(&second_tmp, &final_path).expect("overwrite replace");
        assert_eq!(
            std::fs::read_to_string(&final_path).expect("read second final"),
            "second = true\n"
        );
    }

    #[test]
    fn test_unique_atomic_temp_path_changes_each_call() {
        let final_path = Path::new("/tmp/sources.toml");
        let first = unique_atomic_temp_path(final_path);
        let second = unique_atomic_temp_path(final_path);

        assert_ne!(first, second);
        assert_eq!(first.parent(), final_path.parent());
        assert_eq!(second.parent(), final_path.parent());
    }

    #[cfg(unix)]
    #[test]
    fn test_sources_config_temp_write_refuses_existing_symlink() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().expect("tempdir");
        let protected = temp.path().join("protected.toml");
        let temp_path = temp.path().join(".sources.toml.tmp");

        std::fs::write(&protected, b"protected = true\n").expect("write protected target");
        symlink(&protected, &temp_path).expect("create temp symlink");

        let err = write_sources_config_temp_file_at(&temp_path, b"[[sources]]\n")
            .expect_err("existing temp symlink must be rejected");

        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(
            std::fs::read(&protected).expect("read protected target"),
            b"protected = true\n"
        );
        assert!(
            std::fs::symlink_metadata(&temp_path)
                .expect("temp path metadata")
                .file_type()
                .is_symlink(),
            "failed temp write should leave the existing symlink untouched"
        );
    }

    #[test]
    fn test_unique_backup_path_changes_each_call() {
        let final_path = Path::new("/tmp/sources.toml");
        let first = unique_backup_path(final_path);
        let second = unique_backup_path(final_path);

        assert_ne!(first, second);
        assert_eq!(first.parent(), final_path.parent());
        assert_eq!(second.parent(), final_path.parent());
    }

    #[cfg(unix)]
    #[test]
    fn test_replace_file_from_temp_replaces_symlink_without_following() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().expect("tempdir");
        let final_path = temp.path().join("sources.toml");
        let protected = temp.path().join("protected.toml");
        let temp_path = temp.path().join("sources.tmp");

        std::fs::write(&protected, b"protected = true\n").expect("write protected target");
        symlink(&protected, &final_path).expect("create final symlink");
        std::fs::write(&temp_path, b"new_config = true\n").expect("write replacement temp");

        replace_file_from_temp(&temp_path, &final_path).expect("replace symlink path");

        assert_eq!(
            std::fs::read(&protected).expect("read protected target"),
            b"protected = true\n"
        );
        assert!(
            !std::fs::symlink_metadata(&final_path)
                .expect("final path metadata")
                .file_type()
                .is_symlink(),
            "replace should publish at the symlink path instead of following it"
        );
        assert_eq!(
            std::fs::read(&final_path).expect("read replacement config"),
            b"new_config = true\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_path_entry_exists_detects_dangling_symlink() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("sources.toml");
        let missing_target = temp.path().join("missing.toml");

        symlink(&missing_target, &path).expect("create dangling symlink");

        assert!(!path.exists(), "Path::exists follows the missing target");
        assert!(
            path_entry_exists(&path),
            "replacement fallback must detect the symlink path entry itself"
        );
    }

    #[test]
    fn test_config_path_from_parts_prefers_xdg_config_home() {
        let temp = tempfile::tempdir().expect("tempdir");
        let xdg_config_home = temp.path().join("xdg-config");
        let platform_config_dir = temp.path().join("platform-config");
        let home_dir = temp.path().join("home");

        assert_eq!(
            config_path_from_parts(
                Some(xdg_config_home.clone()),
                Some(platform_config_dir),
                Some(home_dir)
            )
            .expect("path from xdg config home"),
            xdg_config_home.join("cass").join("sources.toml")
        );
    }

    #[test]
    fn test_config_path_from_parts_prefers_existing_platform_path_before_dot_config() {
        let temp = tempfile::tempdir().expect("tempdir");
        let platform_config_dir = temp.path().join("platform-config");
        let platform_path = platform_config_dir.join("cass").join("sources.toml");
        let home_dir = temp.path().join("home");
        let dot_config_path = home_dir.join(".config").join("cass").join("sources.toml");
        std::fs::create_dir_all(platform_path.parent().expect("platform parent")).unwrap();
        std::fs::create_dir_all(dot_config_path.parent().expect("dot-config parent")).unwrap();
        std::fs::write(&platform_path, "").unwrap();
        std::fs::write(&dot_config_path, "").unwrap();

        assert_eq!(
            config_path_from_parts(None, Some(platform_config_dir), Some(home_dir))
                .expect("existing platform path"),
            platform_path
        );
    }

    #[test]
    fn test_config_path_from_parts_uses_existing_dot_config_before_new_platform_path() {
        let temp = tempfile::tempdir().expect("tempdir");
        let platform_config_dir = temp.path().join("platform-config");
        let home_dir = temp.path().join("home");
        let dot_config_path = home_dir.join(".config").join("cass").join("sources.toml");
        std::fs::create_dir_all(dot_config_path.parent().expect("dot-config parent")).unwrap();
        std::fs::write(&dot_config_path, "").unwrap();

        assert_eq!(
            config_path_from_parts(None, Some(platform_config_dir), Some(home_dir))
                .expect("existing dot-config path"),
            dot_config_path
        );
    }

    // PR6 T1 (任务书 #111): ExcludedContextPaths::load.

    #[test]
    fn excluded_context_paths_default_values_match_frozen_table() {
        // No candidate resolved (as if XDG/platform/home all miss) -> falls
        // straight to the built-in default embedded from
        // config/excluded_context_paths.toml.
        let paths =
            ExcludedContextPaths::load_from_candidate(None).expect("built-in default parses");

        assert_eq!(
            paths.memory_files,
            vec!["USER.md", "SOUL.md", "MEMORY.md", "IDENTITY.md", "TOOLS.md", "WORKSPACE.md"]
        );
        assert_eq!(
            paths.injection_only_files,
            vec!["CLAUDE.local.md", "claude-system.md"]
        );
        assert_eq!(paths.workspace_scoped_files, vec!["CLAUDE.md", "AGENTS.md"]);
        assert_eq!(
            paths.project_read_documents,
            vec![
                "exec", "status", "memory", "user", "soul", "identity", "tools", "workspace"
            ]
        );
        // Default::default() must agree (used when no load() call is made).
        assert_eq!(paths, ExcludedContextPaths::default());
    }

    #[test]
    fn excluded_context_paths_xdg_override_only_changes_specified_field() {
        let temp = tempfile::tempdir().expect("tempdir");
        let xdg_config_home = temp.path().join("xdg-config");

        // Exercise the SAME lookup function load() uses, not a hand-built
        // path, so the mutation described in the task book (deleting the
        // XDG branch) actually turns this test red.
        let candidate = excluded_context_paths_path(Some(xdg_config_home.clone()), None, None)
            .expect("xdg candidate resolved");
        std::fs::create_dir_all(candidate.parent().expect("candidate parent")).unwrap();
        std::fs::write(&candidate, "memory_files = [\"CUSTOM.md\"]\n").unwrap();

        let paths = ExcludedContextPaths::load_from_candidate(Some(candidate))
            .expect("partial override parses");

        assert_eq!(paths.memory_files, vec!["CUSTOM.md"]);
        // Everything not specified in the override file falls back to the
        // same frozen defaults as the built-in-default case.
        let defaults = ExcludedContextPaths::default();
        assert_eq!(paths.injection_only_files, defaults.injection_only_files);
        assert_eq!(paths.workspace_scoped_files, defaults.workspace_scoped_files);
        assert_eq!(paths.project_read_documents, defaults.project_read_documents);
    }

    #[test]
    fn excluded_context_paths_bad_file_reports_config_error() {
        let temp = tempfile::tempdir().expect("tempdir");

        let not_toml = temp.path().join("not-toml.toml");
        std::fs::write(&not_toml, "this is not valid toml [[[").unwrap();
        let err = ExcludedContextPaths::load_from_candidate(Some(not_toml))
            .expect_err("syntactically invalid TOML must error");
        assert!(
            matches!(err, ConfigError::Parse(_)),
            "expected ConfigError::Parse, got {err:?}"
        );

        // "缺数组" (任务书 #111): a field that must be an array given the
        // wrong shape -- not merely omitted (that falls back to default per
        // the override test above), but present with an incompatible type.
        let wrong_shape = temp.path().join("wrong-shape.toml");
        std::fs::write(&wrong_shape, "memory_files = \"not-an-array\"\n").unwrap();
        let err = ExcludedContextPaths::load_from_candidate(Some(wrong_shape))
            .expect_err("a scalar where an array is required must error");
        assert!(
            matches!(err, ConfigError::Parse(_)),
            "expected ConfigError::Parse, got {err:?}"
        );
    }

    /// R2-N10 (任务书 #119b): the override file EXISTS and is well-formed,
    /// but its parent directory is not traversable -- `Path::exists()`
    /// can't tell that apart from "genuinely missing" and pre-fix silently
    /// fell back to the built-in default rule list (a narrower operator
    /// override getting silently widened, same false-green shape as N8).
    /// `chmod 000` on a NON-root user; this environment runs as uid 1000
    /// (confirmed at write time), so the permission bit actually blocks
    /// traversal here -- if this ever runs as root, `metadata()` would
    /// still succeed and this test would need a different unreadable
    /// construction (task book's own documented caveat).
    #[test]
    #[cfg(unix)]
    fn excluded_context_paths_unreadable_parent_dir_reports_config_error() {
        // R3-N6 (任务书 #129): `chmod 000` blocks a non-root user, but root
        // bypasses directory permissions entirely, so `metadata()` still
        // succeeds and this test's premise does not hold. Skip there rather
        // than assert something that cannot be true in that environment.
        if running_as_root() {
            eprintln!("skipping: running as root, where directory permissions do not block traversal");
            return;
        }

        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().expect("tempdir");
        let locked_dir = temp.path().join("locked");
        std::fs::create_dir_all(&locked_dir).unwrap();
        let candidate = locked_dir.join("excluded_context_paths.toml");
        std::fs::write(&candidate, "memory_files = [\"CUSTOM.md\"]\n").unwrap();

        // Strip traverse (execute) permission from the parent dir so
        // stat-ing the file inside it fails with PermissionDenied, not
        // NotFound.
        std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let result = ExcludedContextPaths::load_from_candidate(Some(candidate));
        // Restore permissions unconditionally so the tempdir's own Drop
        // cleanup doesn't itself fail trying to remove a locked directory.
        std::fs::set_permissions(&locked_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let err = result.expect_err(
            "an unreadable parent directory must surface as a ConfigError, not a silent \
             fallback to the built-in default rule list",
        );
        assert!(
            matches!(err, ConfigError::Read(_)),
            "expected ConfigError::Read (io::Error passthrough, not NotFound-shaped default \
             fallback), got {err:?}"
        );
    }

    #[test]
    fn test_source_definition_local() {
        let source = SourceDefinition::local("test");
        assert_eq!(source.name, "test");
        assert_eq!(source.source_type, SourceKind::Local);
        assert!(!source.is_remote());
    }

    #[test]
    fn test_source_definition_ssh() {
        let source = SourceDefinition::ssh("laptop", "user@laptop.local");
        assert_eq!(source.name, "laptop");
        assert_eq!(source.source_type, SourceKind::Ssh);
        assert_eq!(source.host, Some("user@laptop.local".into()));
        assert!(source.is_remote());
    }

    #[test]
    fn test_source_validation_empty_name() {
        let source = SourceDefinition::default();
        assert!(source.validate().is_err());

        let source = SourceDefinition::local("   ");
        assert!(source.validate().is_err());
    }

    #[test]
    fn test_source_validation_rejects_padded_names() {
        let source = SourceDefinition::local(" laptop");
        assert!(source.validate().is_err());

        let source = SourceDefinition::local("laptop ");
        assert!(source.validate().is_err());
    }

    #[test]
    fn test_source_validation_dot_names() {
        let source = SourceDefinition::local(".");
        assert!(source.validate().is_err());

        let source = SourceDefinition::local("..");
        assert!(source.validate().is_err());
    }

    #[test]
    fn test_source_validation_reserved_local_name() {
        let source = SourceDefinition::ssh("local", "user@host");
        assert!(source.validate().is_err());

        let source = SourceDefinition::ssh("LOCAL", "user@host");
        assert!(source.validate().is_err());
    }

    #[test]
    fn test_normalize_generated_remote_source_name_disambiguates_local() {
        assert_eq!(normalize_generated_remote_source_name("local"), "local-ssh");
        assert_eq!(normalize_generated_remote_source_name("LOCAL"), "LOCAL-ssh");
        assert_eq!(
            normalize_generated_remote_source_name(" local "),
            "local-ssh"
        );
        assert_eq!(normalize_generated_remote_source_name("laptop"), "laptop");
        assert_eq!(normalize_generated_remote_source_name(" laptop "), "laptop");
    }

    #[test]
    fn test_source_validation_ssh_without_host() {
        let mut source = SourceDefinition::ssh("test", "host");
        source.host = None;
        assert!(source.validate().is_err());
    }

    #[test]
    fn test_source_validation_ssh_host_hardening() {
        let source = SourceDefinition::ssh("test", "user-name_1@host-name.example");
        assert!(source.validate().is_ok());

        let source = SourceDefinition::ssh("test", "ssh-config-alias");
        assert!(source.validate().is_ok());

        let source = SourceDefinition::ssh("test", "-oProxyCommand=evil");
        assert!(source.validate().is_err());

        let source = SourceDefinition::ssh("test", "user@host withspace");
        assert!(source.validate().is_err());

        for host in [
            " user@host",
            "user@host ",
            "\tuser@host",
            "user@host;touch /tmp/cass-owned",
            "user@host`hostname`",
            "user@host$(hostname)",
            "user@host/../../secret",
            "user@host:2222",
            "üser@host",
            "@host",
            "user@",
            "user@host@extra",
        ] {
            let source = SourceDefinition::ssh("test", host);
            assert!(
                source.validate().is_err(),
                "host should be rejected: {host:?}"
            );
        }
    }

    #[test]
    fn test_source_validation_rejects_invalid_paths() {
        for path in [
            "",
            "   ",
            " ~/.claude/projects",
            "~/.claude/projects ",
            "~/.claude\nprojects",
        ] {
            let mut source = SourceDefinition::ssh("test", "user@host");
            source.paths = vec![path.to_string()];
            assert!(
                source.validate().is_err(),
                "path should be rejected: {path:?}"
            );
        }

        let mut source = SourceDefinition::ssh("test", "user@host");
        source.paths = vec!["~/Library/Application Support/Cursor/User/globalStorage".to_string()];
        assert!(source.validate().is_ok());
    }

    #[test]
    fn test_load_from_preserves_invalid_paths_for_operation_level_reporting() {
        let temp = tempfile::tempdir().expect("tempdir");
        let config_path = temp.path().join("sources.toml");
        std::fs::write(
            &config_path,
            r#"
[[sources]]
name = "laptop"
type = "ssh"
host = "user@host"
origin_host = "laptop"
paths = [" ~/.claude/projects", "~/.codex/sessions"]
"#,
        )
        .expect("write config");

        let loaded = SourcesConfig::load_from(&config_path).expect("lenient load");
        assert_eq!(loaded.sources.len(), 1);
        assert_eq!(loaded.sources[0].paths[0], " ~/.claude/projects");
        assert_eq!(loaded.sources[0].paths[1], "~/.codex/sessions");
        assert!(
            loaded.validate().is_err(),
            "strict validation should still reject writing the malformed path"
        );
    }

    #[test]
    fn test_load_from_still_rejects_invalid_source_structure() {
        let temp = tempfile::tempdir().expect("tempdir");
        let config_path = temp.path().join("sources.toml");
        std::fs::write(
            &config_path,
            r#"
[[sources]]
name = "laptop"
type = "ssh"
host = "user@host withspace"
origin_host = "laptop"
paths = ["~/.claude/projects"]
"#,
        )
        .expect("write config");

        assert!(
            SourcesConfig::load_from(&config_path).is_err(),
            "lenient load is only for per-path validation, not unsafe host structure"
        );
    }

    #[test]
    fn test_source_validation_path_mapping_empty_from() {
        let mut source = SourceDefinition::local("test");
        source.path_mappings.push(PathMapping::new("", "/Users/me"));
        assert!(source.validate().is_err());

        source.path_mappings.clear();
        source
            .path_mappings
            .push(PathMapping::new("   ", "/Users/me"));
        assert!(source.validate().is_err());
    }

    #[test]
    fn test_source_validation_path_mapping_empty_to() {
        let mut source = SourceDefinition::local("test");
        source
            .path_mappings
            .push(PathMapping::new("/home/user", ""));
        assert!(source.validate().is_err());

        source.path_mappings.clear();
        source
            .path_mappings
            .push(PathMapping::new("/home/user", "   "));
        assert!(source.validate().is_err());
    }

    #[test]
    fn test_source_validation_path_mapping_empty_agent_names() {
        let mut source = SourceDefinition::local("test");
        source.path_mappings.push(PathMapping::with_agents(
            "/home/user",
            "/Users/me",
            vec!["claude-code".into(), "   ".into()],
        ));
        assert!(source.validate().is_err());
    }

    #[test]
    fn test_source_validation_path_mapping_empty_agents_list() {
        let mut source = SourceDefinition::local("test");
        source.path_mappings.push(PathMapping::with_agents(
            "/home/user",
            "/Users/me",
            Vec::new(),
        ));
        assert!(source.validate().is_err());
    }

    #[test]
    fn test_path_mapping_new() {
        let mapping = PathMapping::new("/home/user", "/Users/me");
        assert_eq!(mapping.from, "/home/user");
        assert_eq!(mapping.to, "/Users/me");
        assert!(mapping.agents.is_none());
    }

    #[test]
    fn test_path_mapping_with_agents() {
        let mapping = PathMapping::with_agents(
            "/home/user",
            "/Users/me",
            vec!["claude-code".into(), "cursor".into()],
        );
        assert_eq!(mapping.from, "/home/user");
        assert_eq!(mapping.to, "/Users/me");
        assert_eq!(
            mapping.agents,
            Some(vec!["claude-code".into(), "cursor".into()])
        );
    }

    #[test]
    fn test_path_mapping_apply() {
        let mapping = PathMapping::new("/home/user/projects", "/Users/me/projects");

        // Matching prefix
        assert_eq!(
            mapping.apply("/home/user/projects/myapp"),
            Some("/Users/me/projects/myapp".into())
        );

        // Non-matching prefix
        assert_eq!(mapping.apply("/opt/data"), None);

        // Partial match (not at start)
        assert_eq!(mapping.apply("/data/home/user/projects"), None);
    }

    #[test]
    fn test_path_mapping_applies_to_agent() {
        // This test pins the semantics of the *cass wrapper*
        // (`path_mapping_applies_to_agent`) rather than the upstream
        // `PathMapping::applies_to_agent` method. Cass intentionally uses a
        // permissive wrapper: when the caller doesn't specify an agent, even
        // mappings that are scoped to a specific agent still apply. Upstream
        // (`franken_agent_detection`) uses a stricter default (`(Some, None)
        // => false`) because its scan-time usage wants to skip
        // agent-specific mappings when the agent is unknown. Both semantics
        // are correct in their own context; cass's tests must exercise the
        // cass wrapper to avoid coupling to whichever default franken picks.

        // Mapping with no agent filter — applies in every case.
        let global = PathMapping::new("/home", "/Users");
        assert!(path_mapping_applies_to_agent(&global, None));
        assert!(path_mapping_applies_to_agent(&global, Some("claude-code")));
        assert!(path_mapping_applies_to_agent(&global, Some("any-agent")));

        // Mapping with agent filter.
        let filtered = PathMapping::with_agents("/home", "/Users", vec!["claude-code".into()]);
        // No agent specified → cass wrapper matches (permissive default).
        assert!(path_mapping_applies_to_agent(&filtered, None));
        // An explicitly empty allow-list is invalid config and should not match
        // defensively if one is constructed in code.
        let empty_filter = PathMapping::with_agents("/home", "/Users", Vec::new());
        assert!(!path_mapping_applies_to_agent(&empty_filter, None));
        // Agent matches the allow-list.
        assert!(path_mapping_applies_to_agent(
            &filtered,
            Some("claude-code")
        ));
        // Agent not in the allow-list.
        assert!(!path_mapping_applies_to_agent(&filtered, Some("cursor")));
        // Hyphen/underscore normalization: `claude_code` must match the
        // allow-list entry `claude-code` because cass normalizes agent slugs
        // before comparison.
        assert!(path_mapping_applies_to_agent(
            &filtered,
            Some("claude_code")
        ));
        assert!(path_mapping_applies_to_agent(&filtered, Some("claude")));

        let openclaw_filtered =
            PathMapping::with_agents("/home", "/Users", vec!["openclaw".into()]);
        assert!(path_mapping_applies_to_agent(
            &openclaw_filtered,
            Some("open-claw")
        ));
    }

    #[test]
    fn test_path_rewriting() {
        let mut source = SourceDefinition::local("test");
        source.path_mappings.push(PathMapping::new(
            "/home/user/projects",
            "/Users/me/projects",
        ));
        source
            .path_mappings
            .push(PathMapping::new("/home/user", "/Users/me"));

        // Longest prefix should match
        assert_eq!(
            source.rewrite_path("/home/user/projects/myapp"),
            "/Users/me/projects/myapp"
        );

        // Shorter prefix
        assert_eq!(source.rewrite_path("/home/user/other"), "/Users/me/other");

        // No match
        assert_eq!(source.rewrite_path("/opt/data"), "/opt/data");
    }

    #[test]
    fn test_path_rewriting_with_agent_filter() {
        let mut source = SourceDefinition::local("test");
        // Global mapping
        source
            .path_mappings
            .push(PathMapping::new("/home/user", "/Users/me"));
        // Agent-specific mapping
        source.path_mappings.push(PathMapping::with_agents(
            "/home/user/projects",
            "/Volumes/Work/projects",
            vec!["claude-code".into()],
        ));

        // Without agent filter, both mappings apply (longest match wins)
        assert_eq!(
            source.rewrite_path_for_agent("/home/user/projects/app", None),
            "/Volumes/Work/projects/app"
        );

        // With claude-code agent, use specific mapping
        assert_eq!(
            source.rewrite_path_for_agent("/home/user/projects/app", Some("claude-code")),
            "/Volumes/Work/projects/app"
        );
        assert_eq!(
            source.rewrite_path_for_agent("/home/user/projects/app", Some("claude")),
            "/Volumes/Work/projects/app"
        );

        // With cursor agent, falls back to global mapping
        assert_eq!(
            source.rewrite_path_for_agent("/home/user/projects/app", Some("cursor")),
            "/Users/me/projects/app"
        );

        // Non-matching path
        assert_eq!(
            source.rewrite_path_for_agent("/opt/data", Some("claude-code")),
            "/opt/data"
        );
    }

    #[test]
    fn test_config_duplicate_names() {
        let mut config = SourcesConfig::default();
        config.sources.push(SourceDefinition::local("test"));
        config.sources.push(SourceDefinition::local("test"));

        assert!(config.validate().is_err());
    }

    #[test]
    fn test_config_duplicate_names_case_insensitive() {
        let mut config = SourcesConfig::default();
        config
            .sources
            .push(SourceDefinition::ssh("Laptop", "user@laptop"));
        config
            .sources
            .push(SourceDefinition::ssh("laptop", "user@other-host"));

        assert!(config.validate().is_err());
    }

    #[test]
    fn test_source_name_keys_trim_and_ignore_case() {
        assert_eq!(source_name_key(" Laptop "), "laptop");
        assert!(source_names_equal(" Laptop ", "laptop"));
    }

    #[test]
    fn test_config_add_source() {
        let mut config = SourcesConfig::default();
        config.add_source(SourceDefinition::local("test")).unwrap();

        assert_eq!(config.sources.len(), 1);

        // Adding duplicate should fail
        assert!(config.add_source(SourceDefinition::local("test")).is_err());
    }

    #[test]
    fn test_config_add_source_case_insensitive_duplicate() {
        let mut config = SourcesConfig::default();
        config
            .add_source(SourceDefinition::ssh("Laptop", "user@laptop"))
            .unwrap();

        assert!(
            config
                .add_source(SourceDefinition::ssh("laptop", "user@other-host"))
                .is_err()
        );
    }

    #[test]
    fn test_config_remove_source() {
        let mut config = SourcesConfig::default();
        config.sources.push(SourceDefinition::local("test"));

        assert!(config.remove_source("test"));
        assert!(!config.remove_source("nonexistent"));
        assert!(config.sources.is_empty());
    }

    #[test]
    fn test_config_remove_source_case_insensitive() {
        let mut config = SourcesConfig::default();
        config
            .sources
            .push(SourceDefinition::ssh("Laptop", "user@laptop"));

        assert!(config.remove_source("laptop"));
        assert!(config.sources.is_empty());
    }

    #[test]
    fn test_find_source_case_insensitive() {
        let mut config = SourcesConfig::default();
        config
            .sources
            .push(SourceDefinition::ssh("Laptop", "user@laptop"));

        assert!(config.find_source("laptop").is_some());
        assert!(config.find_source("LAPTOP").is_some());
        assert!(config.find_source_mut("laptop").is_some());
    }

    #[test]
    fn test_config_serialization_roundtrip() {
        let mut config = SourcesConfig::default();
        config.sources.push(SourceDefinition {
            name: "laptop".into(),
            source_type: SourceKind::Ssh,
            host: Some("user@laptop.local".into()),
            paths: vec!["~/.claude/projects".into()],
            sync_schedule: SyncSchedule::Daily,
            path_mappings: vec![PathMapping::new("/home/user", "/Users/me")],
            platform: Some(Platform::Linux),
            full_scan: false,
            origin_host: "laptop".into(),
            readonly: false,
            mirror_dir: None,
        });

        let serialized = toml::to_string_pretty(&config).unwrap();
        let deserialized: SourcesConfig = toml::from_str(&serialized).unwrap();

        assert_eq!(deserialized.sources.len(), 1);
        assert_eq!(deserialized.sources[0].name, "laptop");
        assert_eq!(deserialized.sources[0].sync_schedule, SyncSchedule::Daily);
        assert_eq!(deserialized.sources[0].path_mappings.len(), 1);
        assert_eq!(deserialized.sources[0].path_mappings[0].from, "/home/user");
        assert_eq!(deserialized.sources[0].path_mappings[0].to, "/Users/me");
    }

    #[test]
    fn test_path_mapping_serialization_with_agents() {
        let mut config = SourcesConfig::default();
        config.sources.push(SourceDefinition {
            name: "remote".into(),
            source_type: SourceKind::Ssh,
            host: Some("user@server".into()),
            paths: vec![],
            sync_schedule: SyncSchedule::Manual,
            path_mappings: vec![
                PathMapping::new("/home/user", "/Users/me"),
                PathMapping::with_agents("/opt/work", "/Volumes/Work", vec!["claude-code".into()]),
            ],
            platform: None,
            full_scan: false,
            origin_host: "remote".into(),
            readonly: false,
            mirror_dir: None,
        });

        let serialized = toml::to_string_pretty(&config).unwrap();
        let deserialized: SourcesConfig = toml::from_str(&serialized).unwrap();

        assert_eq!(deserialized.sources[0].path_mappings.len(), 2);
        // First mapping has no agents filter
        assert!(deserialized.sources[0].path_mappings[0].agents.is_none());
        // Second mapping has agents filter
        assert_eq!(
            deserialized.sources[0].path_mappings[1].agents,
            Some(vec!["claude-code".into()])
        );
    }

    #[test]
    fn test_preset_paths() {
        let macos = get_preset_paths("macos-defaults").unwrap();
        assert!(!macos.is_empty());
        assert!(macos.iter().any(|p| p.contains(".claude")));
        // Antigravity (agy) history is synced from its own subtree, distinct
        // from the legacy Gemini CLI's ~/.gemini/tmp.
        assert!(macos.iter().any(|p| p.contains("antigravity-cli")));

        let linux = get_preset_paths("linux-defaults").unwrap();
        assert!(!linux.is_empty());
        assert!(linux.iter().any(|p| p.contains("antigravity-cli")));

        assert!(get_preset_paths("unknown").is_err());
    }

    #[test]
    fn test_sync_schedule_display() {
        assert_eq!(SyncSchedule::Manual.to_string(), SYNC_SCHEDULE_MANUAL);
        assert_eq!(SyncSchedule::Hourly.to_string(), SYNC_SCHEDULE_HOURLY);
        assert_eq!(SyncSchedule::Daily.to_string(), SYNC_SCHEDULE_DAILY);
    }

    #[test]
    fn test_discover_ssh_hosts() {
        // Just test that the function doesn't panic
        let hosts = super::discover_ssh_hosts();
        // Could be empty if no ~/.ssh/config exists
        for host in hosts {
            assert!(!host.name.is_empty());
        }
    }

    #[test]
    fn test_parse_ssh_config_splits_multiple_host_aliases() {
        let hosts = super::parse_ssh_config(
            r#"
Host alpha beta *.internal ?wild
  HostName 192.0.2.10
  User ubuntu
  Port 2222
  IdentityFile ~/.ssh/id_ed25519

Host gamma
  User deploy
"#,
        );

        assert_eq!(hosts.len(), 3);
        assert_eq!(hosts[0].name, "alpha");
        assert_eq!(hosts[1].name, "beta");
        assert_eq!(hosts[2].name, "gamma");
        for host in &hosts[..2] {
            assert_eq!(host.hostname.as_deref(), Some("192.0.2.10"));
            assert_eq!(host.user.as_deref(), Some("ubuntu"));
            assert_eq!(host.port, Some(2222));
            assert_eq!(host.identity_file.as_deref(), Some("~/.ssh/id_ed25519"));
        }
        assert_eq!(hosts[2].user.as_deref(), Some("deploy"));
    }

    #[test]
    fn test_parse_ssh_config_skips_negated_host_patterns() {
        let hosts = super::parse_ssh_config(
            r#"
Host * !bastion staging
  User ubuntu

Host production !legacy-prod
  User deploy
"#,
        );

        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].name, "staging");
        assert_eq!(hosts[0].user.as_deref(), Some("ubuntu"));
        assert_eq!(hosts[1].name, "production");
        assert_eq!(hosts[1].user.as_deref(), Some("deploy"));
    }

    #[test]
    fn test_parse_ssh_config() {
        let content = "
            Host example
                HostName example.com
                User testuser

            Host=another
                Port=2222
                IdentityFile = ~/.ssh/id_rsa
        ";
        let hosts = parse_ssh_config(content);
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].name, "example");
        assert_eq!(hosts[0].hostname.as_deref(), Some("example.com"));
        assert_eq!(hosts[0].user.as_deref(), Some("testuser"));

        assert_eq!(hosts[1].name, "another");
        assert_eq!(hosts[1].port, Some(2222));
        assert_eq!(hosts[1].identity_file.as_deref(), Some("~/.ssh/id_rsa"));
    }

    // ==========================================================================
    // Source Config Generator Tests
    // ==========================================================================

    use super::super::probe::{CassStatus, DetectedAgent, HostProbeResult, SystemInfo};

    fn make_test_probe(
        reachable: bool,
        agents: Vec<DetectedAgent>,
        sys_info: Option<SystemInfo>,
    ) -> HostProbeResult {
        HostProbeResult {
            host_name: "test-host".into(),
            reachable,
            connection_time_ms: 100,
            cass_status: CassStatus::NotFound,
            detected_agents: agents,
            system_info: sys_info,
            resources: None,
            error: if reachable {
                None
            } else {
                Some("connection refused".into())
            },
        }
    }

    fn make_test_agent(agent_type: &str, path: &str) -> DetectedAgent {
        DetectedAgent {
            agent_type: agent_type.into(),
            path: path.into(),
            estimated_sessions: Some(100),
            estimated_size_mb: Some(50),
        }
    }

    fn make_test_sys_info(os: &str, remote_home: &str) -> SystemInfo {
        SystemInfo {
            os: os.into(),
            arch: "x86_64".into(),
            distro: Some("Ubuntu 22.04".into()),
            has_cargo: true,
            has_cargo_binstall: true,
            has_curl: true,
            has_wget: true,
            remote_home: remote_home.into(),
            machine_id: None,
        }
    }

    #[test]
    fn test_source_config_generator_new() {
        let generator = SourceConfigGenerator::new();
        assert!(!generator.local_home.as_os_str().is_empty());
    }

    #[test]
    fn test_generate_source_basic() {
        let generator = SourceConfigGenerator::new();
        let probe = make_test_probe(
            true,
            vec![make_test_agent("claude", "~/.claude/projects")],
            Some(make_test_sys_info("linux", "/home/ubuntu")),
        );

        let source = generator.generate_source("my-server", &probe);

        assert_eq!(source.name, "my-server");
        assert_eq!(source.source_type, SourceKind::Ssh);
        assert_eq!(source.host, Some("my-server".into()));
        assert_eq!(source.sync_schedule, SyncSchedule::Manual);
        assert!(!source.paths.is_empty());
        assert!(source.paths.contains(&"~/.claude/projects".to_string()));
    }

    #[test]
    fn test_generate_source_disambiguates_reserved_local_name() {
        let generator = SourceConfigGenerator::new();
        let probe = make_test_probe(
            true,
            vec![make_test_agent("claude", "~/.claude/projects")],
            Some(make_test_sys_info("linux", "/home/ubuntu")),
        );

        let source = generator.generate_source("local", &probe);

        assert_eq!(source.name, "local-ssh");
        assert_eq!(source.host, Some("local".into()));
    }

    #[test]
    fn test_generate_source_deduplicates_paths() {
        let generator = SourceConfigGenerator::new();
        let probe = make_test_probe(
            true,
            vec![
                make_test_agent("claude", "~/.claude/projects"),
                make_test_agent("claude-2", "~/.claude/projects"), // Duplicate
            ],
            Some(make_test_sys_info("linux", "/home/user")),
        );

        let source = generator.generate_source("server", &probe);
        assert_eq!(source.paths.len(), 1);
    }

    #[test]
    fn test_generate_source_path_mappings() {
        let generator = SourceConfigGenerator::new();
        let probe = make_test_probe(
            true,
            vec![make_test_agent("claude", "~/.claude/projects")],
            Some(make_test_sys_info("linux", "/home/ubuntu")),
        );

        let source = generator.generate_source("server", &probe);
        assert!(!source.path_mappings.is_empty());
        assert!(
            source
                .path_mappings
                .iter()
                .any(|m| m.from.contains("/home/ubuntu"))
        );
    }

    #[test]
    fn test_generate_source_platform_detection() {
        let generator = SourceConfigGenerator::new();
        let probe = make_test_probe(
            true,
            vec![],
            Some(make_test_sys_info("linux", "/home/user")),
        );
        let source = generator.generate_source("server", &probe);
        assert_eq!(source.platform, Some(Platform::Linux));
    }

    #[test]
    fn test_generate_preview_basic() {
        let generator = SourceConfigGenerator::new();
        let probe = make_test_probe(
            true,
            vec![make_test_agent("claude", "~/.claude/projects")],
            Some(make_test_sys_info("linux", "/home/user")),
        );

        let probes: Vec<(&str, &HostProbeResult)> = vec![("server1", &probe)];
        let preview = generator.generate_preview(&probes, &HashSet::new());

        assert_eq!(preview.sources_to_add.len(), 1);
        assert!(preview.sources_skipped.is_empty());
        assert!(preview.has_changes());
    }

    #[test]
    fn test_generate_preview_skips_already_configured() {
        let generator = SourceConfigGenerator::new();
        let probe = make_test_probe(
            true,
            vec![make_test_agent("claude", "~/.claude/projects")],
            Some(make_test_sys_info("linux", "/home/user")),
        );

        let probes: Vec<(&str, &HostProbeResult)> = vec![("server1", &probe)];
        let mut configured = HashSet::new();
        configured.insert("server1".to_string());

        let preview = generator.generate_preview(&probes, &configured);
        assert!(preview.sources_to_add.is_empty());
        assert_eq!(preview.sources_skipped.len(), 1);
    }

    #[test]
    fn test_generate_preview_skips_already_configured_case_insensitive() {
        let generator = SourceConfigGenerator::new();
        let probe = make_test_probe(
            true,
            vec![make_test_agent("claude", "~/.claude/projects")],
            Some(make_test_sys_info("linux", "/home/user")),
        );

        let probes: Vec<(&str, &HostProbeResult)> = vec![("Laptop", &probe)];
        let mut configured = HashSet::new();
        configured.insert(source_name_key("laptop"));

        let preview = generator.generate_preview(&probes, &configured);
        assert!(preview.sources_to_add.is_empty());
        assert_eq!(preview.sources_skipped.len(), 1);
    }

    #[test]
    fn test_generate_preview_skips_already_configured_case_insensitively_with_raw_names() {
        let generator = SourceConfigGenerator::new();
        let probe = make_test_probe(
            true,
            vec![make_test_agent("claude", "~/.claude/projects")],
            Some(make_test_sys_info("linux", "/home/user")),
        );

        let probes: Vec<(&str, &HostProbeResult)> = vec![("laptop", &probe)];
        let mut configured = HashSet::new();
        configured.insert("Laptop".to_string());

        let preview = generator.generate_preview(&probes, &configured);

        assert!(preview.sources_to_add.is_empty());
        assert_eq!(preview.sources_skipped.len(), 1);
        assert!(matches!(
            preview.sources_skipped[0].1,
            SkipReason::AlreadyConfigured
        ));
    }

    #[test]
    fn test_generate_preview_preserves_already_configured_skip_for_invalid_probe_data() {
        let generator = SourceConfigGenerator::new();
        let probe = make_test_probe(
            true,
            vec![make_test_agent("claude", "bad\npath")],
            Some(make_test_sys_info("linux", "/home/user")),
        );

        let probes: Vec<(&str, &HostProbeResult)> = vec![("server1", &probe)];
        let mut configured = HashSet::new();
        configured.insert("server1".to_string());

        let preview = generator.generate_preview(&probes, &configured);

        assert!(preview.sources_to_add.is_empty());
        assert_eq!(preview.sources_skipped.len(), 1);
        assert_eq!(preview.sources_skipped[0].0, "server1");
        assert!(matches!(
            preview.sources_skipped[0].1,
            SkipReason::AlreadyConfigured
        ));
    }

    #[test]
    fn test_generate_preview_skips_conflicting_generated_names_case_insensitive() {
        let generator = SourceConfigGenerator::new();
        let probe = make_test_probe(
            true,
            vec![make_test_agent("claude", "~/.claude/projects")],
            Some(make_test_sys_info("linux", "/home/user")),
        );

        let probes: Vec<(&str, &HostProbeResult)> = vec![("Laptop", &probe), ("laptop", &probe)];
        let preview = generator.generate_preview(&probes, &HashSet::new());

        assert_eq!(preview.sources_to_add.len(), 1);
        assert_eq!(preview.sources_to_add[0].name, "Laptop");
        assert_eq!(preview.sources_skipped.len(), 1);
        assert_eq!(preview.sources_skipped[0].0, "laptop");
        assert!(matches!(
            &preview.sources_skipped[0].1,
            SkipReason::GeneratedNameConflict(name) if name == "laptop"
        ));
    }

    #[test]
    fn test_generate_preview_invalid_source_does_not_shadow_later_valid_duplicate() {
        let generator = SourceConfigGenerator::new();
        let invalid_probe = make_test_probe(
            true,
            vec![make_test_agent("claude", "bad\npath")],
            Some(make_test_sys_info("linux", "/home/user")),
        );
        let valid_probe = make_test_probe(
            true,
            vec![make_test_agent("claude", "~/.claude/projects")],
            Some(make_test_sys_info("linux", "/home/user")),
        );

        let probes: Vec<(&str, &HostProbeResult)> =
            vec![("Laptop", &invalid_probe), ("laptop", &valid_probe)];
        let preview = generator.generate_preview(&probes, &HashSet::new());

        assert_eq!(preview.sources_to_add.len(), 1);
        assert_eq!(preview.sources_to_add[0].name, "laptop");
        assert_eq!(preview.sources_skipped.len(), 1);
        assert_eq!(preview.sources_skipped[0].0, "Laptop");
        assert!(matches!(
            &preview.sources_skipped[0].1,
            SkipReason::InvalidSourceDefinition(message)
                if message.contains("paths[0] cannot contain control characters")
        ));
    }

    #[test]
    fn test_generate_preview_skips_invalid_generated_sources_before_merge() {
        let generator = SourceConfigGenerator::new();
        let invalid_host_probe = make_test_probe(
            true,
            vec![make_test_agent("claude", "~/.claude/projects")],
            Some(make_test_sys_info("linux", "/home/user")),
        );
        let invalid_path_probe = make_test_probe(
            true,
            vec![make_test_agent("claude", "bad\npath")],
            Some(make_test_sys_info("linux", "/home/user")),
        );
        let valid_probe = make_test_probe(
            true,
            vec![make_test_agent("claude", "~/.claude/projects")],
            Some(make_test_sys_info("linux", "/home/user")),
        );

        let probes: Vec<(&str, &HostProbeResult)> = vec![
            ("bad host", &invalid_host_probe),
            ("path-host", &invalid_path_probe),
            ("server1", &valid_probe),
        ];
        let preview = generator.generate_preview(&probes, &HashSet::new());

        assert_eq!(preview.sources_to_add.len(), 1);
        assert_eq!(preview.sources_to_add[0].name, "server1");
        assert_eq!(preview.sources_skipped.len(), 2);
        assert_eq!(preview.sources_skipped[0].0, "bad host");
        assert!(matches!(
            &preview.sources_skipped[0].1,
            SkipReason::InvalidSourceDefinition(message)
                if message.contains("SSH host cannot contain whitespace")
        ));
        assert_eq!(preview.sources_skipped[1].0, "path-host");
        assert!(matches!(
            &preview.sources_skipped[1].1,
            SkipReason::InvalidSourceDefinition(message)
                if message.contains("paths[0] cannot contain control characters")
        ));

        let mut config = SourcesConfig::default();
        let (added, skipped) = config.merge_preview(&preview).unwrap();
        assert_eq!(added, 1);
        assert!(skipped.is_empty());
        assert_eq!(config.sources.len(), 1);
        assert_eq!(config.sources[0].name, "server1");
    }

    #[test]
    fn test_merge_source() {
        let mut config = SourcesConfig::default();
        let source = SourceDefinition::ssh("new-server", "user@server");

        let result = config.merge_source(source).unwrap();
        assert!(matches!(result, MergeResult::Added(_)));
        assert_eq!(config.sources.len(), 1);
    }

    #[test]
    fn test_merge_source_already_exists() {
        let mut config = SourcesConfig::default();
        config.sources.push(SourceDefinition::ssh("server", "host"));

        let source = SourceDefinition::ssh("server", "other-host");
        let result = config.merge_source(source).unwrap();
        assert!(matches!(result, MergeResult::AlreadyExists(_)));
        assert_eq!(config.sources.len(), 1);
    }

    #[test]
    fn test_merge_source_already_exists_case_insensitive() {
        let mut config = SourcesConfig::default();
        config.sources.push(SourceDefinition::ssh("Server", "host"));

        let source = SourceDefinition::ssh("server", "other-host");
        let result = config.merge_source(source).unwrap();
        assert!(matches!(result, MergeResult::AlreadyExists(_)));
        assert_eq!(config.sources.len(), 1);
    }

    #[test]
    fn test_configured_names() {
        let mut config = SourcesConfig::default();
        config.sources.push(SourceDefinition::ssh("server1", "h1"));
        config.sources.push(SourceDefinition::ssh("server2", "h2"));

        let names = config.configured_names();
        assert_eq!(names.len(), 2);
        assert!(names.contains("server1"));
        assert!(names.contains("server2"));
    }

    #[test]
    fn test_exclude_and_include_agents_normalize_and_dedup() {
        let mut config = SourcesConfig::default();

        assert!(config.exclude_agent_from_indexing(" OpenClaw ").unwrap());
        assert!(!config.exclude_agent_from_indexing("open-claw").unwrap());
        assert!(config.is_agent_disabled("openclaw"));
        assert_eq!(config.configured_disabled_agents(), vec!["openclaw"]);

        assert!(config.include_agent_in_indexing("open_claw").unwrap());
        assert!(!config.is_agent_disabled("openclaw"));
        assert!(config.configured_disabled_agents().is_empty());
    }

    #[test]
    fn test_exclude_agent_aliases_collapse_to_internal_connector_slug() {
        let mut config = SourcesConfig::default();

        assert!(config.exclude_agent_from_indexing("claude-code").unwrap());
        assert!(config.is_agent_disabled("claude"));
        assert!(config.is_agent_disabled("claude_code"));
        assert_eq!(config.configured_disabled_agents(), vec!["claude"]);
    }

    #[test]
    fn test_validate_rejects_empty_disabled_agent_entry() {
        let mut config = SourcesConfig::default();
        config.disabled_agents.push("   ".into());
        let err = config
            .validate()
            .expect_err("disabled_agents entry should fail");
        assert!(matches!(err, ConfigError::Validation(_)));
    }

    #[test]
    fn test_sources_config_roundtrip_preserves_disabled_agents() {
        let mut config = SourcesConfig::default();
        config.exclude_agent_from_indexing("openclaw").unwrap();
        config.exclude_agent_from_indexing("claude-code").unwrap();

        let serialized = toml::to_string_pretty(&config).unwrap();
        let deserialized: SourcesConfig = toml::from_str(&serialized).unwrap();

        assert_eq!(
            deserialized.configured_disabled_agents(),
            vec!["claude", "openclaw"]
        );
    }

    #[test]
    fn test_configured_name_keys_normalize_case() {
        let mut config = SourcesConfig::default();
        config.sources.push(SourceDefinition::ssh("Server1", "h1"));
        config.sources.push(SourceDefinition::ssh("server2", "h2"));

        let names = config.configured_name_keys();
        assert_eq!(names.len(), 2);
        assert!(names.contains("server1"));
        assert!(names.contains("server2"));
    }

    #[test]
    fn test_save_to_rejects_invalid_config() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("sources.toml");

        let mut config = SourcesConfig::default();
        config
            .sources
            .push(SourceDefinition::ssh("local", "user@host"));

        let err = config
            .save_to(&path)
            .expect_err("save_to should reject invalid config");
        assert!(matches!(err, ConfigError::Validation(_)));
        assert!(!path.exists(), "invalid config should not be written");
    }

    #[test]
    fn test_empty_remote_home_no_mappings() {
        let generator = SourceConfigGenerator::new();
        let mut sys_info = make_test_sys_info("linux", "");
        sys_info.remote_home = "".into();

        let probe = make_test_probe(
            true,
            vec![make_test_agent("claude", "~/.claude/projects")],
            Some(sys_info),
        );

        let source = generator.generate_source("server", &probe);
        assert!(source.path_mappings.is_empty());
    }

    #[test]
    fn test_trailing_slash_remote_home_normalized() {
        let generator = SourceConfigGenerator::new();
        // Remote home with trailing slash should be normalized
        let mut sys_info = make_test_sys_info("linux", "/home/user/");
        sys_info.remote_home = "/home/user/".into(); // Explicitly set with trailing slash

        let probe = make_test_probe(
            true,
            vec![make_test_agent("claude", "~/.claude/projects")],
            Some(sys_info),
        );

        let source = generator.generate_source("server", &probe);

        // Should have mappings without double slashes
        assert!(!source.path_mappings.is_empty());
        // The projects mapping should NOT have double slashes
        let projects_mapping = source
            .path_mappings
            .iter()
            .find(|m| m.from.contains("projects"));
        assert!(projects_mapping.is_some());
        // Check no double slashes
        assert!(
            !projects_mapping.unwrap().from.contains("//"),
            "Path mapping should not contain double slashes: {}",
            projects_mapping.unwrap().from
        );
    }
}

#[cfg(test)]
mod source_fidelity_tests {
    //! P0/C5 (2026-10-15 execution contract v2): the strict tier walk that
    //! freezes the live rule file.
    //!
    //! Every case drives [`ExcludedContextPaths::load_for_source_fidelity_from_parts`],
    //! the very selection core the discovering entry calls, with synthetic
    //! tiers -- so the tier decision is exercised without a process-wide
    //! environment variable, and a locked tier cannot be mistaken for an
    //! absent one.

    use super::*;

    /// R3-N6 (任务书 #129): `id -u` == 0. Root bypasses directory permission
    /// bits, so a test whose premise is "the bit blocks the caller" has to be
    /// skipped there rather than assert something that cannot be true.
    #[cfg(unix)]
    fn running_as_root() -> bool {
        std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|output| String::from_utf8(output.stdout).ok())
            .map(|uid| uid.trim() == "0")
            .unwrap_or(false)
    }

    /// Refuse to pass without the premise this module's counterexamples rest
    /// on. A case that quietly returned success at root would report a
    /// capability bit as working when it was never exercised.
    #[cfg(unix)]
    fn assert_permission_bits_block() {
        assert!(
            !running_as_root(),
            "this counterexample needs a directory permission bit to block the caller, and \
             root bypasses those bits"
        );
    }

    /// The refusal really is the permission error, not a default fallback
    /// wearing a different shape.
    #[cfg(unix)]
    fn assert_permission_denied(err: ConfigError, what: &str) {
        match err {
            ConfigError::Read(io) => assert_eq!(
                io.kind(),
                std::io::ErrorKind::PermissionDenied,
                "{what}: expected the underlying PermissionDenied, got {}",
                io.kind()
            ),
            other => panic!("{what}: expected ConfigError::Read, got {other:?}"),
        }
    }

    fn write_rules(path: &Path, contents: &str) {
        std::fs::create_dir_all(path.parent().expect("rule file parent")).expect("mkdir rule file");
        std::fs::write(path, contents).expect("write rule file");
    }

    fn platform_tier_file(root: &Path) -> PathBuf {
        root.join("cass").join(EXCLUDED_CONTEXT_PATHS_FILENAME)
    }

    fn home_tier_file(root: &Path) -> PathBuf {
        root.join(".config")
            .join("cass")
            .join(EXCLUDED_CONTEXT_PATHS_FILENAME)
    }

    fn xdg_tier_file(root: &Path) -> PathBuf {
        root.join("cass").join(EXCLUDED_CONTEXT_PATHS_FILENAME)
    }

    #[test]
    fn high_tier_permission_denied_does_not_fall_back() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            assert_permission_bits_block();

            let temp = tempfile::tempdir().expect("tempdir");
            let platform_root = temp.path().join("platform");
            let home_root = temp.path().join("home");
            let high = platform_tier_file(&platform_root);
            let low = home_tier_file(&home_root);
            write_rules(&high, "memory_files = [\"HIGH.md\"]\n");
            write_rules(&low, "memory_files = [\"LOW.md\"]\n");

            // The high tier's file really is there; only its directory is not
            // traversable, which `Path::exists()` cannot tell from "missing".
            std::fs::set_permissions(&platform_root, std::fs::Permissions::from_mode(0o000))
                .expect("lock the high tier");
            let result = ExcludedContextPaths::load_for_source_fidelity_from_parts(
                None,
                Some(platform_root.clone()),
                Some(home_root.clone()),
            );
            std::fs::set_permissions(&platform_root, std::fs::Permissions::from_mode(0o700))
                .expect("unlock the high tier");

            let err = result.expect_err(
                "an unreadable high tier must refuse, not fall through to the readable low tier",
            );
            assert_permission_denied(err, "an unreadable high tier");
            // The low tier was never the reason: it is intact and unused.
            assert_eq!(
                std::fs::read_to_string(&low).expect("read the low tier"),
                "memory_files = [\"LOW.md\"]\n"
            );

            // Control: with the lock lifted the same tiers resolve the high
            // one, so the refusal above is about the permission, not about a
            // fixture that never had a high tier.
            let loaded = ExcludedContextPaths::load_for_source_fidelity_from_parts(
                None,
                Some(platform_root.clone()),
                Some(home_root),
            )
            .expect("the readable high tier resolves");
            assert_eq!(loaded.memory_files, vec!["HIGH.md"]);
        }
        #[cfg(not(unix))]
        {
            eprintln!("skipping: this platform has no blocking directory permission bit");
        }
    }

    #[test]
    fn not_found_can_fall_back() {
        let temp = tempfile::tempdir().expect("tempdir");
        let platform_root = temp.path().join("platform");
        let home_root = temp.path().join("home");
        std::fs::create_dir_all(&platform_root).expect("mkdir the high tier");
        write_rules(&home_tier_file(&home_root), "memory_files = [\"LOW.md\"]\n");

        // The high tier is genuinely absent, so the walk continues.
        let loaded = ExcludedContextPaths::load_for_source_fidelity_from_parts(
            None,
            Some(platform_root.clone()),
            Some(home_root.clone()),
        )
        .expect("a missing high tier continues to the low one");
        let defaults = ExcludedContextPaths::default();
        assert_eq!(loaded.memory_files, vec!["LOW.md"]);
        // Fields the low tier does not mention keep their built-in default.
        assert_eq!(loaded.injection_only_files, defaults.injection_only_files);
        assert_eq!(loaded.workspace_scoped_files, defaults.workspace_scoped_files);
        assert_eq!(loaded.project_read_documents, defaults.project_read_documents);

        // No tier present at all: the built-in default is the real bottom tier.
        let empty = temp.path().join("empty");
        std::fs::create_dir_all(&empty).expect("mkdir the empty tier");
        let loaded = ExcludedContextPaths::load_for_source_fidelity_from_parts(
            None,
            Some(empty.clone()),
            Some(empty.join("home")),
        )
        .expect("no tier present falls back to the built-in default");
        assert_eq!(loaded, defaults);
    }

    #[test]
    fn explicit_xdg_is_unique_candidate() {
        let temp = tempfile::tempdir().expect("tempdir");
        let xdg_root = temp.path().join("xdg");
        let platform_root = temp.path().join("platform");
        let home_root = temp.path().join("home");
        write_rules(&xdg_tier_file(&xdg_root), "memory_files = [\"XDG.md\"]\n");
        write_rules(
            &platform_tier_file(&platform_root),
            "memory_files = [\"HIGH.md\"]\n",
        );
        write_rules(&home_tier_file(&home_root), "memory_files = [\"LOW.md\"]\n");

        let loaded = ExcludedContextPaths::load_for_source_fidelity_from_parts(
            Some(xdg_root.clone()),
            Some(platform_root.clone()),
            Some(home_root.clone()),
        )
        .expect("the explicit candidate resolves");
        assert_eq!(
            loaded.memory_files,
            vec!["XDG.md"],
            "an explicit XDG_CONFIG_HOME is the only candidate"
        );

        // A missing explicit candidate is the built-in default -- never the
        // platform or home tier that is sitting right there.
        let missing = temp.path().join("empty-xdg");
        std::fs::create_dir_all(&missing).expect("mkdir the empty xdg tier");
        let loaded = ExcludedContextPaths::load_for_source_fidelity_from_parts(
            Some(missing.clone()),
            Some(platform_root.clone()),
            Some(home_root.clone()),
        )
        .expect("a missing explicit candidate uses the built-in default");
        assert_eq!(
            loaded,
            ExcludedContextPaths::default(),
            "a missing explicit candidate must not fall through to another tier"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            assert_permission_bits_block();

            // ... and an unreadable explicit candidate is an error, not a
            // silent default.
            std::fs::set_permissions(&xdg_root, std::fs::Permissions::from_mode(0o000))
                .expect("lock the explicit tier");
            let result = ExcludedContextPaths::load_for_source_fidelity_from_parts(
                Some(xdg_root.clone()),
                Some(platform_root),
                Some(home_root),
            );
            // The result is taken before the directory is restored, so the
            // assertion below reads what the call really produced.
            std::fs::set_permissions(&xdg_root, std::fs::Permissions::from_mode(0o700))
                .expect("unlock the explicit tier");
            let err = result.expect_err("an unreadable explicit candidate must refuse");
            assert_permission_denied(err, "an unreadable explicit candidate");
        }
    }

    #[test]
    fn malformed_or_wrong_type_rejected() {
        let temp = tempfile::tempdir().expect("tempdir");
        let xdg_root = temp.path().join("xdg");
        let xdg_file = xdg_tier_file(&xdg_root);

        write_rules(&xdg_file, "this is not valid toml [[[\n");
        let err = ExcludedContextPaths::load_for_source_fidelity_from_parts(
            Some(xdg_root.clone()),
            None,
            None,
        )
        .expect_err("invalid TOML in the discovered tier must refuse");
        assert!(
            matches!(err, ConfigError::Parse(_)),
            "expected ConfigError::Parse, got {err:?}"
        );

        write_rules(&xdg_file, "memory_files = \"not-an-array\"\n");
        let err = ExcludedContextPaths::load_for_source_fidelity_from_parts(
            Some(xdg_root.clone()),
            None,
            None,
        )
        .expect_err("a scalar where an array is required must refuse");
        assert!(
            matches!(err, ConfigError::Parse(_)),
            "expected ConfigError::Parse, got {err:?}"
        );

        // A missing *key* is still that field's default, which is not a failure.
        write_rules(&xdg_file, "injection_only_files = [\"CUSTOM.local.md\"]\n");
        let loaded = ExcludedContextPaths::load_for_source_fidelity_from_parts(
            Some(xdg_root.clone()),
            None,
            None,
        )
        .expect("a partial override still parses");
        assert_eq!(loaded.injection_only_files, vec!["CUSTOM.local.md"]);
        assert_eq!(
            loaded.memory_files,
            ExcludedContextPaths::default().memory_files
        );
    }

    #[test]
    fn session_allowlist_matches_all_four_connector_external_id_shapes() {
        let dir = tempfile::tempdir().unwrap();
        let allowlist_path = dir.path().join("enrolled-sessions.jsonl");
        std::fs::write(
            &allowlist_path,
            concat!(
                "# comment line
",
                "
",
                r#"{"agent":"antigravity","session_id":"11111111-1111-4111-8111-111111111111","enrolled_at":"2026-12-16T00:00:00Z"}"#, "
",
                r#"{"agent":"pi_agent","session_id":"22222222-2222-4222-8222-222222222222"}"#, "
",
                r#"{"agent":"claude-code","session_id":"33333333-3333-4333-8333-333333333333"}"#, "
",
                r#"{"agent":"codex","session_id":"44444444-4444-4444-8444-444444444444"}"#, "
",
                r#"{"agent":"claude_code","session_id":"custom-exact","external_id":"-home-alice-app/custom-exact.jsonl"}"#, "
",
            ),
        )
        .unwrap();

        let allowlist = SessionAllowlist::load_from_path(&allowlist_path).unwrap();
        assert_eq!(allowlist.entry_count(), 5);

        // Antigravity bare UUID
        assert!(allowlist.allows("antigravity", Some("11111111-1111-4111-8111-111111111111")));
        assert!(!allowlist.allows("antigravity", Some("11111111-1111-4111-8111-999999999999")));

        // Pi agent bare UUID and timestamped filename stem
        assert!(allowlist.allows("pi_agent", Some("22222222-2222-4222-8222-222222222222")));
        assert!(allowlist.allows("pi_agent", Some("2026-12-16T02-07-31-532Z_22222222-2222-4222-8222-222222222222")));
        assert!(!allowlist.allows("pi_agent", Some("22222222-2222-4222-8222-999999999999")));

        // Claude Code <project-dir>/<uuid>.jsonl and exact external_id
        assert!(allowlist.allows("claude_code", Some("-home-alice-work/33333333-3333-4333-8333-333333333333.jsonl")));
        assert!(allowlist.allows("claude_code", Some("-home-alice-app/custom-exact.jsonl")));
        assert!(!allowlist.allows("claude_code", Some("-home-alice-app/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.jsonl")));

        // Codex YYYY/MM/DD/rollout-...-<uuid>
        assert!(allowlist.allows("codex", Some("2026/12/14/rollout-2026-12-14T19-07-43-44444444-4444-4444-8444-444444444444")));
        assert!(!allowlist.allows("codex", Some("2026/12/14/rollout-2026-12-14T19-07-43-44444444-4444-4444-8444-999999999999")));

        // Cross-agent isolation and missing external_id
        assert!(!allowlist.allows("codex", Some("11111111-1111-4111-8111-111111111111")));
        assert!(!allowlist.allows("antigravity", None));
        assert!(!allowlist.allows("antigravity", Some("")));
    }

    #[test]
    fn sources_config_fails_closed_on_missing_or_malformed_session_allowlist_file() {
        let dir = tempfile::tempdir().unwrap();
        let missing_path = dir.path().join("does-not-exist.jsonl");
        let cfg_missing = dir.path().join("sources-missing.toml");
        std::fs::write(
            &cfg_missing,
            format!("session_allowlist_file = {:?}
", missing_path.to_string_lossy()),
        )
        .unwrap();
        let err = SourcesConfig::load_from(&cfg_missing).unwrap_err();
        assert!(matches!(err, ConfigError::SessionAllowlist(_)), "unexpected error: {err}");

        let bad_jsonl = dir.path().join("bad.jsonl");
        std::fs::write(&bad_jsonl, concat!(r#"{"agent":"codex","session_id":"ok"}"#, "\n", "not-valid-json\n")).unwrap();
        let cfg_bad = dir.path().join("sources-bad.toml");
        std::fs::write(
            &cfg_bad,
            format!("session_allowlist_file = {:?}
", bad_jsonl.to_string_lossy()),
        )
        .unwrap();
        let err = SourcesConfig::load_from(&cfg_bad).unwrap_err();
        assert!(matches!(err, ConfigError::SessionAllowlist(_)), "unexpected error: {err}");

        let missing_field = dir.path().join("missing-field.jsonl");
        std::fs::write(&missing_field, concat!(r#"{"agent":"codex","session_id":"   "}"#, "\n")).unwrap();
        let err = SessionAllowlist::load_from_path(&missing_field).unwrap_err();
        assert!(matches!(err, ConfigError::SessionAllowlist(_)), "unexpected error: {err}");
    }
}
