//! Scoped secret reader and writer implementations (Decision D-06).
//!
//! Enforces strict per-scope allowlists across `file://`, `env://`, and `systemd-cred://`
//! secret references, Unix `0600` (or stricter) permissions on `file://` secrets, symlink
//! containment inside allowed directories, and `ZeroizeOnDrop` / redacted `SecretBytes`.
//! Raw secret bytes are never logged or persisted in SQLite.

use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use ossyra_domain::{SecretBytes, SecretError, SecretReader, SecretRef, SecretScope, SecretWriter};
use zeroize::Zeroizing;

/// Per-scope allowlist policy enforced on every secret read and write.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScopePolicy {
    pub allowed_dirs: Vec<PathBuf>,
    pub allowed_env_prefixes: Vec<String>,
    pub allowed_env_vars: BTreeSet<String>,
    pub allowed_systemd_cred_prefixes: Vec<String>,
    pub allowed_systemd_creds: BTreeSet<String>,
}

impl ScopePolicy {
    fn allows_env_var(&self, var: &str) -> bool {
        self.allowed_env_vars.contains(var)
            || self
                .allowed_env_prefixes
                .iter()
                .any(|prefix| !prefix.is_empty() && var.starts_with(prefix))
    }

    fn allows_systemd_cred(&self, name: &str) -> bool {
        self.allowed_systemd_creds.contains(name)
            || self
                .allowed_systemd_cred_prefixes
                .iter()
                .any(|prefix| !prefix.is_empty() && name.starts_with(prefix))
    }

    fn contains_canonical_path(&self, canonical_target: &Path) -> bool {
        self.allowed_dirs.iter().any(|allowed_dir| {
            fs::canonicalize(allowed_dir)
                .map(|canonical_dir| canonical_target.starts_with(&canonical_dir))
                .unwrap_or(false)
        })
    }
}

/// Configuration for scoped secret resolution across `file://`, `env://`, and `systemd-cred://`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SecretStoreConfig {
    pub scopes: HashMap<SecretScope, ScopePolicy>,
    /// Optional explicit override for `$CREDENTIALS_DIRECTORY` (defaults to env var when `None`).
    pub credentials_directory: Option<PathBuf>,
}

impl SecretStoreConfig {
    fn policy_for(&self, scope: SecretScope) -> Result<&ScopePolicy, SecretError> {
        self.scopes
            .get(&scope)
            .ok_or(SecretError::ScopeDenied { scope })
    }

    fn resolved_credentials_dir(&self) -> Option<PathBuf> {
        if let Some(dir) = &self.credentials_directory {
            return Some(dir.clone());
        }
        std::env::var_os("CREDENTIALS_DIRECTORY")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
}

/// Scoped implementation of [`SecretReader`] bound to a single [`SecretScope`].
#[derive(Clone, Debug)]
pub struct ScopedSecretReader {
    scope: SecretScope,
    config: SecretStoreConfig,
}

impl ScopedSecretReader {
    /// Constructs a reader strictly bound to `scope`.
    #[must_use]
    pub fn new(scope: SecretScope, config: SecretStoreConfig) -> Self {
        Self { scope, config }
    }

    /// Resolves a secret by preferring `systemd-cred://<systemd_cred_name>` when
    /// `$CREDENTIALS_DIRECTORY` (or configured `credentials_directory`) is present,
    /// falling back to `fallback_ref` otherwise.
    pub fn resolve_preferring_systemd(
        &self,
        systemd_cred_name: &str,
        fallback_ref: &SecretRef,
    ) -> Result<SecretBytes, SecretError> {
        if self.config.resolved_credentials_dir().is_some() {
            let cred_ref = SecretRef::parse(&format!("systemd-cred://{systemd_cred_name}"))?;
            return self.read_secret(&cred_ref);
        }
        self.read_secret(fallback_ref)
    }

    fn read_file_secret(&self, raw_path: &str) -> Result<SecretBytes, SecretError> {
        let policy = self.config.policy_for(self.scope)?;
        let path = validate_file_path_syntax(raw_path)?;

        let canonical_target = fs::canonicalize(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SecretError::NotFound(raw_path.to_owned())
            } else {
                SecretError::Backend(format!("failed to resolve secret path: {e}"))
            }
        })?;

        if !policy.contains_canonical_path(&canonical_target) {
            return Err(SecretError::ScopeDenied { scope: self.scope });
        }

        let mut file = File::open(&canonical_target).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SecretError::NotFound(raw_path.to_owned())
            } else {
                SecretError::Backend(format!("failed to open secret file: {e}"))
            }
        })?;

        let metadata = file
            .metadata()
            .map_err(|e| SecretError::Backend(format!("failed to stat secret file: {e}")))?;
        if !metadata.is_file() {
            return Err(SecretError::Backend(
                "secret path must point to a regular file".to_owned(),
            ));
        }

        enforce_strict_unix_permissions(&metadata)?;

        let mut buf = Zeroizing::new(Vec::new());
        file.read_to_end(&mut buf)
            .map_err(|e| SecretError::Backend(format!("failed to read secret file: {e}")))?;
        Ok(SecretBytes::new(std::mem::take(&mut *buf)))
    }

    fn read_env_secret(&self, var_name: &str) -> Result<SecretBytes, SecretError> {
        let policy = self.config.policy_for(self.scope)?;
        if !policy.allows_env_var(var_name) {
            return Err(SecretError::ScopeDenied { scope: self.scope });
        }
        match std::env::var(var_name) {
            Ok(val) => Ok(SecretBytes::new(val.into_bytes())),
            Err(std::env::VarError::NotPresent) => Err(SecretError::NotFound(var_name.to_owned())),
            Err(std::env::VarError::NotUnicode(_)) => Err(SecretError::Backend(
                "environment variable contains invalid UTF-8".to_owned(),
            )),
        }
    }

    fn read_systemd_cred(&self, cred_name: &str) -> Result<SecretBytes, SecretError> {
        if cred_name.is_empty()
            || cred_name.contains('/')
            || cred_name.contains('\\')
            || cred_name.contains("..")
        {
            return Err(SecretError::InvalidRef(
                "systemd-cred:// name must not contain path separators or '..'",
            ));
        }
        let policy = self.config.policy_for(self.scope)?;
        if !policy.allows_systemd_cred(cred_name) {
            return Err(SecretError::ScopeDenied { scope: self.scope });
        }

        let cred_dir = self
            .config
            .resolved_credentials_dir()
            .ok_or_else(|| SecretError::NotFound("CREDENTIALS_DIRECTORY not set".to_owned()))?;
        let canonical_dir = fs::canonicalize(&cred_dir).map_err(|e| {
            SecretError::Backend(format!("failed to resolve CREDENTIALS_DIRECTORY: {e}"))
        })?;
        let target = canonical_dir.join(cred_name);
        let canonical_target = fs::canonicalize(&target).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SecretError::NotFound(cred_name.to_owned())
            } else {
                SecretError::Backend(format!("failed to resolve systemd credential: {e}"))
            }
        })?;

        if !canonical_target.starts_with(&canonical_dir) {
            return Err(SecretError::ScopeDenied { scope: self.scope });
        }

        let mut file = File::open(&canonical_target)
            .map_err(|e| SecretError::Backend(format!("failed to open systemd credential: {e}")))?;
        let metadata = file
            .metadata()
            .map_err(|e| SecretError::Backend(format!("failed to stat systemd credential: {e}")))?;
        if !metadata.is_file() {
            return Err(SecretError::Backend(
                "systemd credential must be a regular file".to_owned(),
            ));
        }

        let mut buf = Zeroizing::new(Vec::new());
        file.read_to_end(&mut buf)
            .map_err(|e| SecretError::Backend(format!("failed to read systemd credential: {e}")))?;
        Ok(SecretBytes::new(std::mem::take(&mut *buf)))
    }
}

impl SecretReader for ScopedSecretReader {
    fn allowed_scope(&self) -> SecretScope {
        self.scope
    }

    fn read_secret(&self, secret_ref: &SecretRef) -> Result<SecretBytes, SecretError> {
        let raw = secret_ref.as_str();
        if let Some(path) = raw.strip_prefix("file://") {
            return self.read_file_secret(path);
        }
        if let Some(var) = raw.strip_prefix("env://") {
            return self.read_env_secret(var);
        }
        if let Some(name) = raw.strip_prefix("systemd-cred://") {
            return self.read_systemd_cred(name);
        }
        Err(SecretError::InvalidRef("unsupported secret scheme"))
    }
}

/// Scoped implementation of [`SecretWriter`] for admin/CLI secret management paths.
#[derive(Clone, Debug)]
pub struct ScopedSecretWriter {
    config: SecretStoreConfig,
}

impl ScopedSecretWriter {
    #[must_use]
    pub fn new(config: SecretStoreConfig) -> Self {
        Self { config }
    }

    fn resolve_writable_file_path(
        &self,
        secret_ref: &SecretRef,
        scope: SecretScope,
    ) -> Result<PathBuf, SecretError> {
        let Some(raw_path) = secret_ref.as_str().strip_prefix("file://") else {
            return Err(SecretError::Backend(
                "SecretWriter only supports file:// secret references".to_owned(),
            ));
        };
        let policy = self.config.policy_for(scope)?;
        let path = validate_file_path_syntax(raw_path)?;

        let parent = path
            .parent()
            .ok_or(SecretError::InvalidRef("file:// path must have a parent"))?;
        let file_name = path
            .file_name()
            .ok_or(SecretError::InvalidRef("file:// path must have a filename"))?;

        let canonical_parent = fs::canonicalize(parent).map_err(|e| {
            SecretError::Backend(format!("failed to resolve secret parent directory: {e}"))
        })?;
        let resolved_target = canonical_parent.join(file_name);

        if !policy.contains_canonical_path(&resolved_target) {
            return Err(SecretError::ScopeDenied { scope });
        }

        // Refuse writing through or deleting symlinks.
        if let Ok(meta) = fs::symlink_metadata(&resolved_target)
            && meta.file_type().is_symlink()
        {
            return Err(SecretError::ScopeDenied { scope });
        }

        Ok(resolved_target)
    }
}

impl SecretWriter for ScopedSecretWriter {
    fn write_secret(
        &self,
        secret_ref: &SecretRef,
        scope: SecretScope,
        value: &SecretBytes,
    ) -> Result<(), SecretError> {
        let target = self.resolve_writable_file_path(secret_ref, scope)?;

        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            opts.mode(0o600);
        }

        let mut file = opts
            .open(&target)
            .map_err(|e| SecretError::Backend(format!("failed to open secret for writing: {e}")))?;

        #[cfg(unix)]
        {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    SecretError::Backend(format!("failed to set 0600 secret permissions: {e}"))
                })?;
        }

        file.write_all(value.expose_bytes())
            .map_err(|e| SecretError::Backend(format!("failed to write secret file: {e}")))?;
        file.sync_all()
            .map_err(|e| SecretError::Backend(format!("failed to sync secret file: {e}")))?;
        Ok(())
    }

    fn delete_secret(&self, secret_ref: &SecretRef, scope: SecretScope) -> Result<(), SecretError> {
        let target = self.resolve_writable_file_path(secret_ref, scope)?;
        fs::remove_file(&target).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SecretError::NotFound(secret_ref.to_string())
            } else {
                SecretError::Backend(format!("failed to delete secret file: {e}"))
            }
        })
    }
}

fn validate_file_path_syntax(raw_path: &str) -> Result<&Path, SecretError> {
    if raw_path.is_empty() || raw_path.contains('\0') || raw_path.contains('\\') {
        return Err(SecretError::InvalidRef(
            "file:// secret path contains forbidden characters",
        ));
    }
    let path = Path::new(raw_path);
    if !path.is_absolute() {
        return Err(SecretError::InvalidRef(
            "file:// secret path must be absolute",
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(SecretError::InvalidRef(
            "file:// secret path must not contain '..'",
        ));
    }
    Ok(path)
}

#[cfg(unix)]
fn enforce_strict_unix_permissions(metadata: &fs::Metadata) -> Result<(), SecretError> {
    let mode = metadata.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(SecretError::Backend(format!(
            "secret file permissions {:04o} are too permissive; require 0600 or stricter",
            mode & 0o777
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn enforce_strict_unix_permissions(_metadata: &fs::Metadata) -> Result<(), SecretError> {
    Ok(())
}
