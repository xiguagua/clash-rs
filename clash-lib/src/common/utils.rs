use rand::distr::uniform::{SampleRange, SampleUniform};
use sha2::Digest;
use std::{
    fmt::Write,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub fn rand_range<T, R>(range: R) -> T
where
    T: SampleUniform,
    R: SampleRange<T>,
{
    rand::random_range(range)
}

pub fn rand_fill(buf: &mut [u8]) {
    rand::fill(buf)
}

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        write!(&mut s, "{b:02x}").unwrap();
    }
    s
}

pub fn sha256(bytes: &[u8]) -> Vec<u8> {
    let mut hasher = sha2::Sha256::new();
    hasher.update(bytes);
    hasher.finalize().to_vec()
}

pub fn md5(bytes: &[u8]) -> Vec<u8> {
    let mut hasher = md5::Md5::new();
    hasher.update(bytes);
    hasher.finalize().to_vec()
}

pub fn md5_str(bytes: &[u8]) -> String {
    let mut hasher = md5::Md5::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn current_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Default value true for bool on serde
/// use this if you don't want do deal with Option<bool>
/// Use Default::default() for false
pub fn default_bool_true() -> bool {
    true
}

pub fn serialize_duration<S>(
    duration: &std::time::Duration,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_u128(duration.as_millis())
}

/// Replaces `path` through a synced temp file in the same directory.
/// Blocking.
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    // Replace a symlink's target, not the link.
    let path = &match std::fs::canonicalize(path) {
        Ok(p) => p,
        // A dangling link (chain): a plain write creates the final target.
        Err(_) if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink()) => {
            return std::fs::write(path, data);
        }
        Err(_) => path.to_owned(),
    };
    // A file the service can't write stays protected, as with a plain write.
    #[cfg(unix)]
    if path.exists() {
        std::fs::OpenOptions::new().write(true).open(path)?;
    }
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let staged = (|| {
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        std::io::Write::write_all(&mut tmp, data)?;
        tmp.as_file().sync_all()?;
        tmp.into_temp_path().persist(path).map_err(|e| e.error)
    })();
    if staged.is_err() {
        // In place, as before: the directory may not be writable, or Windows
        // refuses to replace a file another process holds open.
        std::fs::write(path, data)?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod write_atomic_tests {
    use super::write_atomic;

    #[test]
    fn replaces_a_symlink_target_and_keeps_the_link() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("store").join("cache.yaml");
        std::fs::create_dir(target.parent().unwrap()).unwrap();
        std::fs::write(&target, b"old").unwrap();
        let link = dir.path().join("cache.yaml");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        write_atomic(&link, b"new").unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
    }

    #[test]
    fn a_dangling_symlink_chain_gets_its_target_created() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("cache.yaml");
        let alias = dir.path().join("alias.yaml");
        std::os::unix::fs::symlink("alias.yaml", &link).unwrap();
        std::os::unix::fs::symlink("cache.real.yaml", &alias).unwrap();

        write_atomic(&link, b"new").unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert!(std::fs::symlink_metadata(&alias).unwrap().is_symlink());
        assert_eq!(
            std::fs::read(dir.path().join("cache.real.yaml")).unwrap(),
            b"new"
        );
    }

    #[test]
    fn a_read_only_file_is_not_replaced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.yaml");
        std::fs::write(&path, b"old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444))
            .unwrap();
        // root can open anything for writing; the check is moot there
        if std::fs::OpenOptions::new().write(true).open(&path).is_ok() {
            return;
        }
        assert!(write_atomic(&path, b"new").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
    }
}
