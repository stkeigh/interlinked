//! Deterministic, symlink-safe workspace tree snapshots and BLAKE3 content diffs.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use interlinked_crypto::blake3_hash;

use crate::FsError;

/// Hard upper bound on the number of files recorded in a single tree snapshot.
pub const MAX_SNAPSHOT_FILES: usize = 16_384;

/// Hard upper bound (8 MiB) on the size of any individual file hashed in a snapshot.
pub const MAX_SNAPSHOT_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Metadata and BLAKE3 content digest for a single regular file in a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotFileEntry {
    /// Forward-slash-normalized path relative to the snapshot root.
    pub rel_path: String,
    /// Exact byte length of the file contents.
    pub size_bytes: u64,
    /// Lowercase 64-character BLAKE3 hex digest of the file contents.
    pub blake3_hex: String,
}

/// Deterministic snapshot of a workspace directory tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkspaceTreeSnapshot {
    /// Snapshot entries keyed by normalized relative path in sorted order.
    pub files: BTreeMap<String, SnapshotFileEntry>,
    /// Sum of `size_bytes` across all recorded files.
    pub total_bytes: u64,
    /// Count of symbolic links encountered and skipped without following.
    pub skipped_symlinks: usize,
}

/// Deterministic, lexicographically sorted summary of differences between two snapshots.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TreeDiffSummary {
    /// Relative paths present only in the `after` snapshot.
    pub added: Vec<String>,
    /// Relative paths present in both snapshots with changed size or BLAKE3 digest.
    pub modified: Vec<String>,
    /// Relative paths present only in the `before` snapshot.
    pub removed: Vec<String>,
}

/// Captures a deterministic, symlink-safe snapshot of `root`.
///
/// Uses `symlink_metadata()` exclusively and never follows symbolic links; encountered
/// symlinks are counted in [`WorkspaceTreeSnapshot::skipped_symlinks`]. Directories named
/// `.git` or `target` are skipped. Enforces `max_files.min(MAX_SNAPSHOT_FILES)` and
/// [`MAX_SNAPSHOT_FILE_BYTES`] fail-closed.
pub fn capture_tree_snapshot(
    root: &Path,
    max_files: usize,
) -> Result<WorkspaceTreeSnapshot, FsError> {
    validate_root(root)?;
    let effective_max_files = max_files.min(MAX_SNAPSHOT_FILES);
    let mut snapshot = WorkspaceTreeSnapshot::default();
    walk_dir(root, "", effective_max_files, &mut snapshot)?;
    Ok(snapshot)
}

/// Computes a pure, deterministic, sorted diff from `before` to `after`.
#[must_use]
pub fn diff_tree_snapshots(
    before: &WorkspaceTreeSnapshot,
    after: &WorkspaceTreeSnapshot,
) -> TreeDiffSummary {
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut removed = Vec::new();

    for (path, after_entry) in &after.files {
        match before.files.get(path) {
            None => added.push(path.clone()),
            Some(before_entry) => {
                if before_entry.blake3_hex != after_entry.blake3_hex
                    || before_entry.size_bytes != after_entry.size_bytes
                {
                    modified.push(path.clone());
                }
            }
        }
    }

    for path in before.files.keys() {
        if !after.files.contains_key(path) {
            removed.push(path.clone());
        }
    }

    TreeDiffSummary {
        added,
        modified,
        removed,
    }
}

fn validate_root(root: &Path) -> Result<(), FsError> {
    let meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(FsError::NotFound(root.display().to_string()));
        }
        Err(err) => return Err(FsError::Io(err)),
    };
    if meta.file_type().is_symlink() {
        return Err(FsError::PathEscape(format!(
            "refusing to snapshot symlink root: {}",
            root.display()
        )));
    }
    if !meta.is_dir() {
        return Err(FsError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("snapshot root is not a directory: {}", root.display()),
        )));
    }
    Ok(())
}

fn walk_dir(
    dir: &Path,
    rel_prefix: &str,
    max_files: usize,
    snapshot: &mut WorkspaceTreeSnapshot,
) -> Result<(), FsError> {
    let entries = read_sorted_entries(dir)?;
    for (name, path) in entries {
        let rel_path = join_rel_path(rel_prefix, &name);
        visit_entry(&path, rel_path, &name, max_files, snapshot)?;
    }
    Ok(())
}

fn read_sorted_entries(dir: &Path) -> Result<Vec<(String, PathBuf)>, FsError> {
    let mut entries = Vec::new();
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let name = entry.file_name().into_string().map_err(|raw| {
            FsError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("non-UTF-8 filename in snapshot directory: {raw:?}"),
            ))
        })?;
        entries.push((name, entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

fn visit_entry(
    path: &Path,
    rel_path: String,
    file_name: &str,
    max_files: usize,
    snapshot: &mut WorkspaceTreeSnapshot,
) -> Result<(), FsError> {
    let meta = fs::symlink_metadata(path)?;
    let file_type = meta.file_type();

    if file_type.is_symlink() {
        snapshot.skipped_symlinks = snapshot.skipped_symlinks.saturating_add(1);
        return Ok(());
    }
    if file_type.is_dir() {
        if is_skipped_dir(file_name) {
            return Ok(());
        }
        return walk_dir(path, &rel_path, max_files, snapshot);
    }
    if file_type.is_file() {
        return record_file(path, rel_path, meta.len(), max_files, snapshot);
    }
    Ok(())
}

fn record_file(
    path: &Path,
    rel_path: String,
    meta_len: u64,
    max_files: usize,
    snapshot: &mut WorkspaceTreeSnapshot,
) -> Result<(), FsError> {
    if snapshot.files.len() >= max_files {
        return Err(FsError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("snapshot file count exceeded limit ({max_files}) at {rel_path}"),
        )));
    }
    let bytes = read_file_bounded(path, &rel_path, meta_len)?;
    let size_bytes = u64::try_from(bytes.len()).map_err(|_| {
        FsError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("snapshot file size overflow: {rel_path}"),
        ))
    })?;
    let total_bytes = snapshot
        .total_bytes
        .checked_add(size_bytes)
        .ok_or_else(|| {
            FsError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "snapshot total byte count overflow".to_string(),
            ))
        })?;
    let blake3_hex = encode_lower_hex(&blake3_hash(&bytes));
    snapshot.total_bytes = total_bytes;
    snapshot.files.insert(
        rel_path.clone(),
        SnapshotFileEntry {
            rel_path,
            size_bytes,
            blake3_hex,
        },
    );
    Ok(())
}

fn read_file_bounded(path: &Path, rel_path: &str, meta_len: u64) -> Result<Vec<u8>, FsError> {
    if meta_len > MAX_SNAPSHOT_FILE_BYTES {
        return Err(file_too_large_err(rel_path, meta_len));
    }
    let file = open_regular_nofollow(path)?;
    let actual_meta = file.metadata()?;
    if !actual_meta.is_file() {
        return Err(FsError::PathEscape(format!(
            "snapshot entry ceased to be a regular file: {rel_path}"
        )));
    }
    if actual_meta.len() > MAX_SNAPSHOT_FILE_BYTES {
        return Err(file_too_large_err(rel_path, actual_meta.len()));
    }
    let mut buf = Vec::new();
    let cap = MAX_SNAPSHOT_FILE_BYTES.saturating_add(1);
    file.take(cap).read_to_end(&mut buf)?;
    let read_len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
    if read_len > MAX_SNAPSHOT_FILE_BYTES {
        return Err(file_too_large_err(rel_path, read_len));
    }
    Ok(buf)
}

fn open_regular_nofollow(path: &Path) -> Result<File, FsError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    if let Some(nofollow_flag) = os_nofollow_flag() {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(nofollow_flag);
    }
    opts.open(path).map_err(|err| {
        if is_eloop_error(&err) {
            return FsError::PathEscape(format!(
                "refusing to follow symlink during snapshot read: {}",
                path.display()
            ));
        }
        FsError::Io(err)
    })
}

#[cfg(unix)]
const fn os_nofollow_flag() -> Option<i32> {
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
    {
        Some(0o400_000)
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        Some(0o100_000)
    }
    #[cfg(target_os = "macos")]
    {
        Some(0x0100)
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
        ),
        target_os = "macos"
    )))]
    {
        None
    }
}

fn is_eloop_error(err: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        err.raw_os_error() == Some(40)
    }
    #[cfg(target_os = "macos")]
    {
        err.raw_os_error() == Some(62)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = err;
        false
    }
}

fn file_too_large_err(rel_path: &str, size_bytes: u64) -> FsError {
    FsError::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "snapshot file exceeds {MAX_SNAPSHOT_FILE_BYTES} byte limit: {rel_path} ({size_bytes} bytes)"
        ),
    ))
}

fn is_skipped_dir(name: &str) -> bool {
    matches!(name, ".git" | "target")
}

fn join_rel_path(prefix: &str, name: &str) -> String {
    let normalized = name.replace('\\', "/");
    if prefix.is_empty() {
        normalized
    } else {
        format!("{prefix}/{normalized}")
    }
}

fn encode_lower_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in digest {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static TEST_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Result<Self, FsError> {
            let seq = TEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "drongo-fs-tree-snapshot-{tag}-{}-{seq}",
                std::process::id()
            ));
            if path.exists() {
                fs::remove_dir_all(&path)?;
            }
            fs::create_dir_all(&path)?;
            Ok(Self { path })
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn write_fixture(root: &Path, rel: &str, contents: &[u8]) -> Result<(), FsError> {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(full, contents)?;
        Ok(())
    }

    #[test]
    fn capture_records_sorted_normalized_entries_and_hashes() -> Result<(), FsError> {
        let dir = TempDirGuard::new("capture")?;
        write_fixture(dir.path(), "b.txt", b"hello")?;
        write_fixture(dir.path(), "nested/a.rs", b"pub fn f() {}\n")?;

        let snap = capture_tree_snapshot(dir.path(), MAX_SNAPSHOT_FILES)?;
        let keys: Vec<&str> = snap.files.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["b.txt", "nested/a.rs"]);
        assert_eq!(snap.total_bytes, 5 + 14);
        assert_eq!(snap.skipped_symlinks, 0);

        let entry = snap
            .files
            .get("b.txt")
            .ok_or_else(|| FsError::NotFound("b.txt".to_string()))?;
        assert_eq!(entry.rel_path, "b.txt");
        assert_eq!(entry.size_bytes, 5);
        assert_eq!(entry.blake3_hex.len(), 64);
        assert_eq!(entry.blake3_hex, encode_lower_hex(&blake3_hash(b"hello")));
        Ok(())
    }

    #[test]
    fn capture_skips_git_and_target_directories() -> Result<(), FsError> {
        let dir = TempDirGuard::new("skip-dirs")?;
        write_fixture(dir.path(), "src/main.rs", b"fn main() {}\n")?;
        write_fixture(dir.path(), ".git/HEAD", b"ref: refs/heads/main\n")?;
        write_fixture(dir.path(), ".git/objects/ab/cdef", b"obj")?;
        write_fixture(dir.path(), "target/debug/app", b"binary")?;
        write_fixture(dir.path(), "sub/target/cache", b"ignored")?;
        write_fixture(dir.path(), "sub/.git/config", b"ignored")?;

        let snap = capture_tree_snapshot(dir.path(), MAX_SNAPSHOT_FILES)?;
        let keys: Vec<&str> = snap.files.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["src/main.rs"]);
        Ok(())
    }

    #[test]
    fn diff_reports_added_modified_and_removed_sorted() -> Result<(), FsError> {
        let dir = TempDirGuard::new("diff")?;
        write_fixture(dir.path(), "keep.txt", b"same")?;
        write_fixture(dir.path(), "mod_b.txt", b"v1")?;
        write_fixture(dir.path(), "mod_a.txt", b"123")?;
        write_fixture(dir.path(), "rem_z.txt", b"gone")?;
        write_fixture(dir.path(), "rem_a.txt", b"gone")?;
        let before = capture_tree_snapshot(dir.path(), MAX_SNAPSHOT_FILES)?;

        fs::remove_file(dir.path().join("rem_z.txt"))?;
        fs::remove_file(dir.path().join("rem_a.txt"))?;
        write_fixture(dir.path(), "mod_b.txt", b"v2")?;
        write_fixture(dir.path(), "mod_a.txt", b"1234")?;
        write_fixture(dir.path(), "add_b.txt", b"new-b")?;
        write_fixture(dir.path(), "add_a.txt", b"new-a")?;
        let after = capture_tree_snapshot(dir.path(), MAX_SNAPSHOT_FILES)?;

        let diff = diff_tree_snapshots(&before, &after);
        assert_eq!(diff.added, vec!["add_a.txt", "add_b.txt"]);
        assert_eq!(diff.modified, vec!["mod_a.txt", "mod_b.txt"]);
        assert_eq!(diff.removed, vec!["rem_a.txt", "rem_z.txt"]);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn capture_skips_symlinks_without_following() -> Result<(), FsError> {
        use std::os::unix::fs::symlink;

        let dir = TempDirGuard::new("symlinks")?;
        let outside = TempDirGuard::new("outside")?;
        write_fixture(dir.path(), "real.txt", b"real")?;
        write_fixture(outside.path(), "secret.txt", b"secret")?;

        symlink(
            outside.path().join("secret.txt"),
            dir.path().join("link.txt"),
        )?;
        symlink(outside.path(), dir.path().join("link_dir"))?;

        let snap = capture_tree_snapshot(dir.path(), MAX_SNAPSHOT_FILES)?;
        let keys: Vec<&str> = snap.files.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["real.txt"]);
        assert_eq!(snap.skipped_symlinks, 2);

        symlink(outside.path(), dir.path().join("root_link"))?;
        let err = capture_tree_snapshot(&dir.path().join("root_link"), MAX_SNAPSHOT_FILES);
        assert!(matches!(err, Err(FsError::PathEscape(_))));
        Ok(())
    }

    #[test]
    fn capture_enforces_file_count_cap_fail_closed() -> Result<(), FsError> {
        let dir = TempDirGuard::new("file-cap")?;
        write_fixture(dir.path(), "a.txt", b"1")?;
        write_fixture(dir.path(), "b.txt", b"2")?;
        write_fixture(dir.path(), "c.txt", b"3")?;

        let err = capture_tree_snapshot(dir.path(), 2);
        assert!(err.is_err());

        let exact = capture_tree_snapshot(dir.path(), 3)?;
        assert_eq!(exact.files.len(), 3);
        Ok(())
    }

    #[test]
    fn capture_enforces_file_size_cap_fail_closed() -> Result<(), FsError> {
        let dir = TempDirGuard::new("size-cap")?;
        let oversized = dir.path().join("big.bin");
        let file = File::create(&oversized)?;
        file.set_len(MAX_SNAPSHOT_FILE_BYTES + 1)?;

        let err = capture_tree_snapshot(dir.path(), MAX_SNAPSHOT_FILES);
        assert!(err.is_err());
        Ok(())
    }
}
