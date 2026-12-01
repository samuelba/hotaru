//! The running binary, and starting it again after an update replaced it.

use std::path::{Path, PathBuf};

/// The running binary. After an update replaced it, Linux reports its path with ` (deleted)`.
pub fn exe() -> std::io::Result<PathBuf> {
    std::env::current_exe().map(|path| strip_deleted(&path))
}

fn strip_deleted(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    match text.strip_suffix(" (deleted)") {
        Some(original) => PathBuf::from(original),
        None => path.to_path_buf(),
    }
}

/// Replaces this process with a fresh start of the binary, now the updated one.
pub fn restart() -> std::io::Error {
    use std::os::unix::process::CommandExt as _;

    match exe() {
        Ok(binary) => std::process::Command::new(binary).exec(),
        Err(error) => error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaced_binaries_keep_their_path() {
        assert_eq!(
            strip_deleted(Path::new("/home/me/.local/bin/hotaru (deleted)")),
            PathBuf::from("/home/me/.local/bin/hotaru")
        );
        assert_eq!(
            strip_deleted(Path::new("/usr/bin/hotaru")),
            PathBuf::from("/usr/bin/hotaru")
        );
        assert!(exe().is_ok());
    }
}
