//! Why looking for a release or installing one failed.

/// Why looking for a release or installing one failed. A failure trying again can fix is told
/// apart from a download that its checks refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpdateError {
    /// GitHub could not be reached, or it refused or broke off a download.
    #[error("cannot reach GitHub for {what}: {reason}")]
    Network { what: String, reason: String },
    /// GitHub's answer is not a release of this repository.
    #[error("{0}")]
    NotARelease(String),
    /// The release's checksums are not signed by the release key.
    #[error("the release's checksums are not signed by the release key: {0}")]
    Unsigned(String),
    /// The checksums are signed for another release, maybe an older one passed off as this one.
    #[error("the release's signature is for {signed:?}, not {expected:?}")]
    WrongVersion { signed: String, expected: String },
    #[error("{0} is missing from the release's checksums")]
    Unlisted(String),
    #[error("{0} does not match its checksum")]
    Checksum(String),
    #[error("{name} is larger than {limit_mb} MB")]
    TooLarge { name: String, limit_mb: u64 },
    #[error("there is no Hotaru build for {0}")]
    NoBuild(String),
    /// The installer could not run, or it stopped with an error, told in its own words.
    #[error("{0}")]
    Installer(String),
    /// The work stopped before it ended.
    #[error("{0}")]
    Interrupted(String),
}

impl UpdateError {
    /// Whether a download failed its checks against the release's signed checksums, so nothing
    /// was installed.
    pub fn is_refused(&self) -> bool {
        matches!(
            self,
            Self::Unsigned(_)
                | Self::WrongVersion { .. }
                | Self::Unlisted(_)
                | Self::Checksum(_)
                | Self::TooLarge { .. }
        )
    }
}
