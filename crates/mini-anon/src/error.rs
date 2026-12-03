//! One error type for the anonymous public-node contracts.
//!
//! Variants are deliberately coarse on the wire-facing paths: a public reader
//! learns only that a request was refused, never whether an object exists but
//! is unapproved (see [`crate::export`]).

use core::fmt;

/// Result alias for this crate.
pub type Result<T> = core::result::Result<T, AnonError>;

/// Why an anonymous-node operation was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnonError {
    /// Bytes or text are not in canonical form.
    Malformed,
    /// Input ended early.
    Truncated,
    /// Bytes remained after a complete record.
    TrailingBytes,
    /// A size, count or time bound was exceeded.
    LimitExceeded,
    /// Unknown record version.
    UnsupportedVersion,
    /// Not a valid Tor v3 onion address or endpoint.
    BadOnion,
    /// Not a valid persona label.
    BadLabel,
    /// Not a valid `mininet://` link.
    BadLink,
    /// The record belongs to a different network domain.
    WrongNetwork,
    /// The record names an identity that does not match the supplied KEL.
    IdentityMismatch,
    /// The record is past its validity window.
    Expired,
    /// The record is not yet valid.
    NotYetValid,
    /// The signing delegate lacks the required capability.
    CapabilityDenied,
    /// The record is older than one already pinned.
    Rollback,
    /// Two different records claim the same sequence.
    SequenceConflict,
    /// The current network profile does not allow this operation.
    ProfileDenied,
    /// The node is globally stopped.
    Stopped,
    /// The object is not part of the approved public set (or does not exist:
    /// the two are indistinguishable on purpose).
    NotApproved,
    /// The owner withdrew this object; it cannot be approved again.
    Withdrawn,
    /// A per-operation budget was exhausted.
    Budget,
    /// The owner policy generation changed or the export grant expired.
    GrantInvalid,
    /// Underlying identity-layer failure.
    Identity(String),
    /// Underlying crypto failure.
    Crypto(String),
    /// Underlying object or store failure.
    Object(String),
    /// Local I/O failure.
    Io(String),
    /// The anonymity provider refused or failed the connection (SOCKS reply
    /// code). Never retried over another route.
    Proxy(u8),
    /// The provider or peer broke the expected protocol.
    Protocol,
}

impl fmt::Display for AnonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity(m) | Self::Crypto(m) | Self::Object(m) | Self::Io(m) => {
                write!(f, "{}: {m}", self.label())
            }
            _ => f.write_str(self.label()),
        }
    }
}

impl AnonError {
    fn label(&self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Truncated => "truncated",
            Self::TrailingBytes => "trailing bytes",
            Self::LimitExceeded => "limit exceeded",
            Self::UnsupportedVersion => "unsupported version",
            Self::BadOnion => "invalid onion v3 address",
            Self::BadLabel => "invalid persona label",
            Self::BadLink => "invalid mininet link",
            Self::WrongNetwork => "wrong network",
            Self::IdentityMismatch => "identity mismatch",
            Self::Expired => "expired",
            Self::NotYetValid => "not yet valid",
            Self::CapabilityDenied => "capability denied",
            Self::Rollback => "rollback rejected",
            Self::SequenceConflict => "conflicting record at the same sequence",
            Self::ProfileDenied => "network profile does not allow this",
            Self::Stopped => "node is stopped",
            Self::Withdrawn => "object was withdrawn and cannot be approved again",
            Self::NotApproved => "not approved for public reading",
            Self::Budget => "operation budget exhausted",
            Self::GrantInvalid => "export grant is no longer valid",
            Self::Identity(_) => "identity error",
            Self::Crypto(_) => "crypto error",
            Self::Object(_) => "object error",
            Self::Io(_) => "i/o error",
            Self::Proxy(_) => "anonymity provider refused the connection",
            Self::Protocol => "protocol violation",
        }
    }
}

impl std::error::Error for AnonError {}

impl From<did_mini::IdentityError> for AnonError {
    fn from(e: did_mini::IdentityError) -> Self {
        Self::Identity(e.to_string())
    }
}

impl From<mini_crypto::CryptoError> for AnonError {
    fn from(e: mini_crypto::CryptoError) -> Self {
        Self::Crypto(e.to_string())
    }
}

impl From<std::io::Error> for AnonError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}
