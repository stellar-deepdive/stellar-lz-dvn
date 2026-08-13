use soroban_sdk::contracterror;

/// DVN error codes.
///
/// Codes 1-9 mirror the reference DVN's `DvnError` ordering so that off-chain
/// tooling written against the reference decodes our failures identically.
/// Codes 10+ are multisig errors, and 20+ are ours.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum DvnError {
    AuthDataExpired = 1,
    EidNotSupported = 2,
    HashAlreadyUsed = 3,
    InvalidAuthContext = 4,
    InvalidUpgradeContext = 5,
    InvalidVid = 6,
    NonContractInvoke = 7,
    OnlyAdmin = 8,
    UpgraderNotSet = 9,

    // MultiSig
    ZeroThreshold = 10,
    SignatureError = 11,
    UnsortedSigners = 12,
    SignerNotFound = 13,
    SignerAlreadyExists = 14,
    InvalidSigner = 15,
    TotalSignersLessThanThreshold = 16,
    MultiSigAlreadyInitialized = 17,

    // Operational
    NotAdmin = 20,
    Paused = 21,
    SignerSetTooLarge = 22,
    TooManyCalls = 23,
}
