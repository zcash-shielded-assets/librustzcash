//! Structs representing the components within Zcash transactions.
#[cfg(feature = "zsa")]
pub mod issuance;
pub mod orchard;
#[cfg(feature = "zsa")]
pub mod orchard_zsa;
pub mod sapling;
#[cfg(feature = "zsa")]
pub(crate) mod sapling_zsa;
pub mod sprout;
pub mod transparent;

pub use self::sprout::JsDescription;

// π_A + π_B + π_C
pub const GROTH_PROOF_SIZE: usize = 48 + 96 + 48;
