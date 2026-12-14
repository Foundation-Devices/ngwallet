pub mod account;
pub mod config;
pub mod fee_rate;
pub mod ngwallet;
pub mod policy;
pub mod psbt;
pub mod rbf;
pub mod send;
pub mod store;
pub mod transaction;
pub mod utxo;

pub use bdk_wallet;
pub use redb;

pub mod bip32;
pub mod bip39;
pub mod db;
#[cfg(feature = "envoy")]
mod electrum;
pub mod sign_message;
pub mod utils;

#[cfg(feature = "envoy")]
pub use bdk_electrum;
#[cfg(feature = "envoy")]
const DEFAULT_STOP_GAP: usize = 300;

#[cfg(feature = "envoy")]
const BATCH_SIZE: usize = 5;
