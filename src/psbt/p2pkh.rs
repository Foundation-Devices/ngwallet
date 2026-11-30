use crate::bip32::NgAccountPath;
use crate::psbt::{
    Error, OutputKind, PsbtOutput, derive_account_xpub, derive_full_descriptor_pubkey,
};
use bdk_wallet::bitcoin::bip32::{ChildNumber, Xpriv};
use bdk_wallet::bitcoin::secp256k1::{Secp256k1, Signing};
use bdk_wallet::bitcoin::{Address, CompressedPublicKey, Network, TxOut, psbt};
use bdk_wallet::descriptor::ExtendedDescriptor;
use bdk_wallet::template::Bip44Public;
use std::collections::HashSet;

/// Validate a Pay to Public Key Hash (P2PKH) output.
pub fn validate_output(
    output: &psbt::Output,
    txout: &TxOut,
    network: Network,
    spent_accounts: &HashSet<u32>,
    index: usize,
) -> Result<PsbtOutput, Error> {
    debug_assert!(txout.script_pubkey.is_p2pkh());

    // This output type is by definition single-sig only, so exactly one
    // public key is expected.
    if output.bip32_derivation.len() != 1 {
        return Err(Error::MultipleKeysNotExpected { index });
    }

    let (pk, source) = output
        .bip32_derivation
        .first_key_value()
        .expect("the previous statement should check for at least one entry");

    // Check that the script_pubkey matches our computed address.
    let compressed_pk = CompressedPublicKey(*pk);
    let address = Address::p2pkh(compressed_pk, network);
    if !address.matches_script_pubkey(&txout.script_pubkey) {
        return Err(Error::FraudulentOutput { index });
    }

    Ok(PsbtOutput {
        amount: txout.value,
        kind: OutputKind::from_derivation_path(&source.1, 44, network, spent_accounts, address)?,
    })
}

/// Compute the account descriptor for P2PKH from the `path` derivation path.
pub fn descriptor<C>(
    secp: &Secp256k1<C>,
    master_key: &Xpriv,
    path: impl AsRef<[ChildNumber]>,
    network: Network,
) -> ExtendedDescriptor
where
    C: Signing,
{
    match NgAccountPath::parse(&path) {
        Ok(Some(account_path)) => {
            // Not a valid BIP-0084 derivation path or is not an address
            // derivation path, just return the full derivation path and the
            // computed public key.
            if !account_path.matches(44, network) || !account_path.is_for_address() {
                let pk = derive_full_descriptor_pubkey(secp, master_key, path);
                return ExtendedDescriptor::new_pkh(pk).unwrap();
            }

            let xpub = derive_account_xpub(secp, master_key, path);
            Bip44Public(
                xpub,
                master_key.fingerprint(secp),
                account_path
                    .keychain_kind()
                    .expect("is_for_address checks for this"),
            )
            .build_account(network, account_path.account)
            .unwrap()
            .0
        }
        // Not a BIP-0044 account, just return the wpkh descriptor with the full derivation path
        // and the computed public key.
        _ => {
            let pk = derive_full_descriptor_pubkey(secp, master_key, path);
            ExtendedDescriptor::new_pkh(pk).unwrap()
        }
    }
}
