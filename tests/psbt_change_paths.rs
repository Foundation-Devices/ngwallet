//! Outputs to our own keys are change only on a path the spending account
//! scans: its change chain, ending at the address index.

use ngwallet::bdk_wallet::bitcoin::{
    Address, Amount, CompressedPublicKey, Network, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxOut, Witness,
    absolute::LockTime,
    bip32::{DerivationPath, Fingerprint, Xpriv, Xpub},
    psbt::{self, Psbt},
    secp256k1::{All, PublicKey, Secp256k1},
    transaction::Version,
};
use ngwallet::psbt::{OutputKind, TransactionDetails, ValidationOptions, validate};
use std::str::FromStr;

const NETWORK: Network = Network::Testnet4;
const DEVICE: u8 = 1;
const PAYEE: u8 = 3;
const PAYMENT_SATS: u64 = 40_000;
const CHANGE_SATS: u64 = 50_000;

fn master(seed: u8) -> Xpriv {
    Xpriv::new_master(NETWORK, &[seed; 32]).unwrap()
}

fn key(secp: &Secp256k1<All>, seed: u8, path: &str) -> (PublicKey, Fingerprint, DerivationPath) {
    let path = DerivationPath::from_str(path).unwrap();
    let xpriv = master(seed).derive_priv(secp, &path).unwrap();
    let key = Xpub::from_priv(secp, &xpriv).public_key;
    (key, master(seed).fingerprint(secp), path)
}

/// Validates a spend of one of the device's coins at `input_path` to an
/// external payee, with a second output to the device's key at
/// `output_path`. Purpose 86 paths use P2TR, the rest P2WPKH.
fn validate_spend(input_path: &str, output_path: &str) -> TransactionDetails {
    validate_psbt(&spend_psbt(input_path, output_path))
}

fn spend_psbt(input_path: &str, output_path: &str) -> Psbt {
    let secp = Secp256k1::new();

    let (input_key, fp, path) = key(&secp, DEVICE, input_path);
    let mut input = psbt::Input::default();
    let funding_script = if input_path.starts_with("m/86'") {
        let x_only = input_key.x_only_public_key().0;
        input.tap_internal_key = Some(x_only);
        input.tap_key_origins.insert(x_only, (vec![], (fp, path)));
        Address::p2tr(&secp, x_only, None, NETWORK).script_pubkey()
    } else {
        input.bip32_derivation.insert(input_key, (fp, path));
        Address::p2wpkh(&CompressedPublicKey(input_key), NETWORK).script_pubkey()
    };
    let funding_out = TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: funding_script,
    };
    let funding_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![],
        output: vec![funding_out.clone()],
    };
    input.non_witness_utxo = Some(funding_tx.clone());
    input.witness_utxo = Some(funding_out);

    let (output_key, fp, path) = key(&secp, DEVICE, output_path);
    let mut output = psbt::Output::default();
    let output_script = if output_path.starts_with("m/86'") {
        let x_only = output_key.x_only_public_key().0;
        output.tap_internal_key = Some(x_only);
        output.tap_key_origins.insert(x_only, (vec![], (fp, path)));
        Address::p2tr(&secp, x_only, None, NETWORK).script_pubkey()
    } else {
        output.bip32_derivation.insert(output_key, (fp, path));
        Address::p2wpkh(&CompressedPublicKey(output_key), NETWORK).script_pubkey()
    };

    let (payee, _, _) = key(&secp, PAYEE, "m/84'/1'/0'/0/0");
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: funding_tx.compute_txid(),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(PAYMENT_SATS),
                script_pubkey: Address::p2wpkh(&CompressedPublicKey(payee), NETWORK)
                    .script_pubkey(),
            },
            TxOut {
                value: Amount::from_sat(CHANGE_SATS),
                script_pubkey: output_script,
            },
        ],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    psbt.inputs = vec![input];
    psbt.outputs = vec![psbt::Output::default(), output];
    psbt
}

fn validate_psbt(psbt: &Psbt) -> TransactionDetails {
    validate(
        &Secp256k1::new(),
        &master(DEVICE),
        psbt,
        NETWORK,
        ValidationOptions::default(),
    )
    .expect("the spend must validate")
}

#[test]
fn change_on_the_spending_account_is_change() {
    for (input, change) in [
        ("m/84'/1'/0'/0/0", "m/84'/1'/0'/1/0"),
        ("m/86'/1'/2'/0/0", "m/86'/1'/2'/1/0"),
    ] {
        let details = validate_spend(input, change);
        assert!(
            matches!(details.outputs[1].kind, OutputKind::Change(_)),
            "{change}: {:?}",
            details.outputs[1].kind
        );
        assert_eq!(details.display_total(), Amount::from_sat(PAYMENT_SATS));
    }
}

#[test]
fn change_on_another_account_is_a_transfer_to_it() {
    let details = validate_spend("m/84'/1'/0'/0/0", "m/84'/1'/7'/1/0");
    assert!(
        matches!(
            details.outputs[1].kind,
            OutputKind::Transfer { account: 7, .. }
        ),
        "{:?}",
        details.outputs[1].kind
    );
}

#[test]
fn paths_no_account_scans_are_suspicious() {
    for path in ["m/84'/1'/0'/1/5/999/888", "m/84'/1'/0'/2/5"] {
        let details = validate_spend("m/84'/1'/0'/0/0", path);
        assert!(
            matches!(details.outputs[1].kind, OutputKind::Suspicious(_)),
            "{path}: {:?}",
            details.outputs[1].kind
        );
        // No account will ever show these funds, so they count as sent.
        assert_eq!(
            details.display_total(),
            Amount::from_sat(PAYMENT_SATS + CHANGE_SATS),
            "{path}"
        );

        let mut suspicious_only = spend_psbt("m/84'/1'/0'/0/0", path);
        suspicious_only.unsigned_tx.output.remove(0);
        suspicious_only.outputs.remove(0);
        assert_eq!(
            validate_psbt(&suspicious_only).display_total(),
            Amount::from_sat(CHANGE_SATS),
            "{path}"
        );
    }
}
