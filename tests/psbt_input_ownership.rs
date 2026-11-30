//! An input is ours only through the key map its script uses: BIP-32
//! derivations for P2WPKH and the like, Taproot key origins for P2TR.

use ngwallet::bdk_wallet::bitcoin::{
    Address, Amount, CompressedPublicKey, Network, OutPoint, PublicKey as BitcoinPublicKey,
    ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    absolute::LockTime,
    bip32::{DerivationPath, Fingerprint, Xpriv, Xpub},
    psbt::{self, Psbt},
    secp256k1::{All, PublicKey, Secp256k1},
    transaction::Version,
};
use ngwallet::psbt::{Error, TransactionDetails, ValidationOptions, validate};
use std::str::FromStr;

const NETWORK: Network = Network::Testnet4;
const DEVICE: u8 = 1;
const ATTACKER: u8 = 3;

fn master(seed: u8) -> Xpriv {
    Xpriv::new_master(NETWORK, &[seed; 32]).unwrap()
}

fn key(secp: &Secp256k1<All>, seed: u8, path: &str) -> (PublicKey, Fingerprint, DerivationPath) {
    let path = DerivationPath::from_str(path).unwrap();
    let xpriv = master(seed).derive_priv(secp, &path).unwrap();
    let key = Xpub::from_priv(secp, &xpriv).public_key;
    (key, master(seed).fingerprint(secp), path)
}

/// An input spending a fresh coin locked by `script_pubkey`.
fn input(script_pubkey: ScriptBuf) -> (TxIn, psbt::Input) {
    let funding_out = TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey,
    };
    let funding_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![],
        output: vec![funding_out.clone()],
    };
    let txin = TxIn {
        previous_output: OutPoint {
            txid: funding_tx.compute_txid(),
            vout: 0,
        },
        script_sig: ScriptBuf::new(),
        sequence: Sequence::MAX,
        witness: Witness::new(),
    };
    let input = psbt::Input {
        non_witness_utxo: Some(funding_tx),
        witness_utxo: Some(funding_out),
        ..Default::default()
    };
    (txin, input)
}

/// The attacker's P2WPKH coin, carrying a valid Taproot key origin of ours.
fn p2wpkh_with_our_tap_key(secp: &Secp256k1<All>) -> (TxIn, psbt::Input) {
    let (theirs, their_fp, their_path) = key(secp, ATTACKER, "m/84'/1'/0'/0/0");
    let (ours, our_fp, our_path) = key(secp, DEVICE, "m/86'/1'/0'/0/0");
    let (txin, mut input) =
        input(Address::p2wpkh(&CompressedPublicKey(theirs), NETWORK).script_pubkey());
    input
        .bip32_derivation
        .insert(theirs, (their_fp, their_path));
    input
        .tap_key_origins
        .insert(ours.x_only_public_key().0, (vec![], (our_fp, our_path)));
    (txin, input)
}

/// The attacker's P2TR coin, carrying a valid BIP-32 derivation of ours.
fn p2tr_with_our_bip32_key(secp: &Secp256k1<All>) -> (TxIn, psbt::Input) {
    let (theirs, their_fp, their_path) = key(secp, ATTACKER, "m/86'/1'/0'/0/0");
    let (ours, our_fp, our_path) = key(secp, DEVICE, "m/84'/1'/0'/0/0");
    let their_x_only = theirs.x_only_public_key().0;
    let (txin, mut input) = input(Address::p2tr(secp, their_x_only, None, NETWORK).script_pubkey());
    input.tap_internal_key = Some(their_x_only);
    input
        .tap_key_origins
        .insert(their_x_only, (vec![], (their_fp, their_path)));
    input.bip32_derivation.insert(ours, (our_fp, our_path));
    (txin, input)
}

/// A PSBT spending `inputs` to one of the attacker's addresses.
fn psbt_spending(inputs: Vec<(TxIn, psbt::Input)>) -> Psbt {
    let secp = Secp256k1::new();
    let (payee, _, _) = key(&secp, ATTACKER, "m/84'/1'/0'/0/1");
    let (txins, inputs): (Vec<_>, Vec<_>) = inputs.into_iter().unzip();
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: txins,
        output: vec![TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: Address::p2wpkh(&CompressedPublicKey(payee), NETWORK).script_pubkey(),
        }],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    psbt.inputs = inputs;
    psbt.outputs = vec![psbt::Output::default()];
    psbt
}

fn validate_as_device(psbt: &Psbt) -> Result<TransactionDetails, Error> {
    validate(
        &Secp256k1::new(),
        &master(DEVICE),
        psbt,
        NETWORK,
        ValidationOptions::default(),
    )
}

#[test]
fn key_in_the_other_map_does_not_make_an_input_ours() {
    let secp = Secp256k1::new();
    for decoy in [
        p2wpkh_with_our_tap_key(&secp),
        p2tr_with_our_bip32_key(&secp),
    ] {
        let result = validate_as_device(&psbt_spending(vec![decoy]));
        assert!(matches!(result, Err(Error::CantSign(_))), "{result:?}");
    }
}

#[test]
fn decoy_input_is_not_listed_next_to_a_real_one() {
    let secp = Secp256k1::new();
    let (ours, our_fp, our_path) = key(&secp, DEVICE, "m/84'/1'/0'/0/0");
    let our_address = Address::p2wpkh(&CompressedPublicKey(ours), NETWORK);
    let (txin, mut input) = input(our_address.script_pubkey());
    input.bip32_derivation.insert(ours, (our_fp, our_path));

    let psbt = psbt_spending(vec![(txin, input), p2wpkh_with_our_tap_key(&secp)]);
    let details = validate_as_device(&psbt).expect("our own input must validate");
    assert_eq!(details.inputs.len(), 1);
    assert_eq!(details.inputs[0].address, our_address);
}

/// A coin of ours locked by a script no validator handles (bare P2PK) can't
/// be checked, so it is refused instead of being counted as ours.
#[test]
fn our_key_on_an_unsupported_script_is_rejected() {
    let secp = Secp256k1::new();
    let (ours, our_fp, our_path) = key(&secp, DEVICE, "m/84'/1'/0'/0/0");
    let (txin, mut input) = input(ScriptBuf::new_p2pk(&BitcoinPublicKey::new(ours)));
    input.bip32_derivation.insert(ours, (our_fp, our_path));

    let result = validate_as_device(&psbt_spending(vec![(txin, input)]));
    assert!(
        matches!(result, Err(Error::UnknownOutputScript { index: 0 })),
        "{result:?}"
    );
}
