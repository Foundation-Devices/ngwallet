mod utils;

///PSBT input-validation
#[cfg(test)]
mod psbt_security_tests {
    use bdk_wallet::bitcoin::absolute::LockTime;
    use bdk_wallet::bitcoin::bip32::{DerivationPath, Fingerprint, Xpriv, Xpub};
    use bdk_wallet::bitcoin::psbt;
    use bdk_wallet::bitcoin::psbt::Psbt;
    use bdk_wallet::bitcoin::secp256k1::{All, PublicKey, Secp256k1};
    use bdk_wallet::bitcoin::transaction::Version;
    use bdk_wallet::bitcoin::{
        Address, Amount, CompressedPublicKey, Network, OutPoint, ScriptBuf, Sequence, Transaction,
        TxIn, TxOut, Txid, Witness, hashes::Hash as _, taproot::TapNodeHash,
    };
    use ngwallet::psbt::{Error, OutputKind, ValidationOptions, validate};
    use std::str::FromStr;

    const TEST_MASTER_XPRIV: &str = "tprv8ZgxMBicQKsPeLx4U7UmbcYU5VhS4BRxv86o1gNqNqxEEJL47F9ZZhvBi1EVbKPmmFYnTEZ6uArarK6zZyrZf7mSyWZRAuNKQp4dHfxBdMM";
    const STRICT: ValidationOptions<'static> = ValidationOptions {
        registered_multisig: None,
        trust_witness_utxo: false,
    };
    const TRUSTING: ValidationOptions<'static> = ValidationOptions {
        registered_multisig: None,
        trust_witness_utxo: true,
    };

    fn test_secp() -> Secp256k1<All> {
        Secp256k1::new()
    }

    fn test_master_key() -> Xpriv {
        Xpriv::from_str(TEST_MASTER_XPRIV).unwrap()
    }

    fn derive_test_key(
        secp: &Secp256k1<All>,
        path_str: &str,
    ) -> (PublicKey, DerivationPath, Fingerprint) {
        let master = test_master_key();
        let fp = master.fingerprint(secp);
        let path: DerivationPath = path_str.parse().unwrap();
        let child = master.derive_priv(secp, &path).unwrap();
        let xpub = Xpub::from_priv(secp, &child);
        (xpub.public_key, path, fp)
    }

    fn dummy_txin(txid: Txid) -> TxIn {
        TxIn {
            previous_output: OutPoint { txid, vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }
    }

    /// Build a minimal unsigned tx spending from `txid:0` with one OP_RETURN output.
    fn dummy_unsigned_tx(txid: Txid) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![dummy_txin(txid)],
            output: vec![TxOut {
                value: Amount::from_sat(99_000),
                script_pubkey: ScriptBuf::new_op_return([]),
            }],
        }
    }

    /// Build a previous transaction whose output[0] is `txout`, and return
    /// the (prev_tx, computed_txid) pair.
    fn prev_tx_with_output(txout: TxOut) -> (Transaction, Txid) {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: vec![txout],
        };
        let txid = tx.compute_txid();
        (tx, txid)
    }

    //witness_utxo/non_witness_utxo consistency

    #[test]
    fn psbt_rejects_forged_witness_utxo_value() {
        // The on-chain output pays 1 000 sat, but witness_utxo claims 999 999.
        let secp = test_secp();
        let master = test_master_key();
        let (pk, path, fp) = derive_test_key(&secp, "m/84'/1'/0'/0/0");

        let address = Address::p2wpkh(&CompressedPublicKey(pk), Network::Testnet);
        let real_txout = TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: address.script_pubkey(),
        };
        let forged_txout = TxOut {
            value: Amount::from_sat(999_999), // inflated
            script_pubkey: address.script_pubkey(),
        };

        let (prev_tx, txid) = prev_tx_with_output(real_txout);
        let unsigned_tx = dummy_unsigned_tx(txid);
        let mut psbt = Psbt::from_unsigned_tx(unsigned_tx).unwrap();

        let mut inp = psbt::Input {
            non_witness_utxo: Some(prev_tx),
            witness_utxo: Some(forged_txout),
            ..Default::default()
        };
        inp.bip32_derivation.insert(pk, (fp, path));
        psbt.inputs = vec![inp];

        assert!(
            matches!(
                validate(&secp, &master, &psbt, Network::Testnet, STRICT),
                Err(Error::FraudulentInput { index: 0 })
            ),
            "forged witness_utxo value must be rejected"
        );
    }

    #[test]
    fn psbt_rejects_forged_witness_utxo_script() {
        // The on-chain output pays to our address, but witness_utxo uses a
        // different script at the same value.
        let secp = test_secp();
        let master = test_master_key();
        let (pk, path, fp) = derive_test_key(&secp, "m/84'/1'/0'/0/0");

        let address = Address::p2wpkh(&CompressedPublicKey(pk), Network::Testnet);
        let real_txout = TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: address.script_pubkey(),
        };
        let forged_txout = TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new_op_return([0x42]), // wrong script
        };

        let (prev_tx, txid) = prev_tx_with_output(real_txout);
        let unsigned_tx = dummy_unsigned_tx(txid);
        let mut psbt = Psbt::from_unsigned_tx(unsigned_tx).unwrap();

        let mut inp = psbt::Input {
            non_witness_utxo: Some(prev_tx),
            witness_utxo: Some(forged_txout),
            ..Default::default()
        };
        inp.bip32_derivation.insert(pk, (fp, path));
        psbt.inputs = vec![inp];

        assert!(
            matches!(
                validate(&secp, &master, &psbt, Network::Testnet, STRICT),
                Err(Error::FraudulentInput { index: 0 })
            ),
            "forged witness_utxo script must be rejected"
        );
    }

    #[test]
    fn psbt_accepts_consistent_funding_pair() {
        // When witness_utxo and non_witness_utxo agree, validate must not
        let secp = test_secp();
        let master = test_master_key();
        let (pk, path, fp) = derive_test_key(&secp, "m/84'/1'/0'/0/0");

        let address = Address::p2wpkh(&CompressedPublicKey(pk), Network::Testnet);
        let txout = TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: address.script_pubkey(),
        };

        let (prev_tx, txid) = prev_tx_with_output(txout.clone());
        let unsigned_tx = dummy_unsigned_tx(txid);
        let mut psbt = Psbt::from_unsigned_tx(unsigned_tx).unwrap();

        let mut inp = psbt::Input {
            non_witness_utxo: Some(prev_tx),
            witness_utxo: Some(txout), // identical — consistent
            ..Default::default()
        };
        inp.bip32_derivation.insert(pk, (fp, path));
        psbt.inputs = vec![inp];

        let result = validate(&secp, &master, &psbt, Network::Testnet, STRICT);
        assert!(
            !matches!(result, Err(Error::FraudulentInput { index: 0 })),
            "consistent funding pair must not be rejected as fraudulent, got: {result:?}"
        );
    }

    #[test]
    fn psbt_cross_map_decoys_are_external() {
        let secp = test_secp();
        let master = test_master_key();
        let (input_pk, input_path, fp) = derive_test_key(&secp, "m/84'/1'/0'/0/0");
        let input_out = TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: Address::p2wpkh(&CompressedPublicKey(input_pk), Network::Testnet)
                .script_pubkey(),
        };
        let (prev_tx, txid) = prev_tx_with_output(input_out.clone());

        let validate_output = |txout, output| {
            let mut unsigned_tx = dummy_unsigned_tx(txid);
            unsigned_tx.output[0] = txout;
            let mut psbt = Psbt::from_unsigned_tx(unsigned_tx).unwrap();
            psbt.inputs[0] = psbt::Input {
                non_witness_utxo: Some(prev_tx.clone()),
                witness_utxo: Some(input_out.clone()),
                bip32_derivation: [(input_pk, (fp, input_path.clone()))].into(),
                ..Default::default()
            };
            psbt.outputs[0] = output;

            let details = validate(&secp, &master, &psbt, Network::Testnet, STRICT).unwrap();
            assert!(matches!(details.outputs[0].kind, OutputKind::External(_)));
            assert_eq!(details.display_total(), Amount::from_sat(99_000));
        };

        let attacker = Xpriv::new_master(Network::Testnet, &[42; 32]).unwrap();
        let attacker_fp = attacker.fingerprint(&secp);

        let tap_path: DerivationPath = "m/86'/1'/0'/1/0".parse().unwrap();
        let tap_key = Xpub::from_priv(&secp, &attacker.derive_priv(&secp, &tap_path).unwrap())
            .public_key
            .x_only_public_key()
            .0;
        validate_output(
            TxOut {
                value: Amount::from_sat(99_000),
                script_pubkey: Address::p2tr(&secp, tap_key, None, Network::Testnet)
                    .script_pubkey(),
            },
            psbt::Output {
                bip32_derivation: [(input_pk, (fp, input_path.clone()))].into(),
                tap_key_origins: [(tap_key, (vec![], (attacker_fp, tap_path)))].into(),
                ..Default::default()
            },
        );

        let (tap_decoy, tap_decoy_path, _) = derive_test_key(&secp, "m/86'/1'/0'/1/0");
        let tap_decoy = tap_decoy.x_only_public_key().0;
        let segwit_path: DerivationPath = "m/84'/1'/0'/1/0".parse().unwrap();
        let segwit_key =
            Xpub::from_priv(&secp, &attacker.derive_priv(&secp, &segwit_path).unwrap()).public_key;
        validate_output(
            TxOut {
                value: Amount::from_sat(99_000),
                script_pubkey: Address::p2wpkh(&CompressedPublicKey(segwit_key), Network::Testnet)
                    .script_pubkey(),
            },
            psbt::Output {
                bip32_derivation: [(segwit_key, (attacker_fp, segwit_path))].into(),
                tap_key_origins: [(tap_decoy, (vec![], (fp, tap_decoy_path)))].into(),
                ..Default::default()
            },
        );
    }

    // non-taproot inputs require non_witness_utxo unless witness_utxo is trusted

    #[test]
    fn psbt_rejects_p2wpkh_with_spurious_taproot_metadata() {
        let secp = test_secp();
        let master = test_master_key();
        let (pk, path, fp) = derive_test_key(&secp, "m/84'/1'/0'/0/0");

        let address = Address::p2wpkh(&CompressedPublicKey(pk), Network::Testnet);
        let fake_txid =
            Txid::from_str("1212121212121212121212121212121212121212121212121212121212121212")
                .unwrap();
        let mut psbt = Psbt::from_unsigned_tx(dummy_unsigned_tx(fake_txid)).unwrap();
        let mut input = psbt::Input {
            witness_utxo: Some(TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: address.script_pubkey(),
            }),
            tap_merkle_root: Some(TapNodeHash::all_zeros()),
            ..Default::default()
        };
        input.bip32_derivation.insert(pk, (fp, path));
        psbt.inputs = vec![input];

        assert!(matches!(
            validate(&secp, &master, &psbt, Network::Testnet, STRICT),
            Err(Error::UntrustedWitnessUtxo { index: 0 })
        ));
        assert!(validate(&secp, &master, &psbt, Network::Testnet, TRUSTING).is_ok());
    }

    #[test]
    fn psbt_accepts_p2tr_without_non_witness_utxo() {
        let secp = test_secp();
        let master = test_master_key();
        let (pk, path, fp) = derive_test_key(&secp, "m/86'/1'/0'/0/0");

        let x_only_pk = pk.x_only_public_key().0;
        let address = Address::p2tr(&secp, x_only_pk, None, Network::Testnet);
        let fake_txid =
            Txid::from_str("5656565656565656565656565656565656565656565656565656565656565656")
                .unwrap();
        let mut psbt = Psbt::from_unsigned_tx(dummy_unsigned_tx(fake_txid)).unwrap();
        let mut input = psbt::Input {
            witness_utxo: Some(TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: address.script_pubkey(),
            }),
            tap_internal_key: Some(x_only_pk),
            ..Default::default()
        };
        input
            .tap_key_origins
            .insert(x_only_pk, (vec![], (fp, path)));
        psbt.inputs = vec![input];

        assert!(validate(&secp, &master, &psbt, Network::Testnet, STRICT).is_ok());

        psbt.inputs[0].tap_internal_key = None;
        psbt.inputs[0].tap_merkle_root = Some(TapNodeHash::all_zeros());
        assert!(validate(&secp, &master, &psbt, Network::Testnet, STRICT).is_ok());
    }

    #[test]
    fn psbt_rejects_p2tr_without_taproot_signing_metadata() {
        let secp = test_secp();
        let master = test_master_key();
        let (pk, path, fp) = derive_test_key(&secp, "m/86'/1'/0'/0/0");

        let x_only_pk = pk.x_only_public_key().0;
        let address = Address::p2tr(&secp, x_only_pk, None, Network::Testnet);
        let fake_txid =
            Txid::from_str("7878787878787878787878787878787878787878787878787878787878787878")
                .unwrap();
        let mut psbt = Psbt::from_unsigned_tx(dummy_unsigned_tx(fake_txid)).unwrap();
        let mut input = psbt::Input {
            witness_utxo: Some(TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: address.script_pubkey(),
            }),
            ..Default::default()
        };
        input
            .tap_key_origins
            .insert(x_only_pk, (vec![], (fp, path)));
        psbt.inputs = vec![input];

        assert!(matches!(
            validate(&secp, &master, &psbt, Network::Testnet, STRICT),
            Err(Error::UntrustedWitnessUtxo { index: 0 })
        ));
    }

    #[test]
    fn psbt_rejects_foreign_input_without_non_witness_utxo() {
        let secp = test_secp();
        let master = test_master_key();
        let (pk, path, fp) = derive_test_key(&secp, "m/84'/1'/0'/0/0");

        let address = Address::p2wpkh(&CompressedPublicKey(pk), Network::Testnet);
        let funding_out = TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: address.script_pubkey(),
        };
        let (prev_tx, txid) = prev_tx_with_output(funding_out.clone());
        let mut unsigned_tx = dummy_unsigned_tx(txid);
        unsigned_tx.input.push(dummy_txin(
            Txid::from_str("9090909090909090909090909090909090909090909090909090909090909090")
                .unwrap(),
        ));
        let mut psbt = Psbt::from_unsigned_tx(unsigned_tx).unwrap();
        psbt.inputs[0] = psbt::Input {
            non_witness_utxo: Some(prev_tx),
            witness_utxo: Some(funding_out),
            bip32_derivation: [(pk, (fp, path))].into(),
            ..Default::default()
        };
        psbt.inputs[1].witness_utxo = Some(TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: ScriptBuf::new(),
        });

        assert!(matches!(
            validate(&secp, &master, &psbt, Network::Testnet, STRICT),
            Err(Error::UntrustedWitnessUtxo { index: 1 })
        ));
        assert!(validate(&secp, &master, &psbt, Network::Testnet, TRUSTING).is_ok());
    }

    /// A PSBT that spends `ours` with its previous transaction, and `foreign` without it.
    fn psbt_with_foreign_input(
        (funding_out, our_input): (TxOut, psbt::Input),
        (foreign_out, foreign_input): (TxOut, psbt::Input),
    ) -> Psbt {
        let (prev_tx, txid) = prev_tx_with_output(funding_out.clone());
        let mut unsigned_tx = dummy_unsigned_tx(txid);
        unsigned_tx.input.push(dummy_txin(
            Txid::from_str("9090909090909090909090909090909090909090909090909090909090909090")
                .unwrap(),
        ));
        let mut psbt = Psbt::from_unsigned_tx(unsigned_tx).unwrap();
        psbt.inputs[0] = psbt::Input {
            non_witness_utxo: Some(prev_tx),
            witness_utxo: Some(funding_out),
            ..our_input
        };
        psbt.inputs[1] = psbt::Input {
            witness_utxo: Some(foreign_out),
            ..foreign_input
        };
        psbt
    }

    fn our_p2wpkh_input(secp: &Secp256k1<All>) -> (TxOut, psbt::Input) {
        let (pk, path, fp) = derive_test_key(secp, "m/84'/1'/0'/0/0");
        let address = Address::p2wpkh(&CompressedPublicKey(pk), Network::Testnet);
        (
            TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: address.script_pubkey(),
            },
            psbt::Input {
                bip32_derivation: [(pk, (fp, path))].into(),
                ..Default::default()
            },
        )
    }

    fn our_p2tr_input(secp: &Secp256k1<All>) -> (TxOut, psbt::Input) {
        let (pk, path, fp) = derive_test_key(secp, "m/86'/1'/0'/0/0");
        let x_only_pk = pk.x_only_public_key().0;
        let address = Address::p2tr(secp, x_only_pk, None, Network::Testnet);
        (
            TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: address.script_pubkey(),
            },
            psbt::Input {
                tap_internal_key: Some(x_only_pk),
                tap_key_origins: [(x_only_pk, (vec![], (fp, path)))].into(),
                ..Default::default()
            },
        )
    }

    /// Foreign inputs that bdk_wallet doesn't ask the previous transaction of: finalized or
    /// Taproot ones.
    fn exempt_foreign_inputs(secp: &Secp256k1<All>) -> [(TxOut, psbt::Input); 4] {
        let key = Xpriv::new_master(Network::Testnet, &[42; 32]).unwrap();
        let pk = Xpub::from_priv(secp, &key).public_key;
        let x_only_pk = pk.x_only_public_key().0;
        let p2wpkh = TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: Address::p2wpkh(&CompressedPublicKey(pk), Network::Testnet)
                .script_pubkey(),
        };
        let p2tr = TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: Address::p2tr(secp, x_only_pk, None, Network::Testnet).script_pubkey(),
        };
        [
            (
                p2wpkh.clone(),
                psbt::Input {
                    final_script_sig: Some(ScriptBuf::new()),
                    ..Default::default()
                },
            ),
            (
                p2wpkh,
                psbt::Input {
                    final_script_witness: Some(Witness::from_slice(&[[0u8; 1]])),
                    ..Default::default()
                },
            ),
            (
                p2tr.clone(),
                psbt::Input {
                    tap_internal_key: Some(x_only_pk),
                    ..Default::default()
                },
            ),
            (
                p2tr,
                psbt::Input {
                    tap_merkle_root: Some(TapNodeHash::all_zeros()),
                    ..Default::default()
                },
            ),
        ]
    }

    #[test]
    fn psbt_ecdsa_signing_needs_every_previous_transaction() {
        let secp = test_secp();
        let master = test_master_key();

        for foreign in exempt_foreign_inputs(&secp) {
            let foreign_out = foreign.0.clone();
            let mut psbt = psbt_with_foreign_input(our_p2wpkh_input(&secp), foreign);
            assert!(matches!(
                validate(&secp, &master, &psbt, Network::Testnet, STRICT),
                Err(Error::UntrustedWitnessUtxo { index: 1 })
            ));
            assert!(validate(&secp, &master, &psbt, Network::Testnet, TRUSTING).is_ok());

            // The order of the inputs makes no difference.
            let mut reversed = psbt.clone();
            reversed.unsigned_tx.input.reverse();
            reversed.inputs.reverse();
            assert!(matches!(
                validate(&secp, &master, &reversed, Network::Testnet, STRICT),
                Err(Error::UntrustedWitnessUtxo { index: 0 })
            ));

            let (prev_tx, txid) = prev_tx_with_output(foreign_out);
            psbt.unsigned_tx.input[1].previous_output.txid = txid;
            psbt.inputs[1].non_witness_utxo = Some(prev_tx);
            assert!(validate(&secp, &master, &psbt, Network::Testnet, STRICT).is_ok());
        }
    }

    #[test]
    fn psbt_taproot_signing_accepts_exempt_foreign_inputs() {
        let secp = test_secp();
        let master = test_master_key();

        for foreign in exempt_foreign_inputs(&secp) {
            let psbt = psbt_with_foreign_input(our_p2tr_input(&secp), foreign);
            assert!(validate(&secp, &master, &psbt, Network::Testnet, STRICT).is_ok());
        }
    }

    #[test]
    fn psbt_rejects_p2pkh_without_non_witness_utxo() {
        let secp = test_secp();
        let master = test_master_key();
        let (pk, path, fp) = derive_test_key(&secp, "m/44'/1'/0'/0/0");

        let address = Address::p2pkh(CompressedPublicKey(pk), Network::Testnet);
        let funding_out = TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: address.script_pubkey(),
        };

        let fake_txid =
            Txid::from_str("abababababababababababababababababababababababababababababababab")
                .unwrap();
        let unsigned_tx = dummy_unsigned_tx(fake_txid);
        let mut psbt = Psbt::from_unsigned_tx(unsigned_tx).unwrap();

        let mut inp = psbt::Input {
            witness_utxo: Some(funding_out), // no non_witness_utxo
            ..Default::default()
        };
        inp.bip32_derivation.insert(pk, (fp, path));
        psbt.inputs = vec![inp];

        assert!(
            matches!(
                validate(&secp, &master, &psbt, Network::Testnet, TRUSTING),
                Err(Error::MissingNonWitnessUtxo { index: 0 })
            ),
            "P2PKH input without non_witness_utxo must be rejected"
        );
    }

    //P2WSH script hash binding

    #[test]
    fn psbt_rejects_p2wsh_wrong_witness_script_hash() {
        let secp = test_secp();
        let master = test_master_key();
        let (pk, path, fp) = derive_test_key(&secp, "m/48'/1'/0'/2'/0/0");

        let real_witness_script = {
            use bdk_wallet::bitcoin::opcodes::all::{OP_CHECKMULTISIG, OP_PUSHNUM_1};
            use bdk_wallet::bitcoin::script::Builder;
            Builder::new()
                .push_opcode(OP_PUSHNUM_1)
                .push_key(&bdk_wallet::bitcoin::PublicKey::new(pk))
                .push_opcode(OP_PUSHNUM_1)
                .push_opcode(OP_CHECKMULTISIG)
                .into_script()
        };
        let real_spk = ScriptBuf::new_p2wsh(&real_witness_script.wscript_hash());

        let funding_out = TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: real_spk,
        };
        let (prev_tx, txid) = prev_tx_with_output(funding_out.clone());
        let unsigned_tx = dummy_unsigned_tx(txid);
        let mut psbt = Psbt::from_unsigned_tx(unsigned_tx).unwrap();

        let mut inp = psbt::Input {
            non_witness_utxo: Some(prev_tx),
            witness_utxo: Some(funding_out),
            witness_script: Some(ScriptBuf::new()), // wrong — empty script
            ..Default::default()
        };
        inp.bip32_derivation.insert(pk, (fp, path));
        psbt.inputs = vec![inp];

        assert!(
            matches!(
                validate(&secp, &master, &psbt, Network::Testnet, STRICT),
                Err(Error::FraudulentInput { index: 0 })
            ),
            "P2WSH witness_script hash mismatch must be rejected"
        );
    }

    // P2SH-P2WSH script hash binding

    #[test]
    fn psbt_rejects_p2sh_wrong_redeem_script_hash() {
        let secp = test_secp();
        let master = test_master_key();
        let (pk, path, fp) = derive_test_key(&secp, "m/48'/1'/0'/1'/0/0");

        let witness_script = {
            use bdk_wallet::bitcoin::opcodes::all::{OP_CHECKMULTISIG, OP_PUSHNUM_1};
            use bdk_wallet::bitcoin::script::Builder;
            Builder::new()
                .push_opcode(OP_PUSHNUM_1)
                .push_key(&bdk_wallet::bitcoin::PublicKey::new(pk))
                .push_opcode(OP_PUSHNUM_1)
                .push_opcode(OP_CHECKMULTISIG)
                .into_script()
        };
        let real_redeem_script = ScriptBuf::new_p2wsh(&witness_script.wscript_hash());
        let real_p2sh_spk = ScriptBuf::new_p2sh(&real_redeem_script.script_hash());
        let forged_redeem_script = ScriptBuf::new_p2wsh(&ScriptBuf::new().wscript_hash()); // different hash

        let funding_out = TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: real_p2sh_spk,
        };
        let (prev_tx, txid) = prev_tx_with_output(funding_out.clone());
        let unsigned_tx = dummy_unsigned_tx(txid);
        let mut psbt = Psbt::from_unsigned_tx(unsigned_tx).unwrap();

        let mut inp = psbt::Input {
            non_witness_utxo: Some(prev_tx),
            witness_utxo: Some(funding_out),
            redeem_script: Some(forged_redeem_script),
            witness_script: Some(witness_script),
            ..Default::default()
        };
        inp.bip32_derivation.insert(pk, (fp, path));
        psbt.inputs = vec![inp];

        assert!(
            matches!(
                validate(&secp, &master, &psbt, Network::Testnet, STRICT),
                Err(Error::FraudulentInput { index: 0 })
            ),
            "P2SH redeem_script hash mismatch must be rejected"
        );
    }

    #[test]
    fn psbt_rejects_p2sh_p2wsh_wrong_witness_script_hash() {
        let secp = test_secp();
        let master = test_master_key();
        let (pk, path, fp) = derive_test_key(&secp, "m/48'/1'/0'/1'/0/0");

        let real_witness_script = {
            use bdk_wallet::bitcoin::opcodes::all::{OP_CHECKMULTISIG, OP_PUSHNUM_1};
            use bdk_wallet::bitcoin::script::Builder;
            Builder::new()
                .push_opcode(OP_PUSHNUM_1)
                .push_key(&bdk_wallet::bitcoin::PublicKey::new(pk))
                .push_opcode(OP_PUSHNUM_1)
                .push_opcode(OP_CHECKMULTISIG)
                .into_script()
        };
        let real_redeem_script = ScriptBuf::new_p2wsh(&real_witness_script.wscript_hash());
        let real_p2sh_spk = ScriptBuf::new_p2sh(&real_redeem_script.script_hash());

        let funding_out = TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: real_p2sh_spk,
        };
        let (prev_tx, txid) = prev_tx_with_output(funding_out.clone());
        let unsigned_tx = dummy_unsigned_tx(txid);
        let mut psbt = Psbt::from_unsigned_tx(unsigned_tx).unwrap();

        let mut inp = psbt::Input {
            non_witness_utxo: Some(prev_tx),
            witness_utxo: Some(funding_out),
            redeem_script: Some(real_redeem_script), // correct outer binding
            witness_script: Some(ScriptBuf::new()),  // wrong inner — empty
            ..Default::default()
        };
        inp.bip32_derivation.insert(pk, (fp, path));
        psbt.inputs = vec![inp];

        assert!(
            matches!(
                validate(&secp, &master, &psbt, Network::Testnet, STRICT),
                Err(Error::FraudulentInput { index: 0 })
            ),
            "P2SH-P2WSH witness_script hash mismatch must be rejected"
        );
    }
}

#[cfg(test)]
#[cfg(feature = "envoy")]
mod spend_tests {
    use crate::utils::tests_util;
    use bdk_wallet::bitcoin::opcodes::all::OP_CHECKMULTISIG;
    use bdk_wallet::bitcoin::script::Builder;
    use bdk_wallet::bitcoin::{Address, Amount, Psbt, PublicKey, ScriptBuf};
    use bdk_wallet::coin_selection::InsufficientFunds;
    use bdk_wallet::error::CreateTxError;
    use bdk_wallet::rusqlite::Connection;
    use bdk_wallet::test_utils::{insert_seen_at, insert_tx};
    use ngwallet::account::NgAccount;
    use ngwallet::rbf::BumpFeeError;
    use ngwallet::send::{
        DraftTransaction, FeeRateSatPerKvb, TransactionComposeError, TransactionParams,
    };
    use ngwallet::transaction::{BitcoinTransaction, Output};
    use std::str::FromStr;

    use crate::utils::tests_util::get_ng_hot_wallet;

    #[test]
    fn test_max_fee_calc() {
        let mut account = get_ng_hot_wallet();
        tests_util::add_funds_to_wallet(&mut account);
        let params = TransactionParams {
            address: "tb1pspfcrvz538vvj9f9gfkd85nu5ty98zw9y5e302kha6zurv6vg07s8z7a8w".to_string(),
            amount: 2003,
            fee_rate: FeeRateSatPerKvb(1000), // 1 sat/vB in sat/kvB
            selected_outputs: vec![],
            note: Some("not a note".to_string()),
            tag: Some("hello".to_string()),
            do_not_spend_change: false,
        };
        let draft = account.get_max_fee(params.clone()).unwrap();
        assert_eq!(draft.max_fee_rate, FeeRateSatPerKvb(553_828)); // 138_457 sat/kwu * 4 = sat/kvB
        assert_eq!(draft.min_fee_rate, FeeRateSatPerKvb(1000)); // 1 sat/vB in sat/kvB
        check_draft_tx_match_params(draft.draft_transaction.clone(), params.clone());
    }

    #[test]
    fn test_compose_psbt() {
        let mut account = get_ng_hot_wallet();
        tests_util::add_funds_to_wallet(&mut account);
        let params = TransactionParams {
            address: "tb1pspfcrvz538vvj9f9gfkd85nu5ty98zw9y5e302kha6zurv6vg07s8z7a8w".to_string(),
            amount: 4000,
            fee_rate: FeeRateSatPerKvb(2000), // 2 sat/vB in sat/kvB
            selected_outputs: vec![],
            note: Some("not a note".to_string()),
            tag: Some("hello".to_string()),
            do_not_spend_change: false,
        };
        let draft = account.compose_psbt(params.clone()).unwrap();
        check_draft_tx_match_params(draft, params.clone());
    }

    #[test]
    #[cfg(feature = "envoy")]
    fn test_check_compose_increment_index() {
        let mut account = get_ng_hot_wallet();
        tests_util::add_funds_to_wallet(&mut account);
        let initial_indexes = account.get_derivation_index();
        let params = TransactionParams {
            address: "tb1pspfcrvz538vvj9f9gfkd85nu5ty98zw9y5e302kha6zurv6vg07s8z7a8w".to_string(),
            amount: 1000,
            fee_rate: FeeRateSatPerKvb(2000), // 2 sat/vB in sat/kvB
            selected_outputs: vec![],
            note: Some("not a note".to_string()),
            tag: Some("hello".to_string()),
            do_not_spend_change: false,
        };
        let draft = account.compose_psbt(params.clone()).unwrap();
        check_draft_tx_match_params(draft, params.clone());
        let draft = account.compose_psbt(params.clone()).unwrap();
        check_draft_tx_match_params(draft, params.clone());
        account.persist().unwrap();
        let post_compose_indexes = account.get_derivation_index();
        assert_eq!(initial_indexes, post_compose_indexes);
    }

    #[test]
    fn test_address_formats() {
        let mut account = get_ng_hot_wallet();
        tests_util::add_funds_to_wallet(&mut account);

        let test_addresses = vec![
            "TB1QG6EPY90XX0HVHEGETCX7T8PMWA5YDP4SEEAN6Q", // uppercase bech32
            "tb1qg6epy90xx0hvhegetcx7t8pmwa5ydp4seean6q", // lowercase bech32
            "mxq7YK9GRJ5HjB9JqTThpAaJqwZ5D6KYtP",         // legacy P2PKH
            "tb1pspfcrvz538vvj9f9gfkd85nu5ty98zw9y5e302kha6zurv6vg07s8z7a8w", // taproot
            "2N3pSqDGfk16FrS91bXZi63Ns4VoeWnzQQf",        // p2sh
        ];

        for address in test_addresses {
            test_address_compose(&mut account, address);
        }
    }

    fn test_address_compose(account: &mut NgAccount<Connection>, address: &str) {
        let initial_indexes = account.get_derivation_index();
        let params = TransactionParams {
            address: address.to_string(),
            amount: 1000,
            fee_rate: FeeRateSatPerKvb(2000), // 2 sat/vB in sat/kvB
            selected_outputs: vec![],
            note: Some("not a note".to_string()),
            tag: Some("hello".to_string()),
            do_not_spend_change: false,
        };

        let draft = account.compose_psbt(params.clone()).unwrap();
        let transaction = draft.transaction.clone();
        check_draft_tx_match_params(draft, params.clone());

        let draft = account.compose_psbt(params.clone()).unwrap();
        check_draft_tx_match_params(draft, params.clone());

        account.persist().unwrap();
        let post_compose_indexes = account.get_derivation_index();

        // Verify derivation indexes remain unchanged,
        assert_eq!(initial_indexes, post_compose_indexes);

        // verify transaction properties
        assert_eq!(transaction.amount, -1000);
        assert_eq!(transaction.address, address);
        assert_eq!(transaction.note, params.note);
        assert_eq!(transaction.get_change_tag(), params.tag);
    }

    #[test]
    #[cfg(feature = "envoy")]
    fn test_rbf() {
        let mut account = get_ng_hot_wallet();
        tests_util::add_funds_wallet_with_unconfirmed(&mut account);
        let transactions = account.transactions().unwrap();
        let unconfirmed_tx = transactions
            .iter()
            .find(|tx| tx.confirmations == 0)
            .unwrap();
        let rbf_max_result = account
            .get_max_bump_fee(vec![], unconfirmed_tx.clone())
            .expect("Failed to get max bump fee");

        assert_eq!(rbf_max_result.max_fee_rate, FeeRateSatPerKvb(126_896)); // 31_724 sat/kwu * 4 = sat/kvB
        assert!(unconfirmed_tx.fee_rate < rbf_max_result.min_fee_rate);
        //
    }

    // Sends the outputs from the coordinator wallet and returns the unconfirmed
    // transaction as the account lists it.
    fn send_unconfirmed(
        account: &NgAccount<Connection>,
        outputs: &[(ScriptBuf, u64)],
    ) -> BitcoinTransaction {
        let coordinator = account.get_coordinator_wallet();
        let mut wallet = coordinator.bdk_wallet.lock().unwrap();
        let mut builder = wallet.build_tx();
        for (script, amount) in outputs {
            builder.add_recipient(script.clone(), Amount::from_sat(*amount));
        }
        let mut psbt = builder.finish().unwrap();
        wallet.sign(&mut psbt, Default::default()).unwrap();
        let tx = psbt.extract_tx().unwrap();
        let txid = tx.compute_txid();
        insert_tx(&mut wallet, tx);
        insert_seen_at(&mut wallet, txid, 1);
        drop(wallet);

        account
            .transactions()
            .unwrap()
            .into_iter()
            .find(|tx| tx.tx_id == txid.to_string())
            .unwrap()
    }

    #[test]
    fn test_rbf_keeps_outputs_without_an_address() {
        let key: PublicKey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            .parse()
            .unwrap();
        let bare_multisig = Builder::new()
            .push_int(1)
            .push_key(&key)
            .push_key(&key)
            .push_int(2)
            .push_opcode(OP_CHECKMULTISIG)
            .into_script();
        let payment = Address::from_str(RECIPIENT)
            .unwrap()
            .assume_checked()
            .script_pubkey();

        for (script, amount, label) in [
            (ScriptBuf::new_op_return(b"note"), 0, "OP_RETURN"),
            (ScriptBuf::new_p2pk(&key), 1_000, "Unknown script"),
            (bare_multisig, 1_000, "Unknown script"),
        ] {
            let mut account = get_ng_hot_wallet();
            tests_util::add_funds_to_wallet(&mut account);
            let sent = send_unconfirmed(
                &account,
                &[(payment.clone(), 800), (script.clone(), amount)],
            );

            let bump = account.get_max_bump_fee(vec![], sent).unwrap();
            let draft = bump.draft_transaction;
            let tx = Psbt::deserialize(&draft.psbt).unwrap().unsigned_tx;
            assert!(
                tx.output
                    .iter()
                    .any(|o| o.script_pubkey == script && o.value.to_sat() == amount)
            );
            assert!(
                draft
                    .transaction
                    .outputs
                    .iter()
                    .any(|o| o.address == label && o.amount == amount)
            );
            // The draft shows the payment, whichever output the original is listed under.
            assert_eq!(draft.transaction.address, RECIPIENT);
            assert_eq!(draft.transaction.amount, -800);
        }
    }

    #[test]
    fn test_rbf_without_any_payment_address() {
        let mut account = get_ng_hot_wallet();
        tests_util::add_funds_to_wallet(&mut account);
        let sent = send_unconfirmed(&account, &[(ScriptBuf::new_op_return(b"note"), 0)]);

        let bump = account.get_max_bump_fee(vec![], sent).unwrap();
        assert_eq!(bump.draft_transaction.transaction.address, "OP_RETURN");
        assert_eq!(bump.draft_transaction.transaction.amount, 0);
    }

    //
    fn check_draft_tx_match_params(draft_transaction: DraftTransaction, params: TransactionParams) {
        let transaction = draft_transaction.transaction.clone();
        assert_eq!(transaction.address, params.address);
        assert_eq!(transaction.amount, -(params.amount as i64));
        assert_eq!(transaction.note, params.note);
        assert_eq!(transaction.get_change_tag(), params.tag);
    }

    // The ENV-3208 fixture funds two outputs of 76,000 and 25,000 sats. Coins excluded
    // by a lock or by an explicit selection must not shrink the eligible
    // balance a second time, or a fixed amount can turn into a sweep.
    const RECIPIENT: &str = "tb1pspfcrvz538vvj9f9gfkd85nu5ty98zw9y5e302kha6zurv6vg07s8z7a8w";

    fn utxo_with_amount(account: &NgAccount<Connection>, amount: u64) -> Output {
        account
            .utxos()
            .unwrap()
            .into_iter()
            .find(|o| o.amount == amount)
            .expect("fixture output")
    }

    fn account_with_locked_25k() -> NgAccount<Connection> {
        let mut account = get_ng_hot_wallet();
        tests_util::add_funds_to_wallet(&mut account);
        let locked = utxo_with_amount(&account, 25_000);
        account
            .set_do_not_spend(locked.get_id().as_str(), true)
            .unwrap();
        account
    }

    fn pay(amount: u64, selected_outputs: Vec<Output>) -> TransactionParams {
        TransactionParams {
            address: RECIPIENT.to_string(),
            amount,
            fee_rate: FeeRateSatPerKvb(1000),
            selected_outputs,
            note: None,
            tag: None,
            do_not_spend_change: false,
        }
    }

    #[test]
    fn test_compose_with_locked_coin_pays_the_requested_amount() {
        let account = account_with_locked_25k();
        // 76,000 eligible minus the locked 25,000 is the old, wrong balance:
        // requesting exactly that used to drain the whole eligible pool.
        for amount in [51_000, 60_000] {
            let draft = account.compose_psbt(pay(amount, vec![])).unwrap();
            assert_eq!(draft.transaction.amount, -(amount as i64));
        }
    }

    #[test]
    fn test_compose_with_selected_coin_pays_the_requested_amount() {
        let mut account = get_ng_hot_wallet();
        tests_util::add_funds_to_wallet(&mut account);
        let selected = utxo_with_amount(&account, 76_000);
        let draft = account.compose_psbt(pay(51_000, vec![selected])).unwrap();
        assert_eq!(draft.transaction.amount, -51_000);
    }

    #[test]
    fn test_compose_send_max_with_locked_coin_spends_only_eligible_funds() {
        let account = account_with_locked_25k();
        let draft = account.compose_psbt(pay(76_000, vec![])).unwrap();
        let sent = draft.transaction.amount.unsigned_abs();
        assert_eq!(sent + draft.transaction.fee, 76_000);
    }

    #[test]
    fn test_compose_above_eligible_balance_reports_true_funds() {
        let account = account_with_locked_25k();
        match account.compose_psbt(pay(76_001, vec![])) {
            Err(TransactionComposeError::CreateTxError(CreateTxError::CoinSelection(
                InsufficientFunds { available, needed },
            ))) => {
                assert_eq!(available.to_sat(), 76_000);
                assert_eq!(needed.to_sat(), 76_001);
            }
            other => panic!("expected insufficient funds, got {other:?}"),
        }
    }

    // Audit P2-01: a UTXO marked do_not_spend must never be spent, even when
    // the caller passes it explicitly in `selected_outputs`. Both the send
    // and RBF paths share this policy and must surface a dedicated error.

    #[test]
    fn test_compose_psbt_rejects_locked_selected_utxo() {
        let mut account = get_ng_hot_wallet();
        tests_util::add_funds_to_wallet(&mut account);

        let locked = account.utxos().unwrap()[0].clone();
        account
            .set_do_not_spend(locked.get_id().as_str(), true)
            .unwrap();
        let locked_live = account
            .utxos()
            .unwrap()
            .into_iter()
            .find(|o| o.get_id() == locked.get_id())
            .expect("locked utxo should still exist");
        assert!(locked_live.do_not_spend);

        let params = TransactionParams {
            address: "tb1pspfcrvz538vvj9f9gfkd85nu5ty98zw9y5e302kha6zurv6vg07s8z7a8w".to_string(),
            amount: 4000,
            fee_rate: FeeRateSatPerKvb(2000),
            selected_outputs: vec![locked_live.clone()],
            note: None,
            tag: None,
            do_not_spend_change: false,
        };
        match account.compose_psbt(params) {
            Err(TransactionComposeError::LockedUtxoSelected(ids)) => {
                assert_eq!(ids, vec![locked_live.get_id()]);
            }
            other => panic!("expected LockedUtxoSelected, got {other:?}"),
        }
    }

    // A caller cannot bypass the lock by zeroing `do_not_spend` on the
    // Output values it passes in `selected_outputs`. The wallet's live UTXO
    // set is the source of truth.
    #[test]
    fn test_compose_psbt_rejects_stale_unlocked_selected_utxo() {
        let mut account = get_ng_hot_wallet();
        tests_util::add_funds_to_wallet(&mut account);

        let locked_id = {
            let utxo = account.utxos().unwrap()[0].clone();
            account
                .set_do_not_spend(utxo.get_id().as_str(), true)
                .unwrap();
            utxo.get_id()
        };

        let mut stale = account
            .utxos()
            .unwrap()
            .into_iter()
            .find(|o| o.get_id() == locked_id)
            .unwrap();
        // Simulate a compromised caller forging do_not_spend=false.
        stale.do_not_spend = false;

        let params = TransactionParams {
            address: "tb1pspfcrvz538vvj9f9gfkd85nu5ty98zw9y5e302kha6zurv6vg07s8z7a8w".to_string(),
            amount: 4000,
            fee_rate: FeeRateSatPerKvb(2000),
            selected_outputs: vec![stale],
            note: None,
            tag: None,
            do_not_spend_change: false,
        };
        match account.compose_psbt(params) {
            Err(TransactionComposeError::LockedUtxoSelected(ids)) => {
                assert_eq!(ids, vec![locked_id]);
            }
            other => panic!("expected LockedUtxoSelected, got {other:?}"),
        }
    }

    #[test]
    fn test_get_max_fee_rejects_locked_selected_utxo() {
        let mut account = get_ng_hot_wallet();
        tests_util::add_funds_to_wallet(&mut account);

        let locked = account.utxos().unwrap()[0].clone();
        account
            .set_do_not_spend(locked.get_id().as_str(), true)
            .unwrap();
        let locked_live = account
            .utxos()
            .unwrap()
            .into_iter()
            .find(|o| o.get_id() == locked.get_id())
            .unwrap();

        let params = TransactionParams {
            address: "tb1pspfcrvz538vvj9f9gfkd85nu5ty98zw9y5e302kha6zurv6vg07s8z7a8w".to_string(),
            amount: 2003,
            fee_rate: FeeRateSatPerKvb(1000),
            selected_outputs: vec![locked_live.clone()],
            note: None,
            tag: None,
            do_not_spend_change: false,
        };
        match account.get_max_fee(params) {
            Err(TransactionComposeError::LockedUtxoSelected(ids)) => {
                assert_eq!(ids, vec![locked_live.get_id()]);
            }
            other => panic!("expected LockedUtxoSelected, got {other:?}"),
        }
    }

    #[test]
    fn test_rbf_rejects_locked_selected_utxo() {
        let mut account = get_ng_hot_wallet();
        tests_util::add_funds_wallet_with_unconfirmed(&mut account);

        // Lock a confirmed mature UTXO (one of the funding outputs) so the
        // RBF builder will see it as a candidate input.
        let mature = account
            .utxos()
            .unwrap()
            .into_iter()
            .find(|o| o.is_confirmed)
            .expect("at least one confirmed utxo");
        account
            .set_do_not_spend(mature.get_id().as_str(), true)
            .unwrap();
        let locked_live = account
            .utxos()
            .unwrap()
            .into_iter()
            .find(|o| o.get_id() == mature.get_id())
            .unwrap();

        let unconfirmed_tx = account
            .transactions()
            .unwrap()
            .into_iter()
            .find(|tx| tx.confirmations == 0)
            .expect("expected an unconfirmed tx for RBF");

        match account.get_max_bump_fee(vec![locked_live.clone()], unconfirmed_tx) {
            Err(BumpFeeError::LockedUtxoSelected(ids)) => {
                assert_eq!(ids, vec![locked_live.get_id()]);
            }
            other => panic!("expected LockedUtxoSelected, got {other:?}"),
        }
    }
}

// fn pretty_print<T: serde::Serialize>(value: &T) -> String {
//     serde_json::to_string_pretty(value).unwrap()
// }
