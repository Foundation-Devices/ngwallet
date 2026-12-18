use std::fmt::Debug;
use std::result::Result::Ok;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use bdk_wallet::bitcoin::{Address, Amount, Network, Psbt, Transaction};
use bdk_wallet::chain::ChainPosition::{Confirmed, Unconfirmed};
use bdk_wallet::chain::TxUpdate;
use bdk_wallet::chain::local_chain::CannotConnectError;
#[cfg(feature = "envoy")]
use bdk_wallet::chain::spk_client::{FullScanRequest, FullScanResponse, SyncRequest, SyncResponse};
use bdk_wallet::descriptor::IntoWalletDescriptor;
use bdk_wallet::miniscript::ForEachKey;
use bdk_wallet::{CreateWithPersistError, LoadWithPersistError, PersistedWallet, SignOptions};
use bdk_wallet::{KeychainKind, WalletPersister};
use bdk_wallet::{Update, Wallet};
#[cfg(feature = "envoy")]
use log::info;

pub const FEE_UNKNOWN: u64 = i64::MAX as u64; // flutter max intiger for fee

use crate::config::AddressType;
#[cfg(feature = "envoy")]
use crate::{BATCH_SIZE, DEFAULT_STOP_GAP};

use crate::fee_rate::FeeRateSatPerKvb;
use crate::store::MetaStorage;
use crate::transaction::{BitcoinTransaction, Input, KeyChain, Output};
use crate::utils;

#[derive(Debug)]
pub struct PsbtInfo {
    pub outputs: Vec<PsbtOutputInfo>,
    /// The fee in satoshis, or `None` when the wallet can't work it out: an
    /// input spends an output the wallet doesn't know, or the outputs add up
    /// to more than the inputs. The amounts a PSBT claims for its own inputs
    /// are not trusted, so a fee that would rest on them is unknown.
    pub fee: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsbtOutputInfo {
    pub vout: u32,
    pub amount: u64,
    pub address: Option<String>,
    pub script_pubkey: String,
    pub script_type: String,
    pub ownership: PsbtOutputOwnership,
    pub is_change: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PsbtOutputOwnership {
    External,
    Change,
    OpReturn,
    Unknown,
}

#[derive(Debug)]
pub struct NgWallet<P: WalletPersister> {
    pub bdk_wallet: Arc<Mutex<PersistedWallet<P>>>,
    pub address_type: AddressType,
    pub(crate) meta_storage: Arc<dyn MetaStorage>,
    bdk_persister: Arc<Mutex<P>>,
}

impl<P: WalletPersister> Clone for NgWallet<P> {
    fn clone(&self) -> Self {
        Self {
            bdk_wallet: self.bdk_wallet.clone(),
            address_type: self.address_type,
            meta_storage: self.meta_storage.clone(),
            bdk_persister: self.bdk_persister.clone(),
        }
    }
}

impl<P: WalletPersister> NgWallet<P> {
    pub fn new_from_descriptor<D>(
        internal_descriptor: D,
        external_descriptor: Option<D>,
        network: Network,
        meta_storage: Arc<dyn MetaStorage>,
        bdk_persister: Arc<Mutex<P>>,
    ) -> Result<NgWallet<P>>
    where
        D: IntoWalletDescriptor + Send + Clone + 'static,
    {
        let wallet = match external_descriptor {
            None => Wallet::create_single(internal_descriptor),
            Some(external_descriptor) => Wallet::create(external_descriptor, internal_descriptor),
        }
        .network(network)
        .create_wallet(&mut *bdk_persister.lock().unwrap())
        .map_err(|e| match e {
            CreateWithPersistError::Persist(_) => {
                anyhow::anyhow!("Could not persist wallet")
            }
            CreateWithPersistError::DataAlreadyExists(_) => {
                anyhow::anyhow!("Wallet already exist. Please use load method")
            }
            CreateWithPersistError::Descriptor(error) => {
                anyhow::anyhow!("Could not create wallet from descriptor: {error:?}")
            }
        })?;
        let address_type = utils::get_address_type(
            wallet
                .public_descriptor(KeychainKind::External)
                .to_string()
                .as_str(),
        );
        Ok(Self {
            bdk_wallet: Arc::new(Mutex::new(wallet)),
            bdk_persister,
            meta_storage,
            address_type,
        })
    }

    pub fn persist(&self) -> Result<bool> {
        self.bdk_wallet
            .lock()
            .unwrap()
            .persist(&mut self.bdk_persister.lock().unwrap())
            .map_err(|_| anyhow::anyhow!("Could not persist wallet"))
    }

    pub fn load<D>(
        internal_descriptor: D,
        external_descriptor: Option<D>,
        meta_storage: Arc<dyn MetaStorage>,
        bdk_persister: Arc<Mutex<P>>,
    ) -> Result<NgWallet<P>>
    where
        D: IntoWalletDescriptor + Send + Clone + 'static,
        <P as WalletPersister>::Error: Debug,
    {
        let wallet = Wallet::load()
            .descriptor(KeychainKind::Internal, Some(internal_descriptor))
            .descriptor(KeychainKind::External, external_descriptor)
            .extract_keys()
            .load_wallet(&mut *bdk_persister.lock().unwrap())
            .map_err(|e| match e {
                LoadWithPersistError::Persist(_) => {
                    anyhow::anyhow!("Failed to load wallet from persister: {e:?}")
                }
                LoadWithPersistError::InvalidChangeSet(e) => {
                    anyhow::anyhow!("Failed to load wallet: {e}")
                }
            })?
            .ok_or_else(|| anyhow::anyhow!("Failed to load wallet database."))?;

        let address_type =
            utils::get_address_type(&wallet.public_descriptor(KeychainKind::External).to_string());
        Ok(Self {
            bdk_wallet: Arc::new(Mutex::new(wallet)),
            bdk_persister,
            meta_storage,
            address_type,
        })
    }

    pub fn transactions(&self) -> Result<Vec<BitcoinTransaction>> {
        let wallet = self.bdk_wallet.lock().unwrap();
        let mut transactions: Vec<BitcoinTransaction> = vec![];
        let tip_height = wallet.latest_checkpoint().height();
        let storage = &self.meta_storage;

        //add date to transaction
        for (index, canonical_tx) in wallet.transactions().enumerate() {
            let tx = canonical_tx.tx_node.tx;
            let tx_id = canonical_tx.tx_node.txid.to_string();
            let (sent, received) = wallet.sent_and_received(tx.as_ref());

            #[allow(unused_assignments)]
            let mut date: Option<u64> = None;
            let block_height = match canonical_tx.chain_position {
                Confirmed { anchor, .. } => {
                    date = Some(anchor.confirmation_time);
                    let block_height = anchor.block_id.height;
                    if block_height > 0 { block_height } else { 0 }
                }
                Unconfirmed {
                    first_seen,
                    last_seen,
                } => {
                    match first_seen {
                        None => {
                            match last_seen {
                                None => {
                                    //no date available
                                    date = None;
                                }
                                Some(last_seen) => {
                                    //to milliseconds
                                    date = Some(last_seen + (index as u64));
                                }
                            }
                        }
                        Some(first_seen) => {
                            //to milliseconds
                            date = Some(first_seen + (index as u64));
                        }
                    }
                    0
                }
            };
            let confirmations = if block_height > 0 {
                tip_height - block_height + 1
            } else {
                0
            };

            let inputs = tx
                .input
                .clone()
                .iter()
                .map(|input| -> Result<Input> {
                    let tx_id = input.previous_output.txid.to_string();
                    let vout = input.previous_output.vout;
                    let amount = if wallet.get_utxo(input.previous_output).is_some() {
                        wallet
                            .get_utxo(input.previous_output)
                            .unwrap()
                            .txout
                            .value
                            .to_sat()
                    } else {
                        0
                    };
                    Ok(Input {
                        tag: storage.get_tag(&format!("{tx_id}:{vout}"))?,
                        tx_id,
                        vout,
                        amount,
                    })
                })
                .collect::<Result<Vec<Input>>>()?;

            let outputs = tx
                .output
                .clone()
                .iter()
                .enumerate()
                .map(|(index, output)| -> Result<Output> {
                    let amount = output.value;
                    let output_id = format!("{tx_id}:{index}");
                    Ok(Output {
                        tx_id: tx_id.clone(),
                        vout: index as u32,
                        amount: amount.to_sat(),
                        address: utils::get_address_as_string(
                            &output.script_pubkey,
                            wallet.network(),
                        ),
                        tag: storage.get_tag(&output_id)?,
                        do_not_spend: storage.get_do_not_spend(&output_id)?,
                        keychain: wallet
                            .derivation_of_spk(output.script_pubkey.clone())
                            .map(|x| {
                                if x.0 == KeychainKind::External {
                                    KeyChain::External
                                } else {
                                    KeyChain::Internal
                                }
                            }),
                        date,
                        is_confirmed: confirmations >= 1,
                    })
                })
                .collect::<Result<Vec<Output>>>()?;
            let amount: i64 = (received.to_sat() as i64) - (sent.to_sat() as i64);

            let address = {
                let mut ret = "".to_string();
                //get address from output that belongs to the wallet
                if amount.is_positive() {
                    tx.output
                        .clone()
                        .iter()
                        .filter(|output| wallet.is_mine(output.script_pubkey.clone()))
                        .for_each(|output| {
                            ret = utils::get_address_as_string(
                                &output.script_pubkey,
                                wallet.network(),
                            );
                        });
                } else {
                    tx.output
                        .clone()
                        .iter()
                        .filter(|output| {
                            wallet
                                .derivation_of_spk(output.script_pubkey.clone())
                                .is_none()
                        })
                        .for_each(|output| {
                            ret = utils::get_address_as_string(
                                &output.script_pubkey,
                                wallet.network(),
                            );
                        });
                    // if the address is empty, then check for self transfer
                    if ret.is_empty() {
                        tx.output
                            .clone()
                            .iter()
                            .filter(|output| {
                                wallet
                                    .derivation_of_spk(output.script_pubkey.clone())
                                    .is_some_and(|x| x.0 == KeychainKind::External)
                            })
                            .for_each(|output| {
                                ret = utils::get_address_as_string(
                                    &output.script_pubkey,
                                    wallet.network(),
                                );
                            });
                    }
                }
                //possible cancel transaction that involves change address
                if ret.is_empty() && tx.output.len() == 1 {
                    tx.output
                        .clone()
                        .iter()
                        .filter(|output| {
                            wallet
                                .derivation_of_spk(output.script_pubkey.clone())
                                .is_some_and(|x| x.0 == KeychainKind::Internal)
                        })
                        .for_each(|output| {
                            ret = utils::get_address_as_string(
                                &output.script_pubkey,
                                wallet.network(),
                            );
                        });
                }
                ret
            };
            let vsize = tx.vsize() as f32;

            let mut fee: u64 = storage.get_fee(&tx_id)?.unwrap_or(FEE_UNKNOWN);

            // calculate fee if it does not exist
            if fee == FEE_UNKNOWN && !tx.is_coinbase() {
                // try to calculate fee via graphs
                fee = wallet
                    .calculate_fee(tx.as_ref())
                    .unwrap_or(Amount::from_sat(FEE_UNKNOWN))
                    .to_sat();

                // fallback if the fee was not calculated
                if fee == FEE_UNKNOWN {
                    let input_amount: u64 = inputs.iter().map(|input| input.amount).sum();
                    let output_amount: u64 = outputs.iter().map(|output| output.amount).sum();

                    match input_amount.checked_sub(output_amount) {
                        Some(val) => {
                            fee = val; // this is for self send tx's
                        }
                        None => {
                            fee = FEE_UNKNOWN;
                        }
                    }
                }

                // save the final fee to storage
                let _ = storage.set_fee(&tx_id, fee).ok();
            }

            let fee_rate = FeeRateSatPerKvb(if vsize > 0.0 && fee != FEE_UNKNOWN {
                (fee as f64 * 1000.0 / vsize as f64) as u64 // sat/kvB
            } else {
                0
            });

            transactions.push(BitcoinTransaction {
                tx_id: tx_id.clone(),
                block_height,
                confirmations,
                is_confirmed: confirmations >= 1,
                fee,
                fee_rate,
                amount,
                inputs,
                outputs,
                address,
                date,
                vsize: tx.vsize(),
                note: storage.get_note(&tx_id)?,
                //empty account_id for now,will be populated from account later
                account_id: "".to_string(),
            })
        }

        Ok(transactions)
    }

    #[cfg(feature = "envoy")]
    pub fn sync_request(&self) -> SyncRequest<(KeychainKind, u32)> {
        self.bdk_wallet
            .lock()
            .unwrap()
            .start_sync_with_revealed_spks()
            .build()
    }

    #[cfg(feature = "envoy")]
    pub fn sync(
        request: SyncRequest<(KeychainKind, u32)>,
        electrum_server: &str,
        socks_proxy: Option<&str>,
        validate_domain: Option<bool>,
    ) -> Result<SyncResponse> {
        let bdk_client =
            utils::build_electrum_client(electrum_server, socks_proxy, validate_domain)?;

        info!(
            "Syncing wallet with request: {:?}, {:?}",
            std::thread::current().name(),
            std::thread::current().id()
        );
        let update = bdk_client.sync(crate::electrum::sync_request(request)?, BATCH_SIZE, false)?;
        crate::electrum::sync_response(update)
    }

    #[cfg(feature = "envoy")]
    pub fn scan(
        request: FullScanRequest<KeychainKind>,
        electrum_server: &str,
        socks_proxy: Option<&str>,
        stop_gap: Option<usize>,
        validate_domain: Option<bool>,
    ) -> Result<FullScanResponse<KeychainKind>> {
        let stop_gap = stop_gap.unwrap_or(DEFAULT_STOP_GAP);
        let client = utils::build_electrum_client(electrum_server, socks_proxy, validate_domain)?;
        let update = client.full_scan(
            crate::electrum::full_scan_request(request)?,
            stop_gap,
            BATCH_SIZE,
            true,
        )?;
        crate::electrum::full_scan_response(update)
    }

    #[cfg(feature = "envoy")]
    pub fn full_scan_request(&self) -> FullScanRequest<KeychainKind> {
        match self.bdk_wallet.lock() {
            Ok(wallet) => wallet.start_full_scan().build(),
            Err(poisoned) => poisoned.into_inner().start_full_scan().build(),
        }
    }

    pub fn apply_update(&self, update: Update) -> Result<(), CannotConnectError> {
        match self.bdk_wallet.lock() {
            Ok(mut wallet) => wallet.apply_update(update),
            Err(poisoned) => {
                // Recover from poisoned lock and continue
                poisoned.into_inner().apply_update(update)
            }
        }
    }

    // Inserts a transaction into the wallet and updates the `seen_at` timestamp.
    // After broadcasting a transaction, the wallet must wait for a sync to display it.
    // This function is used to insert the transaction immediately for UI updates.
    pub fn insert_tx(&self, tx: Transaction, seen_at: u64) {
        let tx_id = tx.compute_txid();
        let mut tx_update = TxUpdate::default();
        tx_update.txs = vec![Arc::new(tx)];
        tx_update.seen_ats = [(tx_id, seen_at)].into();
        {
            self.bdk_wallet
                .lock()
                .expect("Failed to lock bdk_wallet")
                .apply_update(Update {
                    tx_update,
                    ..Default::default()
                })
                .expect("failed to apply update");
        }
    }

    pub fn utxos(&self) -> Result<Vec<Output>> {
        let wallet = self.bdk_wallet.lock().expect("Failed to lock bdk_wallet");
        let mut unspents: Vec<Output> = vec![];
        let tip_height = wallet.latest_checkpoint().height();

        let meta_storage = &self.meta_storage;
        for (index, local_output) in wallet.list_unspent().enumerate() {
            let mut date: Option<u64> = None;
            let out_put_id = format!(
                "{}:{}",
                local_output.outpoint.txid, local_output.outpoint.vout,
            );
            let wallet_tx = wallet.get_tx(local_output.outpoint.txid);
            let mut confirmations = 0;
            match wallet_tx {
                None => {}
                Some(wallet_tx) => {
                    match wallet_tx.chain_position {
                        Confirmed { anchor, .. } => {
                            date = Some(anchor.confirmation_time);
                            let block_height = anchor.block_id.height;
                            confirmations = if block_height > 0 {
                                tip_height - block_height + 1
                            } else {
                                0
                            };
                            if block_height > 0 { block_height } else { 0 }
                        }
                        Unconfirmed {
                            first_seen,
                            last_seen: _last_seen,
                        } => {
                            match first_seen {
                                None => {}
                                Some(first_seen) => {
                                    //to milliseconds
                                    date = Some(first_seen + (index as u64));
                                }
                            }
                            0
                        }
                    };
                }
            }

            let do_not_spend = meta_storage.get_do_not_spend(out_put_id.as_str())?;

            unspents.push(Output {
                tx_id: local_output.outpoint.txid.to_string(),
                vout: local_output.outpoint.vout,
                amount: local_output.txout.value.to_sat(),
                address: Address::from_script(&local_output.txout.script_pubkey, wallet.network())
                    .expect("Unable to get address for utxo")
                    .to_string(),
                keychain: wallet
                    .derivation_of_spk(local_output.txout.script_pubkey.clone())
                    .map(|x| {
                        if x.0 == KeychainKind::External {
                            KeyChain::External
                        } else {
                            KeyChain::Internal
                        }
                    }),
                tag: meta_storage.get_tag(out_put_id.as_str())?,
                do_not_spend,
                date,
                is_confirmed: confirmations >= 1,
            });
        }
        Ok(unspents)
    }

    //check if the wallet got signers,
    pub fn is_hot(&self) -> bool {
        let wallet = self.bdk_wallet.lock().unwrap();
        !wallet
            .get_signers(KeychainKind::Internal)
            .signers()
            .is_empty()
            || !wallet
                .get_signers(KeychainKind::External)
                .signers()
                .is_empty()
    }

    pub fn sign(&self, psbt: &str) -> Result<String> {
        let mut psbt = Psbt::from_str(psbt)?;
        self.bdk_wallet
            .lock()
            .unwrap()
            .sign(&mut psbt, SignOptions::default())?;
        Ok(psbt.serialize_hex())
    }
    pub fn sent_and_received(&self, tx: &Transaction) -> (Amount, Amount) {
        self.bdk_wallet.lock().unwrap().sent_and_received(tx)
    }

    pub fn sign_psbt(&self, psbt: &mut Psbt, options: SignOptions) -> Result<()> {
        self.bdk_wallet.lock().unwrap().sign(psbt, options)?;
        Ok(())
    }

    pub fn cancel_tx(&self, tx: &Transaction) -> Result<()> {
        self.bdk_wallet.lock().unwrap().cancel_tx(tx);
        Ok(())
    }

    pub fn parse_psbt(&self, psbt_str: &str) -> Result<PsbtInfo> {
        let psbt = Psbt::from_str(psbt_str)?;
        let tx = psbt.unsigned_tx;
        let wallet = self.bdk_wallet.lock().unwrap();
        let mut outputs = Vec::new();

        for (vout, output) in tx.output.iter().enumerate() {
            let address = Address::from_script(&output.script_pubkey, wallet.network())
                .map(|address| address.to_string())
                .ok();
            let is_change = wallet
                .derivation_of_spk(output.script_pubkey.clone())
                .is_some_and(|(keychain, _)| keychain == KeychainKind::Internal);
            let ownership = if is_change {
                PsbtOutputOwnership::Change
            } else if output.script_pubkey.is_op_return() {
                PsbtOutputOwnership::OpReturn
            } else if address.is_some() {
                PsbtOutputOwnership::External
            } else {
                PsbtOutputOwnership::Unknown
            };

            outputs.push(PsbtOutputInfo {
                vout: vout as u32,
                amount: output.value.to_sat(),
                address,
                script_pubkey: output.script_pubkey.to_hex_string(),
                script_type: script_type(&output.script_pubkey).to_string(),
                ownership,
                is_change,
            });
        }

        // calculate_fee reads previous outputs from the wallet's own graph and
        // fails when one is missing, for example on an input from another wallet.
        let fee = wallet.calculate_fee(&tx).ok().map(|fee| fee.to_sat());

        Ok(PsbtInfo { outputs, fee })
    }

    pub fn get_all_xfps(&self) -> Vec<String> {
        let mut xfps: Vec<String> = Vec::new();
        self.bdk_wallet
            .lock()
            .unwrap()
            .public_descriptor(KeychainKind::Internal)
            .for_each_key(|key| {
                xfps.push(key.master_fingerprint().to_string().to_uppercase());
                true
            });
        xfps
    }

    pub fn get_xfp(&self) -> String {
        // TODO: improve error handling
        self.get_all_xfps()[0].clone()
    }

    //Reveal addresses up to and including the target index and return an iterator of newly revealed addresses.
    pub fn reveal_addresses_up_to(&mut self, keychain: KeychainKind, index: u32) -> Result<()> {
        let _ = self
            .bdk_wallet
            .lock()
            .unwrap()
            .reveal_addresses_to(keychain, index);
        self.persist().unwrap();
        Ok(())
    }
}

fn script_type(script: &bdk_wallet::bitcoin::Script) -> &'static str {
    if script.is_op_return() {
        "op_return"
    } else if script.is_p2tr() {
        "p2tr"
    } else if script.is_p2wpkh() {
        "p2wpkh"
    } else if script.is_p2wsh() {
        "p2wsh"
    } else if script.is_p2pkh() {
        "p2pkh"
    } else if script.is_p2sh() {
        "p2sh"
    } else if script.is_p2pk() {
        "p2pk"
    } else {
        "unknown"
    }
}
