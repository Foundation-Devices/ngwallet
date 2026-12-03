use std::sync::{Arc, Mutex};

use anyhow::{Result, anyhow};
use bdk_core::spk_client as electrum;
use bdk_wallet::KeychainKind;
use bdk_wallet::chain::{self, spk_client as wallet};

// Keep scan types from the wallet's BDK revision at the public API boundary.
fn electrum_tip(tip: chain::CheckPoint) -> Result<bdk_core::CheckPoint> {
    let mut blocks: Vec<_> = tip
        .iter()
        .map(|block| bdk_core::BlockId {
            height: block.height(),
            hash: block.hash(),
        })
        .collect();
    blocks.reverse();
    bdk_core::CheckPoint::from_block_ids(blocks).map_err(|_| anyhow!("Invalid wallet checkpoint"))
}

fn wallet_tip(tip: bdk_core::CheckPoint) -> Result<chain::CheckPoint> {
    let mut blocks: Vec<_> = tip
        .iter()
        .map(|block| chain::BlockId {
            height: block.height(),
            hash: block.hash(),
        })
        .collect();
    blocks.reverse();
    chain::CheckPoint::from_block_ids(blocks).map_err(|_| anyhow!("Invalid Electrum checkpoint"))
}

pub(crate) fn sync_request<I>(
    mut request: wallet::SyncRequest<I>,
) -> Result<electrum::SyncRequest> {
    let mut builder = electrum::SyncRequest::builder_at(request.start_time());
    if let Some(tip) = request.chain_tip() {
        builder = builder.chain_tip(electrum_tip(tip)?);
    }
    // shortcut: the wallet request calls inspectors while draining, revisit when both BDK pins match.
    for item in request.iter_spks_with_expected_txids() {
        builder = builder
            .expected_spk_txids(
                item.expected_txids
                    .into_iter()
                    .map(|txid| (item.spk.clone(), txid)),
            )
            .spks([item.spk]);
    }
    Ok(builder
        .txids(request.iter_txids())
        .outpoints(request.iter_outpoints())
        .build())
}

pub(crate) fn full_scan_request(
    request: wallet::FullScanRequest<KeychainKind>,
) -> Result<electrum::FullScanRequest<KeychainKind>> {
    let mut builder = electrum::FullScanRequest::builder_at(request.start_time());
    if let Some(tip) = request.chain_tip() {
        builder = builder.chain_tip(electrum_tip(tip)?);
    }
    let keychains = request.keychains();
    let request = Arc::new(Mutex::new(request));
    for keychain in keychains {
        let request = Arc::clone(&request);
        builder = builder.spks_for_keychain(
            keychain,
            // Descriptor script iterators are unbounded, so pull scripts on demand.
            std::iter::from_fn(move || request.lock().unwrap().next_spk(keychain)),
        );
    }
    Ok(builder.build())
}

fn tx_update(
    source: bdk_core::TxUpdate<bdk_core::ConfirmationBlockTime>,
) -> chain::TxUpdate<chain::ConfirmationBlockTime> {
    let mut update = chain::TxUpdate::default();
    update.txs = source.txs;
    update.txouts = source.txouts;
    update.anchors = source
        .anchors
        .into_iter()
        .map(|(anchor, txid)| {
            (
                chain::ConfirmationBlockTime {
                    block_id: chain::BlockId {
                        height: anchor.block_id.height,
                        hash: anchor.block_id.hash,
                    },
                    confirmation_time: anchor.confirmation_time,
                },
                txid,
            )
        })
        .collect();
    update.seen_ats = source.seen_ats;
    update.evicted_ats = source.evicted_ats;
    update
}

pub(crate) fn sync_response(response: electrum::SyncResponse) -> Result<wallet::SyncResponse> {
    Ok(wallet::SyncResponse {
        tx_update: tx_update(response.tx_update),
        chain_update: response.chain_update.map(wallet_tip).transpose()?,
    })
}

pub(crate) fn full_scan_response(
    response: electrum::FullScanResponse<KeychainKind>,
) -> Result<wallet::FullScanResponse<KeychainKind>> {
    Ok(wallet::FullScanResponse {
        tx_update: tx_update(response.tx_update),
        chain_update: response.chain_update.map(wallet_tip).transpose()?,
        last_active_indices: response.last_active_indices,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bdk_wallet::bitcoin::hashes::Hash;
    use bdk_wallet::bitcoin::{BlockHash, OutPoint, ScriptBuf, Txid};

    #[test]
    fn sync_preserves_expected_history_and_checkpoints() {
        let txid = Txid::all_zeros();
        let script = ScriptBuf::new();
        let block = chain::BlockId {
            height: 5,
            hash: BlockHash::all_zeros(),
        };
        let tip = chain::CheckPoint::from_block_ids([
            block,
            chain::BlockId {
                height: 7,
                hash: BlockHash::hash(b"tip"),
            },
        ])
        .unwrap();
        let outpoint = OutPoint::new(txid, 1);
        let request = wallet::SyncRequest::builder_at(42)
            .chain_tip(tip.clone())
            .spks([script.clone()])
            .expected_spk_txids([(script.clone(), txid)])
            .txids([txid])
            .outpoints([outpoint])
            .build();

        let mut converted = sync_request(request).unwrap();
        assert_eq!(converted.start_time(), 42);
        assert_eq!(wallet_tip(converted.chain_tip().unwrap()).unwrap(), tip);
        let spk = converted.next_spk_with_expected_txids().unwrap();
        assert_eq!(spk.spk, script);
        assert!(spk.expected_txids.contains(&txid));
        assert_eq!(converted.next_txid(), Some(txid));
        assert_eq!(converted.next_outpoint(), Some(outpoint));
    }

    #[test]
    fn full_scan_keeps_script_iteration_lazy() {
        let inspected = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&inspected);
        let request = wallet::FullScanRequest::builder_at(42)
            .spks_for_keychain(
                KeychainKind::External,
                (0..).map(|index| (index, ScriptBuf::new())),
            )
            .inspect(move |_, _, _| {
                counter.fetch_add(1, Ordering::Relaxed);
            })
            .build();

        let mut converted = full_scan_request(request).unwrap();
        assert_eq!(inspected.load(Ordering::Relaxed), 0);
        assert_eq!(converted.next_spk(KeychainKind::External).unwrap().0, 0);
        assert_eq!(converted.next_spk(KeychainKind::External).unwrap().0, 1);
        assert_eq!(inspected.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn response_preserves_confirmation_and_mempool_times() {
        let txid = Txid::all_zeros();
        let hash = BlockHash::all_zeros();
        let mut response = electrum::FullScanResponse {
            chain_update: Some(bdk_core::CheckPoint::new(bdk_core::BlockId {
                height: 7,
                hash,
            })),
            last_active_indices: [(KeychainKind::External, 2)].into(),
            ..Default::default()
        };
        response.tx_update.anchors.insert((
            bdk_core::ConfirmationBlockTime {
                block_id: bdk_core::BlockId { height: 7, hash },
                confirmation_time: 41,
            },
            txid,
        ));
        response.tx_update.seen_ats.insert((txid, 40));
        response.tx_update.evicted_ats.insert((txid, 42));

        let converted = full_scan_response(response).unwrap();
        let anchor = converted.tx_update.anchors.first().unwrap().0;
        assert_eq!(converted.chain_update.unwrap().block_id(), anchor.block_id);
        assert_eq!(anchor.confirmation_time, 41);
        assert_eq!(converted.last_active_indices[&KeychainKind::External], 2);
        assert!(converted.tx_update.seen_ats.contains(&(txid, 40)));
        assert!(converted.tx_update.evicted_ats.contains(&(txid, 42)));
    }
}
