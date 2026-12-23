use anyhow::anyhow;
use bdk_wallet::bitcoin::{Address, Network, ScriptBuf};
use bdk_wallet::descriptor::ExtendedDescriptor;
use bdk_wallet::miniscript::{
    DescriptorPublicKey, ForEachKey, MiniscriptKey, TranslatePk, Translator,
};
#[cfg(feature = "envoy")]
use {
    bdk_electrum::BdkElectrumClient,
    bdk_electrum::electrum_client::{Client, Config, Socks5Config},
};

use crate::config::AddressType;
use serde::Serialize;
use std::convert::Infallible;

#[derive(Serialize)]
struct Bip329Item {
    #[serde(rename = "type")]
    item_type: String,

    #[serde(rename = "ref")]
    reference: String,

    #[serde(skip_serializing_if = "String::is_empty")]
    label: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    spendable: Option<bool>,
}

#[cfg(feature = "envoy")]
pub(crate) fn build_electrum_client(
    electrum_server: &str,
    socks_proxy: Option<&str>,
    validate_domain: Option<bool>,
) -> Result<BdkElectrumClient<Client>, bdk_electrum::electrum_client::Error> {
    let socks5_config = match socks_proxy {
        Some(socks_proxy) => {
            let socks5_config = Socks5Config::new(socks_proxy);
            Some(socks5_config)
        }
        None => None,
    };

    let validate_domain = validate_domain.unwrap_or(true);
    let electrum_config = Config::builder()
        .timeout(Some(30))
        .retry(3)
        .socks5(socks5_config)
        .validate_domain(validate_domain)
        .build();
    let client = Client::from_config(electrum_server, electrum_config)?;
    Ok(BdkElectrumClient::new(client))
}

//
pub fn get_address_type(descriptor: &str) -> AddressType {
    if descriptor.starts_with("pkh(") {
        AddressType::P2pkh
    } else if descriptor.starts_with("wpkh(") {
        AddressType::P2wpkh
    } else if descriptor.starts_with("sh(") {
        AddressType::P2sh
    } else if descriptor.starts_with("tr(") {
        AddressType::P2tr
    } else if descriptor.starts_with("wsh(") {
        AddressType::P2wsh
    } else {
        AddressType::P2pkh
    }
}

pub fn get_address_as_string(script: &ScriptBuf, network: Network) -> String {
    match Address::from_script(script, network) {
        Ok(address) => address.to_string(),
        Err(_) => {
            if script.is_op_return() {
                "OP_RETURN".to_string()
            } else {
                "Unknown script".to_string()
            } // Handle the error as needed
        }
    }
}

pub fn extract_xpub_from_descriptor(descriptor: &str) -> String {
    descriptor
        .split(']')
        .nth(1)
        .and_then(|s| s.split('/').next())
        .unwrap_or("")
        .to_string()
}

/// The extended public key of every signer in the descriptor.
pub(crate) fn descriptor_xpubs(descriptor: &ExtendedDescriptor) -> Vec<String> {
    let mut xpubs = vec![];
    descriptor.for_each_key(|key| {
        if let DescriptorPublicKey::XPub(key) = key {
            xpubs.push(key.xkey.to_string());
        }
        true
    });
    xpubs
}

/// The descriptor as BIP 329 wants it in `origin`: every key cut down to its key origin, and
/// no checksum.
pub(crate) fn descriptor_origin(descriptor: &ExtendedDescriptor) -> anyhow::Result<String> {
    let origins = descriptor
        .translate_pk(&mut KeyToOrigin)
        .map_err(|e| anyhow!("Failed to reduce the descriptor to its key origins: {e:?}"))?;
    Ok(format!("{origins:#}"))
}

struct KeyToOrigin;

impl Translator<DescriptorPublicKey, String, Infallible> for KeyToOrigin {
    fn pk(&mut self, key: &DescriptorPublicKey) -> Result<String, Infallible> {
        let origin = match key {
            DescriptorPublicKey::Single(key) => &key.origin,
            DescriptorPublicKey::XPub(key) => &key.origin,
            DescriptorPublicKey::MultiXPub(key) => &key.origin,
        };
        Ok(match origin {
            Some((fingerprint, path)) if !path.is_empty() => format!("[{fingerprint}/{path}]"),
            // A key without an origin is its own master key.
            _ => format!("[{}]", key.master_fingerprint()),
        })
    }

    fn sha256(
        &mut self,
        hash: &<DescriptorPublicKey as MiniscriptKey>::Sha256,
    ) -> Result<String, Infallible> {
        Ok(hash.to_string())
    }

    fn hash256(
        &mut self,
        hash: &<DescriptorPublicKey as MiniscriptKey>::Hash256,
    ) -> Result<String, Infallible> {
        Ok(hash.to_string())
    }

    fn ripemd160(
        &mut self,
        hash: &<DescriptorPublicKey as MiniscriptKey>::Ripemd160,
    ) -> Result<String, Infallible> {
        Ok(hash.to_string())
    }

    fn hash160(
        &mut self,
        hash: &<DescriptorPublicKey as MiniscriptKey>::Hash160,
    ) -> Result<String, Infallible> {
        Ok(hash.to_string())
    }
}

pub fn build_key_json(
    item_type: &str,
    reference: &str,
    label: Option<&str>,
    origin: Option<&str>,
    spendable: Option<bool>,
) -> String {
    let item = Bip329Item {
        item_type: item_type.to_string(),
        reference: reference.to_string(),
        label: label.unwrap_or("").to_string(),
        origin: origin.map(str::to_string),
        spendable,
    };

    serde_json::to_string(&item).unwrap()
}
