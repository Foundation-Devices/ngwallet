use crate::config::{AddressType, NgAccountConfig};
use crate::store::MetaStorage;
use anyhow::{Context, Result};
use bdk_wallet::KeychainKind;
use redb::{Builder, Database, ReadableTable, TableDefinition};

const FEE_TABLE: TableDefinition<&str, u64> = TableDefinition::new("fees");

const NOTE_TABLE: TableDefinition<&str, &str> = TableDefinition::new("notes");
const TAG_TABLE: TableDefinition<&str, &str> = TableDefinition::new("tags");
const TAGS_LIST: TableDefinition<&str, &str> = TableDefinition::new("tags_list");

const DO_NOT_SPEND_TABLE: TableDefinition<&str, bool> = TableDefinition::new("do_not_spend");

const ACCOUNT_CONFIG: TableDefinition<&str, &str> = TableDefinition::new("config");

const LAST_VERIFIED_ADDRESS_TABLE: TableDefinition<&str, u32> =
    TableDefinition::new("last_verified_address");

#[derive(Debug)]
pub struct RedbMetaStorage {
    db: Database,
}

impl RedbMetaStorage {
    pub fn from_file(path: Option<String>) -> anyhow::Result<Self> {
        let db = {
            let file_path = path
                .clone()
                .map(|p| format!("{p}/account.meta"))
                .unwrap_or("account.meta".to_string());
            Builder::new()
                .create(file_path)
                .with_context(|| "Failed to create redb database")?
        };

        Ok(RedbMetaStorage { db })
    }

    pub fn from_db(db: Database) -> Self {
        Self { db }
    }

    //TODO: fix persist
    #[allow(dead_code)]
    pub fn persist(&self) -> Result<Vec<u8>> {
        Ok(vec![])
    }
}

impl MetaStorage for RedbMetaStorage {
    fn set_fee(&self, txid: &str, fee: u64) -> Result<()> {
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(FEE_TABLE)?;
            table.insert(txid, fee)?;
        }
        write_txn
            .commit()
            .map_err(|e| anyhow::anyhow!(e.to_string()))
    }

    fn get_fee(&self, txid: &str) -> Result<Option<u64>> {
        let read_txn = self.db.begin_read()?;
        match read_txn.open_table(FEE_TABLE) {
            Ok(table) => match table.get(txid) {
                Ok(Some(value)) => Ok(Some(value.value())),
                Ok(None) => Ok(None),
                Err(e) => Err(anyhow::anyhow!(e.to_string())),
            },
            Err(_) => Ok(None),
        }
    }

    fn set_note(&self, key: &str, value: &str) -> Result<()> {
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(NOTE_TABLE)?;
            table.insert(&key, &value)?;
        }
        write_txn
            .commit()
            .map_err(|e| anyhow::anyhow!(e.to_string()))
    }

    fn get_note(&self, key: &str) -> Result<Option<String>> {
        let read_txn = self.db.begin_read()?;
        match read_txn.open_table(NOTE_TABLE) {
            Ok(table) => match table.get(key) {
                Ok(result) => match result {
                    None => Ok(Some("".to_string())),
                    Some(value) => Ok(Some(value.value().to_string())),
                },
                Err(e) => Err(anyhow::anyhow!(e.to_string())),
            },
            Err(_error) => Ok(Some("".to_string())),
        }
    }

    fn list_tags(&self) -> Result<Vec<String>> {
        let read_txn = self.db.begin_read()?;
        match read_txn.open_table(TAGS_LIST) {
            Ok(table) => {
                let table_iter = table.iter().unwrap();
                let mut items: Vec<String> = vec![];
                for item in table_iter {
                    let a = item.unwrap();
                    items.push(a.1.value().to_string())
                }
                Ok(items)
            }
            Err(err) => Err(anyhow::anyhow!(err.to_string())),
        }
    }

    fn add_tag(&self, tag: &str) -> Result<()> {
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(TAGS_LIST)?;
            table.insert(tag.to_string().to_lowercase().as_str(), tag)?;
        }
        write_txn
            .commit()
            .map_err(|e| anyhow::anyhow!(e.to_string()))
    }

    fn remove_tag(&self, tag: &str) -> Result<()> {
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(TAGS_LIST)?;
            //keys are stored in lowercase
            table.remove(tag.to_string().to_lowercase().as_str())?;
        }
        write_txn
            .commit()
            .map_err(|e| anyhow::anyhow!(e.to_string()))
    }
    fn set_tag(&self, key: &str, value: &str) -> Result<()> {
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(TAG_TABLE)?;
            table.insert(&key, &value)?;
        }
        write_txn
            .commit()
            .map_err(|e| anyhow::anyhow!(e.to_string()))
    }

    fn get_tag(&self, key: &str) -> Result<Option<String>> {
        let read_txn = self.db.begin_read()?;
        match read_txn.open_table(TAG_TABLE) {
            Ok(table) => match table.get(key) {
                Ok(v) => match v {
                    None => Ok(Some("".to_string())),
                    Some(value) => Ok(Some(value.value().to_string())),
                },
                Err(e) => Err(anyhow::anyhow!(e.to_string())),
            },
            Err(_) => Ok(Some("".to_string())),
        }
    }

    fn set_do_not_spend(&self, key: &str, value: bool) -> Result<()> {
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(DO_NOT_SPEND_TABLE)?;
            table.insert(&key, &value)?;
        }
        write_txn
            .commit()
            .map_err(|e| anyhow::anyhow!(e.to_string()))
    }
    fn get_do_not_spend(&self, key: &str) -> Result<bool> {
        let read_txn = self.db.begin_read()?;
        match read_txn.open_table(DO_NOT_SPEND_TABLE) {
            Ok(table) => match table.get(key) {
                Ok(v) => match v {
                    None => Ok(false),
                    Some(value) => Ok(value.value()),
                },
                Err(e) => Err(anyhow::anyhow!(e.to_string())),
            },
            Err(_) => Ok(false),
        }
    }

    fn set_config(&self, deserialized_config: &str) -> Result<()> {
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(ACCOUNT_CONFIG)?;
            table.insert("config", deserialized_config)?;
        }
        write_txn
            .commit()
            .map_err(|e| anyhow::anyhow!(e.to_string()))
    }

    fn get_config(&self) -> Result<Option<NgAccountConfig>> {
        let read_txn = self.db.begin_read()?;
        let table = read_txn.open_table(ACCOUNT_CONFIG)?;
        match table.get("config")? {
            Some(value) => serde_json::from_str(value.value())
                .map(Some)
                .with_context(|| "Failed to parse account config"),
            None => Ok(None),
        }
    }

    fn set_last_verified_address(
        &self,
        address_type: AddressType,
        keychain: KeychainKind,
        index: u32,
    ) -> Result<()> {
        let write_txn = self.db.begin_write()?;
        {
            let mut table = write_txn.open_table(LAST_VERIFIED_ADDRESS_TABLE)?;
            table.insert(
                format!("{},{}", address_type as u8, keychain as u8).as_str(),
                index,
            )?;
        }
        write_txn
            .commit()
            .map_err(|e| anyhow::anyhow!(e.to_string()))
    }

    fn get_last_verified_address(
        &self,
        address_type: AddressType,
        keychain: KeychainKind,
    ) -> Result<u32> {
        let read_txn = self.db.begin_read()?;
        match read_txn.open_table(LAST_VERIFIED_ADDRESS_TABLE) {
            Ok(table) => {
                match table.get(format!("{},{}", address_type as u8, keychain as u8).as_str()) {
                    Ok(v) => match v {
                        None => Ok(0),
                        Some(value) => Ok(value.value()),
                    },
                    Err(e) => Err(anyhow::anyhow!(e.to_string())),
                }
            }
            Err(_) => Ok(0),
        }
    }

    fn persist(&self) -> Result<bool> {
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MultiSigDetails;
    use bdk_wallet::bitcoin::Network;
    use redb::backends::InMemoryBackend;

    fn memory_db() -> Database {
        Builder::new()
            .create_with_backend(InMemoryBackend::new())
            .unwrap()
    }

    /// A stored multisig that fails the `MultiSigDetails` checks makes the
    /// stored config an error to read, not a panic.
    #[test]
    fn stored_config_with_an_invalid_multisig_is_an_error() {
        let (mut multisig, _) = MultiSigDetails::from_config("Name: Multisig 2-of-2 Test
Policy: 2 of 2
Derivation: m/48'/1'/0'/2'
Format: P2WSH

AB88DE89: tpubDFUc8ddWCzA8kC195Zn6UitBcBGXbPbtjktU2dk2Deprnf6sR15GAyHLQKUjAPa3gqD74g7Eea3NSqkb9FfYRZzEm2MTbCtTDZAKSHezJwb
662A42E4: tpubDFGqX4Ge633XixPNo4uF5h6sPkv32bwJrknDmmPGMq8Tn3Pu9QgWfk5hUiDe7gvv2eaFeaHXgjiZwKvnP3AhusoaWBK3qTv8cznyHxxGoSF").unwrap();
        let config = |multisig: MultiSigDetails| NgAccountConfig {
            name: "Multisig".to_string(),
            color: "red".to_string(),
            seed_has_passphrase: false,
            device_serial: None,
            date_added: None,
            preferred_address_type: AddressType::P2wsh,
            index: 0,
            descriptors: vec![],
            date_synced: None,
            network: Network::Testnet4,
            id: "multisig".to_string(),
            multisig: Some(multisig),
            archived: false,
            last_remote_sequence: 0,
        };

        let storage = RedbMetaStorage::from_db(memory_db());
        storage
            .set_config(&config(multisig.clone()).serialize())
            .unwrap();
        assert!(storage.get_config().unwrap().is_some());

        multisig.policy_threshold = 3;
        storage.set_config(&config(multisig).serialize()).unwrap();
        assert!(storage.get_config().is_err());
    }

    #[test]
    fn unreadable_stored_config_is_an_error() {
        let storage = RedbMetaStorage::from_db(memory_db());
        storage.set_config("not an account config").unwrap();
        assert!(storage.get_config().is_err());
    }
}
