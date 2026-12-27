use std::borrow::Borrow;

use anyhow::{Context, Result};
use openmls_rust_crypto::RustCrypto;
use openmls_sqlite_storage::{Codec, Connection, SqliteStorageProvider};
use openmls_traits::OpenMlsProvider;
use rusqlite::Connection as RusqliteConnection;
use serde::{de::DeserializeOwned, Serialize};

#[derive(Default)]
pub struct JsonCodec;

#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("JSON encoding failed: {0}")]
    Encode(#[from] serde_json::Error),
}

impl Codec for JsonCodec {
    type Error = CodecError;

    fn to_vec<T: Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value).map_err(CodecError::Encode)
    }

    fn from_slice<T: DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(slice).map_err(CodecError::Encode)
    }
}

pub struct MlsProvider {
    crypto: RustCrypto,
    storage: SqliteStorageProvider<JsonCodec, Connection>,
    connection: Connection,
}

impl MlsProvider {
    pub fn open(path: &std::path::Path) -> Result<Self> {
        let storage = Connection::open(path).context("open OpenMLS SQLite database")?;
        let connection = Connection::open(path).context("open app SQLite database")?;
        Self::from_connections(storage, connection)
    }

    pub fn in_memory() -> Result<Self> {
        Self::from_connections(Connection::open_in_memory()?, Connection::open_in_memory()?)
    }

    fn from_connections(mut storage: Connection, connection: Connection) -> Result<Self> {
        storage
            .execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")
            .context("configure OpenMLS SQLite database")?;
        connection
            .execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")
            .context("configure app SQLite database")?;
        SqliteStorageProvider::<JsonCodec, &mut Connection>::new(&mut storage)
            .run_migrations()
            .context("migrate OpenMLS SQLite storage")?;
        Ok(Self {
            crypto: RustCrypto::default(),
            storage: SqliteStorageProvider::new(storage),
            connection,
        })
    }

    pub fn connection(&self) -> &RusqliteConnection {
        self.connection.borrow()
    }
}

impl OpenMlsProvider for MlsProvider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = SqliteStorageProvider<JsonCodec, Connection>;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}
