use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use rustls_pemfile::certs;
use serde::Serialize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::{client::TlsStream, TlsConnector};

#[derive(Debug, Clone, Serialize)]
pub struct DirectTlsReadResult {
    pub data: String,
    pub closed: bool,
}

pub struct DirectTlsManager {
    connections: Mutex<HashMap<u64, Arc<DirectTlsConnection>>>,
    next_id: Mutex<u64>,
}

struct DirectTlsConnection {
    reader: tokio::sync::Mutex<tokio::io::ReadHalf<TlsStream<TcpStream>>>,
    writer: tokio::sync::Mutex<tokio::io::WriteHalf<TlsStream<TcpStream>>>,
}

impl DirectTlsManager {
    pub fn new() -> Self {
        Self {
            connections: Mutex::new(HashMap::new()),
            next_id: Mutex::new(1),
        }
    }

    pub async fn connect(
        &self,
        host: &str,
        port: u16,
        server_name: &str,
        ca_certificate_pem: Option<&str>,
    ) -> Result<u64> {
        if host.trim().is_empty() || server_name.trim().is_empty() || port == 0 {
            bail!("host, port and TLS server name are required");
        }
        let tcp = TcpStream::connect((host, port))
            .await
            .with_context(|| format!("connect to {host}:{port}"))?;
        tcp.set_nodelay(true)?;
        let config = tls_config(ca_certificate_pem)?;
        let name = ServerName::try_from(server_name.to_owned())
            .map_err(|_| anyhow!("invalid TLS server name"))?;
        let stream = TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .context("establish Direct TLS 1.3 session")?;
        let (reader, writer) = tokio::io::split(stream);
        let connection = Arc::new(DirectTlsConnection {
            reader: tokio::sync::Mutex::new(reader),
            writer: tokio::sync::Mutex::new(writer),
        });
        let mut next_id = self
            .next_id
            .lock()
            .map_err(|_| anyhow!("connection ID lock poisoned"))?;
        let id = *next_id;
        *next_id = next_id
            .checked_add(1)
            .ok_or_else(|| anyhow!("connection ID exhausted"))?;
        drop(next_id);
        self.connections
            .lock()
            .map_err(|_| anyhow!("connection lock poisoned"))?
            .insert(id, connection);
        Ok(id)
    }

    pub async fn write(&self, id: u64, data: &[u8]) -> Result<()> {
        let connection = self.connection(id)?;
        let mut writer = connection.writer.lock().await;
        writer.write_all(data).await?;
        writer.flush().await?;
        Ok(())
    }

    pub async fn read(&self, id: u64, max_bytes: usize) -> Result<DirectTlsReadResult> {
        if max_bytes == 0 || max_bytes > 1024 * 1024 {
            bail!("read size must be between 1 and 1048576 bytes");
        }
        let connection = self.connection(id)?;
        let mut reader = connection.reader.lock().await;
        let mut buffer = vec![0u8; max_bytes];
        match tokio::time::timeout(Duration::from_millis(250), reader.read(&mut buffer)).await {
            Ok(result) => {
                let count = result?;
                buffer.truncate(count);
                Ok(DirectTlsReadResult {
                    data: BASE64.encode(&buffer),
                    closed: count == 0,
                })
            }
            Err(_) => Ok(DirectTlsReadResult {
                data: String::new(),
                closed: false,
            }),
        }
    }

    pub async fn close(&self, id: u64) -> Result<()> {
        let connection = self
            .connections
            .lock()
            .map_err(|_| anyhow!("connection lock poisoned"))?
            .remove(&id)
            .ok_or_else(|| anyhow!("unknown Direct TLS connection"))?;
        let mut writer = connection.writer.lock().await;
        writer.shutdown().await?;
        Ok(())
    }

    fn connection(&self, id: u64) -> Result<Arc<DirectTlsConnection>> {
        self.connections
            .lock()
            .map_err(|_| anyhow!("connection lock poisoned"))?
            .get(&id)
            .cloned()
            .ok_or_else(|| anyhow!("unknown Direct TLS connection"))
    }
}

impl Default for DirectTlsManager {
    fn default() -> Self {
        Self::new()
    }
}

fn tls_config(ca_certificate_pem: Option<&str>) -> Result<ClientConfig> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = ca_certificate_pem {
        let certificates: Vec<_> = certs(&mut pem.as_bytes()).collect::<Result<_, _>>()?;
        if certificates.is_empty() {
            bail!("the supplied CA file contains no certificates");
        }
        for certificate in certificates {
            roots.add(certificate)?;
        }
    }
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(config)
}
