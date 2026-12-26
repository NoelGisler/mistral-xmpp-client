use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, RwLock};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};

/// A single XMPP TCP/TLS connection (Direct TLS per XEP-0368)
pub struct XmppConnection {
    writer: Arc<Mutex<tokio::io::WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>>>,
    reader_handle: tokio::task::JoinHandle<()>,
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectOptions {
    pub host: String,
    pub port: u16,
    pub domain: String,
    /// PEM-encoded CA certificate for self-signed certs (optional)
    pub ca_cert_pem: Option<String>,
    /// Accept invalid certs (dev only!)
    pub danger_accept_invalid_certs: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamEvent {
    pub connection_id: String,
    pub data: String,
}

type ConnectionMap = Arc<RwLock<HashMap<String, Arc<XmppConnection>>>>;

pub struct ConnectionManager {
    connections: ConnectionMap,
    app_handle: tauri::AppHandle,
}

impl ConnectionManager {
    pub fn new(app_handle: tauri::AppHandle) -> Self {
        Self {
            connections: Arc::new(RwLock::new(HashMap::new())),
            app_handle,
        }
    }

    pub async fn connect(&self, opts: ConnectOptions) -> Result<String> {
        use tauri::Emitter;

        let conn_id = uuid::Uuid::new_v4().to_string();

        // Build TLS config
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        if let Some(pem) = &opts.ca_cert_pem {
            let certs: Vec<_> = rustls_pemfile::certs(&mut pem.as_bytes())
                .collect::<std::result::Result<_, _>>()?;
            for cert in certs {
                let _ = root_store.add(cert);
            }
        }

        let config = if opts.danger_accept_invalid_certs {
            // Dev mode: accept any cert
            let config = ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerifier))
                .with_no_client_auth();
            config
        } else {
            ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth()
        };

        let connector = TlsConnector::from(Arc::new(config));

        // TCP connect
        let addr = format!("{}:{}", opts.host, opts.port);
        let tcp = TcpStream::connect(&addr).await
            .map_err(|e| anyhow!("TCP connect to {} failed: {}", addr, e))?;

        // TLS handshake (Direct TLS - no STARTTLS)
        let server_name = ServerName::try_from(opts.domain.clone())
            .map_err(|e| anyhow!("Invalid DNS name '{}': {}", opts.domain, e))?;
        let tls = connector.connect(server_name, tcp).await
            .map_err(|e| anyhow!("TLS handshake failed: {}", e))?;

        let (mut reader, writer) = tokio::io::split(tls);
        let writer = Arc::new(Mutex::new(writer));

        // Spawn reader task that emits XML data to frontend
        let app = self.app_handle.clone();
        let cid = conn_id.clone();
        let reader_handle = tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) => {
                        let _ = app.emit("xmpp://disconnected", StreamEvent {
                            connection_id: cid.clone(),
                            data: String::new(),
                        });
                        break;
                    }
                    Ok(n) => {
                        let data = String::from_utf8_lossy(&buf[..n]).to_string();
                        let _ = app.emit("xmpp://data", StreamEvent {
                            connection_id: cid.clone(),
                            data,
                        });
                    }
                    Err(e) => {
                        let _ = app.emit("xmpp://error", StreamEvent {
                            connection_id: cid.clone(),
                            data: e.to_string(),
                        });
                        break;
                    }
                }
            }
        });

        let conn = Arc::new(XmppConnection {
            writer,
            reader_handle,
            id: conn_id.clone(),
        });

        self.connections.write().await.insert(conn_id.clone(), conn);
        Ok(conn_id)
    }

    pub async fn send(&self, conn_id: &str, data: &str) -> Result<()> {
        let conns = self.connections.read().await;
        let conn = conns.get(conn_id)
            .ok_or_else(|| anyhow!("Connection {} not found", conn_id))?;
        let mut writer = conn.writer.lock().await;
        writer.write_all(data.as_bytes()).await?;
        writer.flush().await?;
        Ok(())
    }

    pub async fn disconnect(&self, conn_id: &str) -> Result<()> {
        let mut conns = self.connections.write().await;
        if let Some(conn) = conns.remove(conn_id) {
            conn.reader_handle.abort();
            let mut writer = conn.writer.lock().await;
            let _ = writer.shutdown().await;
        }
        Ok(())
    }
}

/// Dev-only: accept any certificate. DO NOT use in production.
#[derive(Debug)]
struct NoVerifier;

impl tokio_rustls::rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[tokio_rustls::rustls::pki_types::CertificateDer<'_>],
        _server_name: &tokio_rustls::rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> std::result::Result<tokio_rustls::rustls::client::danger::ServerCertVerified, tokio_rustls::rustls::Error> {
        Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> std::result::Result<tokio_rustls::rustls::client::danger::HandshakeSignatureValid, tokio_rustls::rustls::Error> {
        Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> std::result::Result<tokio_rustls::rustls::client::danger::HandshakeSignatureValid, tokio_rustls::rustls::Error> {
        Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        vec![
            tokio_rustls::rustls::SignatureScheme::RSA_PKCS1_SHA256,
            tokio_rustls::rustls::SignatureScheme::RSA_PKCS1_SHA384,
            tokio_rustls::rustls::SignatureScheme::RSA_PKCS1_SHA512,
            tokio_rustls::rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            tokio_rustls::rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            tokio_rustls::rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            tokio_rustls::rustls::SignatureScheme::RSA_PSS_SHA256,
            tokio_rustls::rustls::SignatureScheme::RSA_PSS_SHA384,
            tokio_rustls::rustls::SignatureScheme::RSA_PSS_SHA512,
            tokio_rustls::rustls::SignatureScheme::ED25519,
        ]
    }
}
