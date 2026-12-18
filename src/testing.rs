//! A local stand-in for Firebase, for tests of the HTTPS client.
//!
//! [`FakeFirebase`] listens on the loopback interface with a certificate made
//! for the run and answers for Firebase's own host names, so tests exercise
//! the real request URLs, the real TLS settings and the HTTPS-only client.
//! Nothing reaches the network.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use reqwest::ClientBuilder;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::{RootCertStore, ServerConfig};

/// Host of the test project's database.
pub const DATABASE_HOST: &str = "hermes-test-default-rtdb.firebaseio.com";
const HOSTS: [&str; 3] = [DATABASE_HOST, "identitytoolkit.googleapis.com", "securetoken.googleapis.com"];

/// One request the server received.
#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub host: String,
    /// Path and query, exactly as sent.
    pub target: String,
    pub body: String,
}

impl Request {
    /// The path without the query.
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or_default()
    }

    /// Whether this is a token refresh.
    pub fn is_refresh(&self) -> bool {
        self.host == "securetoken.googleapis.com"
    }
}

/// What the server answers.
pub enum Reply {
    /// A complete reply.
    Full(u16, String),
    /// A successful reply with this `Date` header.
    Dated(&'static str, String),
    /// A reply that promises more than it sends before the connection closes.
    CutOff(String),
    /// The connection closes without a reply.
    Hangup,
}

impl Reply {
    pub fn ok(body: impl ToString) -> Reply {
        Reply::Full(200, body.to_string())
    }

    /// A successful token refresh for the user `u1`.
    pub fn tokens(id_token: &str, refresh_token: &str, expires_in: &str) -> Reply {
        Reply::ok(serde_json::json!({
            "user_id": "u1", "id_token": id_token, "refresh_token": refresh_token, "expires_in": expires_in,
        }))
    }
}

/// The running server. It stops with the runtime it was started on.
pub struct FakeFirebase {
    address: SocketAddr,
    pub roots: RootCertStore,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl FakeFirebase {
    /// Starts a server that answers each request with `answer`.
    pub async fn start(answer: impl Fn(&Request) -> Reply + Send + Sync + 'static) -> Self {
        let certified = rcgen::generate_simple_self_signed(HOSTS.map(str::to_owned)).unwrap();
        let certificate = certified.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()));
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                // A client that refuses the certificate ends the handshake here.
                let Ok(mut tls) = acceptor.accept(tcp).await else { continue };
                let Some(request) = read_request(&mut tls).await else { continue };
                let reply = answer(&request);
                seen.lock().unwrap().push(request);
                let text = match reply {
                    Reply::Full(status, body) => {
                        format!("HTTP/1.1 {status} Test\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}", body.len())
                    }
                    Reply::Dated(date, body) => {
                        let length = body.len();
                        format!("HTTP/1.1 200 OK\r\nconnection: close\r\ndate: {date}\r\ncontent-length: {length}\r\n\r\n{body}")
                    }
                    Reply::CutOff(body) => {
                        format!("HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}", body.len() + 100)
                    }
                    Reply::Hangup => String::new(),
                };
                let _ = tls.write_all(text.as_bytes()).await;
                let _ = tls.shutdown().await;
            }
        });
        Self { address, roots, requests }
    }

    /// Points Firebase's host names at this server.
    pub fn route(&self, builder: ClientBuilder) -> ClientBuilder {
        HOSTS.iter().fold(builder, |builder, host| builder.resolve(host, self.address))
    }

    /// Every request received so far.
    pub fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }

    /// The requests that went to the database.
    pub fn database_requests(&self) -> Vec<Request> {
        self.requests().into_iter().filter(|request| request.host == DATABASE_HOST).collect()
    }
}

/// Reads one HTTP/1.1 request with an optional `Content-Length` body.
async fn read_request(stream: &mut (impl AsyncRead + Unpin)) -> Option<Request> {
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(position) = data.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(count) => data.extend_from_slice(&chunk[..count]),
        }
    };
    let head = String::from_utf8(data[..head_end].to_vec()).ok()?;
    let header = |name: &str| {
        head.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim().to_owned())
        })
    };
    let length: usize = header("content-length").and_then(|value| value.parse().ok()).unwrap_or(0);
    while data.len() < head_end + length {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(count) => data.extend_from_slice(&chunk[..count]),
        }
    }
    let mut first = head.lines().next()?.split(' ');
    Some(Request {
        method: first.next()?.to_owned(),
        target: first.next()?.to_owned(),
        host: header("host")?,
        body: String::from_utf8(data[head_end..].to_vec()).ok()?,
    })
}
