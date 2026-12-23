//! A consumer in client-certificate mode admits callers its caller CA signed and refuses a
//! Grid CA certificate or no certificate at the handshake, from the chart's own render.

#[path = "support/http.rs"]
mod http;
#[path = "support/logs.rs"]
mod logs;
#[path = "support/ports.rs"]
mod ports;

#[cfg(test)]
#[expect(
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::disallowed_methods,
    reason = "tests; waits poll a deadline with thread::sleep"
)]
mod tests {
    use std::{
        io::{BufRead as _, BufReader, Read as _, Write as _},
        net::TcpStream,
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        thread,
        time::{Duration, Instant},
    };

    use certs::{CaCert, SiteCertOutput, generate_ca, generate_site_cert};
    use rustls::{
        AlertDescription, ClientConfig, ClientConnection, RootCertStore, StreamOwned,
        pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject as _},
    };

    use super::{
        http::read_request,
        logs::gateway_output_on_failure,
        ports::{bound_listener, free_port},
    };

    /// How long the gateway may take to serve its first request.
    const DEADLINE: Duration = Duration::from_secs(30);

    #[test]
    fn the_chart_render_admits_only_the_caller_ca() {
        let work = fresh_work("consumer-client-certificate");
        let caller_ca = generate_ca("frontdoor-ca").expect("caller ca");
        let grid_ca = generate_ca("grid-ca").expect("grid ca");
        let backend = Backend::start();
        let Some(yaml) = chart_render(&work, &caller_ca, &grid_ca, &backend.addr) else {
            return;
        };
        let caller = generate_site_cert(&caller_ca, "litellm").expect("caller");
        let site = generate_site_cert(&grid_ca, "site-b").expect("grid site");
        let gateway = Gateway::start(&work, &yaml);
        eventually("the caller is served", || {
            gateway.chat(&caller_ca, Some(&caller)) == Outcome::Status(200)
        });
        let served = backend.chats();
        assert_eq!(
            gateway.chat(&caller_ca, Some(&site)),
            Outcome::Alert(AlertDescription::UnknownCA),
            "a Grid CA certificate fails the handshake"
        );
        assert_eq!(
            gateway.chat(&caller_ca, None),
            Outcome::Alert(AlertDescription::CertificateRequired),
            "a caller without a certificate fails the handshake"
        );
        assert_eq!(backend.chats(), served, "no rejected caller reaches the backend");
        assert_eq!(
            gateway.chat(&caller_ca, Some(&caller)),
            Outcome::Status(200),
            "the caller is still served"
        );
        assert_eq!(backend.chats(), served + 1, "the caller reaches the backend");
        drop(gateway);
        let _cleaned = std::fs::remove_dir_all(&work);
    }

    // ---------------------------------------------------------------------------
    // Test Utilities
    // ---------------------------------------------------------------------------

    /// The chart's client-certificate consumer render, moved to this test's files and ports, or
    /// `None` when helm is absent and skipping is asked for.
    fn chart_render(work: &Path, caller_ca: &CaCert, grid_ca: &CaCert, backend: &str) -> Option<String> {
        let chart = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../charts/praxis-gateway");
        let output = match Command::new("helm")
            .args(["template", "render"])
            .arg(&chart)
            .args([
                "--set=praxisConfig.source=render",
                "--set=grid.siteName=site-a",
                "--set=image.flavor=grid-gateway",
                "--set=praxisConfig.render.model=llama",
                "--set=praxisConfig.render.auth.mode=client-certificate",
                "--set=praxisConfig.render.auth.clientCertificate.caSecretName=frontdoor-ca",
                "--set=listenerTls.secretName=consumer-listener",
                "--set=praxisConfig.render.backends[0].cluster=local",
                &format!("--set=praxisConfig.render.backends[0].endpoints[0]={backend}"),
                "--set=praxisConfig.render.backends[0].transport.mode=plaintext",
            ])
            .args(["--show-only", "templates/gateway-config.yaml"])
            .output()
        {
            Ok(output) => output,
            Err(_) if std::env::var("GRID_SKIP_CHART_RENDER").is_ok_and(|skip| skip == "1") => return None,
            Err(error) => panic!("helm is needed to render the chart ({error}); set GRID_SKIP_CHART_RENDER=1 to skip"),
        };
        assert!(
            output.status.success(),
            "helm template: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let config_map: serde_yaml::Value = serde_yaml::from_slice(&output.stdout).expect("a ConfigMap");
        let yaml = config_map["data"]["praxis.yaml"].as_str().expect("praxis.yaml");
        let listener = write_dir(
            work,
            "listener-tls",
            &generate_site_cert(caller_ca, "site-a").expect("listener"),
        );
        let client_ca = work.join("client-ca");
        std::fs::create_dir_all(&client_ca).expect("client ca dir");
        std::fs::write(client_ca.join("ca.crt"), &caller_ca.cert_pem).expect("client ca");
        assert_ne!(caller_ca.cert_pem, grid_ca.cert_pem, "two distinct CAs");
        let (listen, admin) = (free_port(), free_port());
        std::fs::write(work.join("ports"), listen.to_string()).expect("ports");
        // The backend and its health check are on loopback, which praxis refuses without the
        // test-only opt-ins.
        Some(
            format!("insecure_options:\n  allow_private_endpoints: true\n  allow_private_health_checks: true\n{yaml}")
                .replace("/etc/praxis/listener-tls/", &format!("{}/", listener.display()))
                .replace("/etc/praxis/client-ca/", &format!("{}/", client_ca.display()))
                .replace("0.0.0.0:8080", &format!("127.0.0.1:{listen}"))
                .replace("127.0.0.1:9901", &format!("127.0.0.1:{admin}")),
        )
    }

    /// `leaf` and its key under `work/name`.
    fn write_dir(work: &Path, name: &str, leaf: &SiteCertOutput) -> PathBuf {
        let dir = work.join(name);
        std::fs::create_dir_all(&dir).expect("tls dir");
        std::fs::write(dir.join("tls.crt"), &leaf.cert_pem).expect("cert");
        std::fs::write(dir.join("tls.key"), &leaf.key_pem).expect("key");
        dir
    }

    fn fresh_work(name: &str) -> PathBuf {
        let work = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
        let _cleared = std::fs::remove_dir_all(&work);
        std::fs::create_dir_all(&work).expect("work dir");
        work
    }

    /// A plaintext backend answering 200 to every request, counting chat requests apart from
    /// its health checks.
    struct Backend {
        addr: String,
        chats: Arc<AtomicUsize>,
    }

    impl Backend {
        fn start() -> Self {
            let listener = bound_listener();
            let addr = listener.local_addr().expect("backend addr").to_string();
            let chats = Arc::new(AtomicUsize::new(0));
            let counted = Arc::clone(&chats);
            thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { continue };
                    let counted = Arc::clone(&counted);
                    thread::spawn(move || {
                        while let Ok((head, _body)) = read_request(&mut stream) {
                            if head.starts_with("POST /v1/chat/completions") {
                                counted.fetch_add(1, Ordering::SeqCst);
                            }
                            if stream
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                .is_err()
                            {
                                return;
                            }
                        }
                    });
                }
            });
            Self { addr, chats }
        }

        fn chats(&self) -> usize {
            self.chats.load(Ordering::SeqCst)
        }
    }

    /// How a chat request ended.
    #[derive(Debug, PartialEq)]
    enum Outcome {
        /// The gateway answered with this status.
        Status(u16),
        /// The gateway refused the handshake with this alert.
        Alert(AlertDescription),
        /// Anything else, described.
        Failed(String),
    }

    impl Outcome {
        /// The alert inside `error` when the server refused the handshake, else the error.
        fn from_io(error: &std::io::Error) -> Self {
            match error.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>()) {
                Some(rustls::Error::AlertReceived(alert)) => Self::Alert(*alert),
                _ => Self::Failed(error.to_string()),
            }
        }
    }

    /// Wait until `done`, failing past [`DEADLINE`].
    fn eventually(what: &str, done: impl Fn() -> bool) {
        let deadline = Instant::now() + DEADLINE;
        while !done() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(100));
        }
    }

    /// Collect `pipe`'s lines into `lines` on a background thread.
    fn drain(pipe: impl std::io::Read + Send + 'static, lines: Arc<Mutex<Vec<String>>>) {
        thread::spawn(move || {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                lines.lock().expect("output").push(line);
            }
        });
    }

    /// The gateway binary serving `yaml`, killed on drop.
    struct Gateway {
        child: Child,
        output: Arc<Mutex<Vec<String>>>,
        listen: u16,
    }

    impl Gateway {
        fn start(work: &Path, yaml: &str) -> Self {
            let config = work.join("praxis.yaml");
            std::fs::write(&config, yaml).expect("praxis config");
            let listen = std::fs::read_to_string(work.join("ports"))
                .expect("ports")
                .trim()
                .parse()
                .expect("listen port");
            let mut child = Command::new(env!("CARGO_BIN_EXE_grid-gateway"))
                .arg("--config")
                .arg(&config)
                .env("RUST_LOG", "info")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn gateway");
            let output = Arc::new(Mutex::new(Vec::new()));
            drain(child.stdout.take().expect("stdout"), Arc::clone(&output));
            drain(child.stderr.take().expect("stderr"), Arc::clone(&output));
            Self { child, output, listen }
        }

        /// A chat request on a fresh connection presenting `leaf`, and how it ended.
        fn chat(&self, ca: &CaCert, leaf: Option<&SiteCertOutput>) -> Outcome {
            let mut roots = RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(ca.cert_pem.as_bytes()) {
                roots.add(cert.expect("ca pem")).expect("root");
            }
            let builder = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_root_certificates(roots);
            let config = match leaf {
                Some(leaf) => {
                    let chain = CertificateDer::pem_slice_iter(leaf.cert_pem.as_bytes())
                        .collect::<Result<Vec<_>, _>>()
                        .expect("client chain");
                    let key = PrivateKeyDer::from_pem_slice(leaf.key_pem.as_bytes()).expect("client key");
                    builder.with_client_auth_cert(chain, key).expect("client config")
                },
                None => builder.with_no_client_auth(),
            };
            let name = ServerName::try_from("site-a.grid.internal").expect("server name");
            let connection = ClientConnection::new(Arc::new(config), name).expect("client connection");
            let tcp = match TcpStream::connect(("127.0.0.1", self.listen)) {
                Ok(tcp) => tcp,
                Err(error) => return Outcome::Failed(error.to_string()),
            };
            tcp.set_read_timeout(Some(Duration::from_secs(5)))
                .expect("read timeout");
            let mut stream = StreamOwned::new(connection, tcp);
            let body = r#"{"model":"llama","messages":[]}"#;
            let request = format!(
                "POST /v1/chat/completions HTTP/1.1\r\nHost: site-a.grid.internal\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            if let Err(error) = stream.write_all(request.as_bytes()) {
                return Outcome::from_io(&error);
            }
            let mut response = Vec::new();
            if let Err(error) = stream.read_to_end(&mut response)
                && response.is_empty()
            {
                return Outcome::from_io(&error);
            }
            String::from_utf8_lossy(&response)
                .split_whitespace()
                .nth(1)
                .and_then(|status| status.parse().ok())
                .map_or_else(|| Outcome::Failed("no status line".to_owned()), Outcome::Status)
        }
    }

    impl Drop for Gateway {
        fn drop(&mut self) {
            gateway_output_on_failure(&self.output);
            let _killed = self.child.kill();
            let _reaped = self.child.wait();
        }
    }
}
