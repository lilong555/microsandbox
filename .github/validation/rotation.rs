    struct RotationSession {
        guest: rustls::ClientConnection,
        send: mpsc::Sender<Bytes>,
        receive: mpsc::Receiver<Bytes>,
        upstream: tokio_rustls::server::TlsStream<TcpStream>,
        relay: tokio::task::JoinHandle<io::Result<()>>,
    }

    impl RotationSession {
        async fn open(state: Arc<TlsState>, via_connect: bool) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let stream = accept_with_deadline(listener).await.unwrap();
                TlsAcceptor::from(upstream_server_config())
                    .accept(stream)
                    .await
                    .unwrap()
            });
            let shared = Arc::new(SharedState::new(8));
            let guest_dst: SocketAddr = "203.0.113.10:443".parse().unwrap();
            shared.cache_resolved_hostname(
                "example.com",
                crate::netstack::shared::ResolvedHostnameFamily::Ipv4,
                [guest_dst.ip()],
                Duration::from_secs(60),
            );
            let mut guest = guest_client(&state);
            let (send, from_guest) = mpsc::channel(8);
            let (to_guest, mut receive) = mpsc::channel(8);
            send_client_tls_output(&mut guest, &send).await;
            let relay = tokio::spawn(intercept_relay(
                guest_dst,
                UpstreamTcpTarget::direct(address),
                "example.com",
                via_connect,
                true,
                Vec::new(),
                from_guest,
                to_guest,
                shared,
                state,
                Arc::new(ProxyConnectState::new()),
                None,
                None,
            ));
            complete_relay_handshake(&mut guest, &send, &mut receive).await;
            Self {
                guest,
                send,
                receive,
                upstream: server.await.unwrap(),
                relay,
            }
        }

        async fn request(&mut self, rotated: bool) {
            let req = b"GET / HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer $MSB_KEY\r\n\r\n";
            self.guest.writer().write_all(req).unwrap();
            send_client_tls_output(&mut self.guest, &self.send).await;
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") {
                assert!(headers.len() < 4096);
                headers.push(self.upstream.read_u8().await.unwrap());
            }
            let expected = if rotated {
                "rotated-fixture"
            } else {
                "real-secret-value"
            };
            let header = format!("Authorization: Bearer {expected}");
            assert!(
                std::str::from_utf8(&headers)
                    .unwrap()
                    .lines()
                    .any(|line| line == header)
            );
            let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            self.upstream.write_all(reply).await.unwrap();
            self.upstream.flush().await.unwrap();
            let mut received = Vec::new();
            while received.len() < reply.len() {
                let bytes = self.receive.recv().await.unwrap();
                self.guest.read_tls(&mut bytes.as_ref()).unwrap();
                self.guest.process_new_packets().unwrap();
                let mut buf = [0; 512];
                while let Ok(n) = self.guest.reader().read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    received.extend_from_slice(&buf[..n]);
                }
            }
            assert_eq!(received, reply);
        }

        async fn close(mut self) {
            self.upstream.shutdown().await.unwrap();
            self.relay.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn live_rotation_keep_alive() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        for via_connect in [false, true] {
            tokio::time::timeout(Duration::from_secs(25), async {
                    let state = test_tls_state(host_bound_secret_config());
                    let mut existing = RotationSession::open(state.clone(), via_connect).await;
                    existing.request(false).await;
                    state.secrets.rotate_value("API_KEY", "rotated-fixture".into()).unwrap();
                    let start = std::time::Instant::now();
                    let mut fresh = RotationSession::open(state.clone(), via_connect).await;
                    fresh.request(true).await;
                    println!("via_connect={via_connect} first new connection used the rotated value at {:?}", start.elapsed());
                    for poll in 1..=4 {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        existing.request(false).await;
                        fresh.request(true).await;
                        println!("via_connect={via_connect} poll={poll} reused=previous fresh=rotated elapsed={:?}", start.elapsed());
                    }
                    existing.close().await;
                    fresh.close().await;
                    let mut reopened = RotationSession::open(state, via_connect).await;
                    reopened.request(true).await;
                    reopened.close().await;
                    println!("via_connect={via_connect} reconnected=rotated");
                }).await.expect("TLS rotation timed out");
        }
    }
