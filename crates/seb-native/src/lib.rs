pub mod crypto;
pub mod dl;
pub mod gzip;
pub mod http;
pub mod secret;
pub mod time;
pub mod url;

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;

    #[test]
    fn crypto_hashes_hmac_pbkdf2_and_aes_roundtrip() {
        assert_eq!(
            crypto::sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let h2 = crypto::sha256_two_hex(b"hello", b"world");
        assert_eq!(h2, crypto::sha256_hex(b"helloworld"));
        let cstr = crypto::sha256_two_hex_cstr(b"hello", b"world");
        assert_eq!(cstr[64], 0);
        assert_eq!(std::str::from_utf8(&cstr[..64]).unwrap(), h2);

        let big_a = vec![b'a'; 400];
        let big_b = vec![b'b'; 400];
        let mut combined = big_a.clone();
        combined.extend_from_slice(&big_b);
        assert_eq!(
            crypto::sha256_two_hex(&big_a, &big_b),
            crypto::sha256_hex(&combined)
        );

        let mac = crypto::hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog")
            .expect("hmac");
        assert_eq!(
            crypto::hex_encode(&mac),
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );

        let mut dk = [0u8; 32];
        assert!(crypto::pbkdf2_hmac_sha1(b"password", b"salt", 1, &mut dk));
        assert!(crypto::ct_eq(&dk, &dk));
        let mut dk2 = dk;
        dk2[0] ^= 1;
        assert!(!crypto::ct_eq(&dk, &dk2));

        let key = [0x11u8; 32];
        let iv = [0x22u8; 16];
        let ct = crypto::aes256_cbc_encrypt(&key, &iv, b"seb-cbc-test-payload").expect("cbc enc");
        let pt = crypto::aes256_cbc_decrypt(&key, &iv, &ct).expect("cbc dec");
        assert_eq!(pt, b"seb-cbc-test-payload");
        assert!(crypto::aes256_cbc_decrypt(&key, &iv, &[]).is_none());

        let nonce = [0x33u8; 12];
        let gcm_ct = crypto::aes_gcm_encrypt(&key, &nonce, b"seb-gcm-payload").expect("gcm enc");
        let gcm_pt = crypto::aes_gcm_decrypt(&key, &gcm_ct).expect("gcm dec");
        assert_eq!(gcm_pt, b"seb-gcm-payload");
        let mut bad = gcm_ct.clone();
        bad[12] ^= 0xff;
        assert!(crypto::aes_gcm_decrypt(&key, &bad).is_none());
        assert!(crypto::aes_gcm_decrypt(&key, &[0u8; 10]).is_none());
    }

    #[test]
    fn gzip_roundtrip_peek_and_invalid_input() {
        let payload = b"Safe Exam Browser Linux native gzip compression test payload!".repeat(50);
        let compressed = gzip::gzip_compress(&payload).expect("compress");
        assert!(gzip::gzip_is_compressed(&compressed));
        assert!(!gzip::gzip_is_compressed(b"plain"));
        let peeked = gzip::gzip_peek(&compressed, 16).expect("peek");
        assert_eq!(peeked, &payload[..16]);
        let decompressed = gzip::gzip_decompress(&compressed).expect("decompress");
        assert_eq!(decompressed, payload);
        assert!(gzip::gzip_decompress(b"not-gzip").is_none());
        assert!(gzip::gzip_peek(&compressed, 0).is_none());
    }

    #[test]
    fn url_parsing_join_same_host_and_percent_decode() {
        let u = url::ParsedUrl::parse("https://user:pass@LMS.Example.Edu:443/a/b/../c?x=1#top")
            .expect("parse");
        assert_eq!(u.scheme(), "https");
        assert_eq!(u.username(), "user");
        assert_eq!(u.password(), Some("pass"));
        assert_eq!(u.host_str(), Some("lms.example.edu"));
        assert_eq!(u.port(), None);
        assert_eq!(u.port_or_known_default(), Some(443));
        assert_eq!(u.path(), "/a/c");
        assert_eq!(u.query(), Some("x=1"));
        assert_eq!(u.fragment(), Some("top"));
        assert_eq!(u.origin_string(), "https://lms.example.edu");

        let joined = u.join("../quiz/start.php?id=9").expect("join");
        assert_eq!(joined.to_string(), "https://user:pass@lms.example.edu/quiz/start.php?id=9");

        let ipv6 = url::ParsedUrl::parse("https://[::1]:8443/api").expect("ipv6");
        assert_eq!(ipv6.host_str(), Some("[::1]"));
        assert_eq!(ipv6.port(), Some(8443));

        assert!(url::same_host_fast(
            "https://LMS.Example.Edu/page",
            "http://lms.example.edu:8080/asset.js"
        ));
        assert!(!url::same_host_fast(
            "https://lms.example.edu/page",
            "https://evil.example.org/asset.js"
        ));

        assert!(matches!(url::percent_decode_cow("plain-text"), Cow::Borrowed("plain-text")));
        assert_eq!(url::percent_decode_cow("hello%20world%2F1"), "hello world/1");
        assert!(url::ParsedUrl::parse("no-scheme").is_err());
    }

    #[test]
    fn crypto_rfc_and_nist_test_vectors() {
        assert_eq!(
            crypto::sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            crypto::sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            crypto::hex_encode(&crypto::sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            crypto::hex_encode(&crypto::sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );

        let mut dk20 = [0u8; 20];
        assert!(crypto::pbkdf2_hmac_sha1(b"password", b"salt", 1, &mut dk20));
        assert_eq!(
            crypto::hex_encode(&dk20),
            "0c60c80f961f0e71f3a9b524af6012062fe037a6"
        );
        assert!(crypto::pbkdf2_hmac_sha1(b"password", b"salt", 2, &mut dk20));
        assert_eq!(
            crypto::hex_encode(&dk20),
            "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"
        );
        assert!(crypto::pbkdf2_hmac_sha1(b"password", b"salt", 4096, &mut dk20));
        assert_eq!(
            crypto::hex_encode(&dk20),
            "4b007901b765489abead49d926f721d065a429c1"
        );

        let mut dk25 = [0u8; 25];
        assert!(crypto::pbkdf2_hmac_sha1(
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            &mut dk25
        ));
        assert_eq!(
            crypto::hex_encode(&dk25),
            "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038"
        );

        let long_pw = [b'x'; 80];
        let mut dk32 = [0u8; 32];
        assert!(crypto::pbkdf2_hmac_sha1(&long_pw, b"salt1234", 10, &mut dk32));
        assert!(!crypto::pbkdf2_hmac_sha1(b"pw", b"salt", 0, &mut dk32));

        let long_key = [0xaa; 131];
        let mac_long = crypto::hmac_sha256(
            &long_key,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        )
        .unwrap();
        assert_eq!(
            crypto::hex_encode(&mac_long),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );

        let mut rnd = [0u8; 32];
        assert!(crypto::rand_bytes(&mut rnd));
        assert_ne!(rnd, [0u8; 32]);
    }

    #[test]
    fn local_time_formats_non_empty() {
        let s = time::format_local_time("%Y-%m-%d %H:%M:%S");
        assert_eq!(s.len(), 19);
    }

    #[test]
    fn http_client_loopback_methods_and_303_redirect() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..6 {
                let Ok((mut stream, _)) = listener.accept() else { break };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req = [0u8; 4096];
                let n = stream.read(&mut req).unwrap_or(0);
                let head = String::from_utf8_lossy(&req[..n]);
                let first_line = head.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                if path == "/redir303" {
                    let resp = "HTTP/1.1 303 See Other\r\nLocation: /target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else if method == "HEAD" {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 123\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else {
                    let body = format!("{method}:{path}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });

        let base = format!("http://{addr}");
        let mut client = http::HttpClient::new(Duration::from_secs(5), true);

        let r_get = client.request("GET", &format!("{base}/a"), &[], None).unwrap();
        assert_eq!(r_get.status, 200);
        assert_eq!(r_get.text(), "GET:/a");

        let r_put = client.request("PUT", &format!("{base}/b"), &[], Some(b"")).unwrap();
        assert_eq!(r_put.text(), "PUT:/b");

        let r_del = client.request("DELETE", &format!("{base}/c"), &[], Some(b"x=1")).unwrap();
        assert_eq!(r_del.text(), "DELETE:/c");

        let r_head = client.request("HEAD", &format!("{base}/h"), &[], None).unwrap();
        assert_eq!(r_head.status, 200);
        assert!(r_head.body.is_empty());

        let r_303 = client
            .request("POST", &format!("{base}/redir303"), &[], Some(b"payload"))
            .unwrap();
        assert_eq!(r_303.status, 200);
        assert_eq!(r_303.text(), "GET:/target");

        let _ = server.join();
    }

    #[test]
    fn empty_aes_and_corrupt_gzip_peek_edge_cases() {
        let key = [0x42u8; 32];
        let iv = [0x11u8; 16];
        let nonce = [0x22u8; 12];
        let cbc_ct = crypto::aes256_cbc_encrypt(&key, &iv, b"").unwrap();
        assert!(crypto::aes256_cbc_decrypt(&key, &iv, &cbc_ct).unwrap().is_empty());
        let gcm_ct = crypto::aes_gcm_encrypt(&key, &nonce, b"").unwrap();
        assert!(crypto::aes_gcm_decrypt(&key, &gcm_ct).unwrap().is_empty());

        let corrupt_gz = [0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff];
        assert!(gzip::gzip_peek(&corrupt_gz, 4).is_none());
    }
}
