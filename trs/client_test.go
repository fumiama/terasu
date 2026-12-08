package trs

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/fumiama/terasu"
)

func readClientHelloFromWire(r io.Reader) (recordLens []int, sni string, err error) {
	var handshakeBuf bytes.Buffer
	var expectedHandshakeLen int

	hdr := make([]byte, 5)
	for {
		if _, err = io.ReadFull(r, hdr); err != nil {
			return recordLens, "", err
		}
		if hdr[0] != 22 { // handshake record
			return recordLens, "", errors.New("unexpected non-handshake TLS record")
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		recordLens = append(recordLens, recLen)
		payload := make([]byte, recLen)
		if _, err = io.ReadFull(r, payload); err != nil {
			return recordLens, "", err
		}
		handshakeBuf.Write(payload)

		if expectedHandshakeLen == 0 && handshakeBuf.Len() >= 4 {
			b := handshakeBuf.Bytes()
			if b[0] != 1 { // ClientHello
				return recordLens, "", errors.New("unexpected non-ClientHello handshake message")
			}
			expectedHandshakeLen = 4 + (int(b[1])<<16 | int(b[2])<<8 | int(b[3]))
		}
		if expectedHandshakeLen > 0 && handshakeBuf.Len() >= expectedHandshakeLen {
			break
		}
	}

	sni, err = extractClientHelloSNI(handshakeBuf.Bytes()[:expectedHandshakeLen])
	return recordLens, sni, err
}

func extractClientHelloSNI(msg []byte) (string, error) {
	if len(msg) < 4+2+32+1 {
		return "", errors.New("truncated ClientHello")
	}
	pos := 4 + 2 + 32 // header + legacy_version + random
	sessIDLen := int(msg[pos])
	pos += 1 + sessIDLen
	if pos+2 > len(msg) {
		return "", errors.New("truncated cipher suites length")
	}
	csLen := int(binary.BigEndian.Uint16(msg[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(msg) {
		return "", errors.New("truncated compression methods length")
	}
	compLen := int(msg[pos])
	pos += 1 + compLen
	if pos == len(msg) {
		return "", nil
	}
	if pos+2 > len(msg) {
		return "", errors.New("truncated extensions length")
	}
	extsLen := int(binary.BigEndian.Uint16(msg[pos : pos+2]))
	pos += 2
	end := pos + extsLen
	if end > len(msg) {
		return "", errors.New("truncated extensions")
	}
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(msg[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(msg[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			return "", errors.New("truncated extension payload")
		}
		if extType == 0 { // server_name
			ext := msg[pos : pos+extLen]
			if len(ext) < 5 {
				return "", errors.New("truncated SNI extension")
			}
			listLen := int(binary.BigEndian.Uint16(ext[0:2]))
			if 2+listLen > len(ext) {
				return "", errors.New("invalid SNI list length")
			}
			cur := 2
			for cur+3 <= 2+listLen {
				nameType := ext[cur]
				nameLen := int(binary.BigEndian.Uint16(ext[cur+1 : cur+3]))
				cur += 3
				if cur+nameLen > 2+listLen {
					return "", errors.New("invalid SNI host length")
				}
				if nameType == 0 {
					return string(ext[cur : cur+nameLen]), nil
				}
				cur += nameLen
			}
		}
		pos += extLen
	}
	return "", nil
}

func TestClientHelloWireSNIAndFragmentation(t *testing.T) {
	origFrag := terasu.DefaultFirstFragmentLen
	defer func() { terasu.DefaultFirstFragmentLen = origFrag }()

	cases := []struct {
		name         string
		serverName   string
		maxVersion   uint16
		fragLen      int
		opts         Options
		wantSNI      string
		wantFirstRec int
		wantMultiRec bool
	}{
		{
			name:         "trailing_dot_only_tls13",
			serverName:   "registry-1.docker.io",
			maxVersion:   tls.VersionTLS13,
			fragLen:      0,
			opts:         Options{TrailingDotSNI: true},
			wantSNI:      "registry-1.docker.io.",
			wantMultiRec: false,
		},
		{
			name:         "trailing_dot_and_fragment_tls13",
			serverName:   "auth.docker.io",
			maxVersion:   tls.VersionTLS13,
			fragLen:      4,
			opts:         Options{TrailingDotSNI: true},
			wantSNI:      "auth.docker.io.",
			wantFirstRec: 4,
			wantMultiRec: true,
		},
		{
			name:         "trailing_dot_only_tls12",
			serverName:   "huggingface.co",
			maxVersion:   tls.VersionTLS12,
			fragLen:      0,
			opts:         Options{TrailingDotSNI: true},
			wantSNI:      "huggingface.co.",
			wantMultiRec: false,
		},
		{
			name:         "already_has_trailing_dot",
			serverName:   "example.com.",
			maxVersion:   tls.VersionTLS13,
			fragLen:      0,
			opts:         Options{TrailingDotSNI: true},
			wantSNI:      "example.com.",
			wantMultiRec: false,
		},
		{
			name:         "ip_literal_omits_sni",
			serverName:   "127.0.0.1",
			maxVersion:   tls.VersionTLS13,
			fragLen:      0,
			opts:         Options{TrailingDotSNI: true},
			wantSNI:      "",
			wantMultiRec: false,
		},
		{
			name:         "fragment_only_no_trailing_dot",
			serverName:   "huggingface.co",
			maxVersion:   tls.VersionTLS13,
			fragLen:      4,
			opts:         Options{TrailingDotSNI: false},
			wantSNI:      "huggingface.co",
			wantFirstRec: 4,
			wantMultiRec: true,
		},
		{
			name:         "disabled_standard_clienthello",
			serverName:   "huggingface.co",
			maxVersion:   tls.VersionTLS13,
			fragLen:      0,
			opts:         Options{TrailingDotSNI: false},
			wantSNI:      "huggingface.co",
			wantMultiRec: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			terasu.DefaultFirstFragmentLen = tc.fragLen

			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			type captureResult struct {
				recLens []int
				sni     string
				err     error
			}
			ch := make(chan captureResult, 1)
			go func() {
				srv, acceptErr := ln.Accept()
				if acceptErr != nil {
					ch <- captureResult{err: acceptErr}
					return
				}
				defer srv.Close()
				_ = srv.SetReadDeadline(time.Now().Add(3 * time.Second))
				recLens, sni, readErr := readClientHelloFromWire(srv)
				ch <- captureResult{recLens: recLens, sni: sni, err: readErr}
			}()

			raw, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()

			c := ClientWithOptions(terasu.NewConn(raw), &tls.Config{
				ServerName:         tc.serverName,
				MinVersion:         tls.VersionTLS12,
				MaxVersion:         tc.maxVersion,
				InsecureSkipVerify: true,
			}, tc.opts)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = c.HandshakeContext(ctx)

			res := <-ch
			if res.err != nil {
				t.Fatalf("failed reading ClientHello: %v", res.err)
			}
			if res.sni != tc.wantSNI {
				t.Errorf("wire SNI = %q, want %q", res.sni, tc.wantSNI)
			}
			if tc.wantMultiRec {
				if len(res.recLens) < 2 {
					t.Errorf("expected fragmented ClientHello records, got %v", res.recLens)
				} else if res.recLens[0] != tc.wantFirstRec {
					t.Errorf("first record payload len = %d, want %d (records=%v)", res.recLens[0], tc.wantFirstRec, res.recLens)
				}
			} else if len(res.recLens) != 1 {
				t.Errorf("expected single unfragmented record, got %v", res.recLens)
			}
		})
	}
}

func generateTestCertBundle(t *testing.T, dnsName string) (caPEM, certPEM, keyPEM []byte, tlsCert tls.Certificate, rootPool *x509.CertPool) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "terasu-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}

	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}

	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER})

	tlsCert, err = tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	rootPool = x509.NewCertPool()
	rootPool.AppendCertsFromPEM(caPEM)
	return
}

func TestDialTLSContextCLFallbackOnStrictGoServer(t *testing.T) {
	const host = "example.com"
	_, _, _, cert, roots := generateTestCertBundle(t, host)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("ok"))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	cli := &http.Client{
		Transport: &http.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return DialTLSContextCL(ctx, network, addr, &tls.Config{
					ServerName: host,
					RootCAs:    roots,
					MinVersion: tls.VersionTLS12,
				}, func(_ context.Context, _ string) ([]string, error) {
					return []string{"127.0.0.1"}, nil
				})
			},
		},
	}

	resp, err := cli.Get("https://" + net.JoinHostPort(host, port) + "/")
	if err != nil {
		t.Fatalf("expected fallback to plain TLS on strict Go server, got error: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "ok" {
		t.Fatalf("body = %q, want ok", string(body))
	}
	if resp.TLS == nil || resp.TLS.ServerName != host {
		t.Fatalf("resp.TLS.ServerName = %v, want %q", resp.TLS, host)
	}
}

func TestFragmentationOnlyHTTP2(t *testing.T) {
	originalDot := terasu.DefaultTrailingDotSNI
	originalFrag := terasu.DefaultFirstFragmentLen
	terasu.DefaultTrailingDotSNI = false
	terasu.DefaultFirstFragmentLen = 4
	t.Cleanup(func() {
		terasu.DefaultTrailingDotSNI = originalDot
		terasu.DefaultFirstFragmentLen = originalFrag
	})

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		cfg := transport.TLSClientConfig.Clone()
		cfg.ServerName = "example.com"
		cfg.NextProtos = []string{"h2", "http/1.1"}
		return DialTLSContextWithConfigAndSystemResolver(ctx, network, addr, cfg)
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.TLS == nil || resp.TLS.NegotiatedProtocol != "h2" {
		t.Fatalf("protocol = %q, TLS = %+v, want HTTP/2 with TLS state", resp.Proto, resp.TLS)
	}
}

func TestClientKeepsStandardTLSCallbacksAndSessionCache(t *testing.T) {
	const host = "example.com"
	_, _, _, cert, roots := generateTestCertBundle(t, host)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequestClientCert,
		MaxVersion:   tls.VersionTLS12,
	}
	server.StartTLS()
	defer server.Close()

	type handshakeKey struct{}
	var certCalls, verifyCalls int
	config := &tls.Config{
		ServerName:         host,
		RootCAs:            roots,
		MaxVersion:         tls.VersionTLS12,
		ClientSessionCache: tls.NewLRUClientSessionCache(1),
		GetClientCertificate: func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			certCalls++
			if ctx := info.Context(); ctx == nil || ctx.Value(handshakeKey{}) != host {
				return nil, errors.New("missing client certificate handshake context")
			}
			return &tls.Certificate{}, nil
		},
		VerifyConnection: func(state tls.ConnectionState) error {
			verifyCalls++
			if state.ServerName != host || len(state.VerifiedChains) == 0 {
				return errors.New("missing verified TLS state")
			}
			return nil
		},
	}

	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), handshakeKey{}, host), 5*time.Second)
	defer cancel()
	for _, wantResume := range []bool{false, true} {
		raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		conn, ok := ClientWithOptions(raw, config, Options{TrailingDotSNI: true}).(*tls.Conn)
		if !ok {
			t.Fatal("expected a standard TLS connection")
		}
		if err := conn.HandshakeContext(ctx); err != nil {
			t.Fatal(err)
		}
		if conn.ConnectionState().DidResume != wantResume {
			t.Fatalf("DidResume = %v, want %v", !wantResume, wantResume)
		}
	}
	if certCalls != 1 || verifyCalls != 2 {
		t.Fatalf("certificate callback calls = %d, verification callback calls = %d, want 1 and 2", certCalls, verifyCalls)
	}
}

func TestClientKeepsEmptyCipherSuiteList(t *testing.T) {
	_, _, _, cert, _ := generateTestCertBundle(t, "example.com")
	for _, tc := range []struct {
		name         string
		version      uint16
		cipherSuites []uint16
		wantSuccess  bool
	}{
		{"TLS12_defaults", tls.VersionTLS12, nil, true},
		{"TLS12_empty", tls.VersionTLS12, []uint16{}, false},
		{"TLS13_empty", tls.VersionTLS13, []uint16{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, peer := net.Pipe()
			defer raw.Close()
			defer peer.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()

			server := tls.Server(peer, &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tc.version,
				MaxVersion:   tc.version,
			})
			serverResult := make(chan error, 1)
			go func() { serverResult <- server.HandshakeContext(ctx) }()

			// Omit SNI so the Go test server accepts the uTLS ClientHello.
			client, ok := Client(raw, &tls.Config{
				InsecureSkipVerify: true,
				MinVersion:         tc.version,
				MaxVersion:         tc.version,
				CipherSuites:       tc.cipherSuites,
			}).(*Conn)
			if !ok {
				t.Fatal("expected the default uTLS backend")
			}
			clientErr := client.HandshakeContext(ctx)
			serverErr := <-serverResult
			if ctx.Err() != nil || (clientErr == nil) != tc.wantSuccess || (serverErr == nil) != tc.wantSuccess {
				t.Fatalf("handshake errors: client = %v, server = %v, want success = %t", clientErr, serverErr, tc.wantSuccess)
			}
		})
	}
}

func TestClientCertificateKeepsEmptySignatureSchemeList(t *testing.T) {
	_, _, _, cert, _ := generateTestCertBundle(t, "example.com")
	req := utls.CertificateRequestInfo{
		Version:          utls.VersionTLS13,
		SignatureSchemes: []utls.SignatureScheme{utls.ECDSAWithP256AndSHA256},
	}
	converted := toUTLSCertificate(cert)
	if err := req.SupportsCertificate(&converted); err != nil {
		t.Fatalf("default signature schemes rejected the certificate: %v", err)
	}
	cert.SupportedSignatureAlgorithms = []tls.SignatureScheme{}
	converted = toUTLSCertificate(cert)
	if err := req.SupportsCertificate(&converted); err == nil {
		t.Fatal("empty signature scheme list permitted the certificate")
	}
}

func TestClientTrailingDotSNIWithOpenSSL(t *testing.T) {
	opensslBin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not found in PATH")
	}

	const host = "example.com"
	_, certPEM, keyPEM, _, roots := generateTestCertBundle(t, host)

	dir := t.TempDir()
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}

	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probeLn.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	_ = probeLn.Close()

	cmd := exec.Command(opensslBin, "s_server",
		"-accept", "127.0.0.1:"+port,
		"-cert", certPath,
		"-key", keyPath,
		"-www",
		"-quiet",
	)
	if err := cmd.Start(); err != nil {
		t.Skipf("failed to start openssl s_server: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		c, dialErr := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if dialErr == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Skipf("openssl s_server did not become ready on %s", addr)
		}
		time.Sleep(50 * time.Millisecond)
	}

	origFrag := terasu.DefaultFirstFragmentLen
	defer func() { terasu.DefaultFirstFragmentLen = origFrag }()

	cases := []struct {
		name       string
		maxVersion uint16
		fragLen    int
	}{
		{"tls13_dot_only", tls.VersionTLS13, 0},
		{"tls13_dot_and_split4", tls.VersionTLS13, 4},
		{"tls12_dot_only", tls.VersionTLS12, 0},
		{"tls12_dot_and_split4", tls.VersionTLS12, 4},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			terasu.DefaultFirstFragmentLen = tc.fragLen

			raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatalf("dial failed: %v", err)
			}
			defer raw.Close()
			c, ok := ClientWithOptions(terasu.NewConn(raw), &tls.Config{
				ServerName: host,
				RootCAs:    roots,
				MinVersion: tls.VersionTLS12,
				MaxVersion: tc.maxVersion,
			}, Options{TrailingDotSNI: true}).(*Conn)
			if !ok {
				t.Fatal("expected the trailing-dot TLS backend")
			}

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			err = c.HandshakeContext(ctx)
			cancel()
			if err != nil {
				_ = raw.Close()
				t.Fatalf("handshake failed: %v", err)
			}
			defer c.Close()

			state := c.ConnectionState()
			if state.ServerName != host || len(state.VerifiedChains) == 0 {
				t.Fatalf("expected a verified TLS connection to %q, got ServerName %q", host, state.ServerName)
			}
			material, err := state.ExportKeyingMaterial("terasu test", nil, 32)
			if err != nil || len(material) != 32 {
				t.Fatalf("exporter produced %d bytes, err = %v", len(material), err)
			}
			if _, err := c.Write([]byte("GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")); err != nil {
				t.Fatalf("write failed: %v", err)
			}
			resp, err := io.ReadAll(c)
			if err != nil && len(resp) == 0 {
				t.Fatalf("read failed: %v", err)
			}
			if !bytes.Contains(resp, []byte("HTTP/1.0 200 ok")) {
				previewLen := len(resp)
				if previewLen > 120 {
					previewLen = 120
				}
				t.Fatalf("unexpected response: %q", string(resp[:previewLen]))
			}
		})
	}
}
