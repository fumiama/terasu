package terasu

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestConnLayoutOffsets(t *testing.T) {
	tlsType := reflect.TypeOf(tls.Conn{})
	trsType := reflect.TypeOf(_trsconn{})

	fields := []string{
		"conn",
		"isClient",
		"handshakeFn",
		"quic",
		"vers",
		"config",
		"didResume",
		"serverName",
		"in",
		"out",
	}
	for _, name := range fields {
		tf, ok := tlsType.FieldByName(name)
		if !ok {
			if name == "quic" {
				continue // Go 1.20 does not have quic field
			}
			t.Fatalf("crypto/tls.Conn missing expected field %q", name)
		}
		mf, ok := trsType.FieldByName(name)
		if !ok {
			t.Fatalf("_trsconn missing expected field %q", name)
		}
		if tf.Offset != mf.Offset {
			t.Errorf("field %q offset mismatch: tls.Conn=%d, _trsconn=%d", name, tf.Offset, mf.Offset)
		}
		if tf.Type.Size() != mf.Type.Size() {
			t.Errorf("field %q size mismatch: tls.Conn=%d, _trsconn=%d", name, tf.Type.Size(), mf.Type.Size())
		}
	}
}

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
	cases := []struct {
		name         string
		serverName   string
		maxVersion   uint16
		opts         Options
		wantSNI      string
		wantFirstRec int // 0 means single unfragmented record
		wantMultiRec bool
	}{
		{
			name:         "trailing_dot_only_tls13",
			serverName:   "registry-1.docker.io",
			maxVersion:   tls.VersionTLS13,
			opts:         Options{FirstFragmentLen: 0, TrailingDotSNI: true},
			wantSNI:      "registry-1.docker.io.",
			wantMultiRec: false,
		},
		{
			name:         "trailing_dot_and_fragment_tls13",
			serverName:   "auth.docker.io",
			maxVersion:   tls.VersionTLS13,
			opts:         Options{FirstFragmentLen: 3, TrailingDotSNI: true},
			wantSNI:      "auth.docker.io.",
			wantFirstRec: 3,
			wantMultiRec: true,
		},
		{
			name:         "trailing_dot_only_tls12",
			serverName:   "huggingface.co",
			maxVersion:   tls.VersionTLS12,
			opts:         Options{FirstFragmentLen: 0, TrailingDotSNI: true},
			wantSNI:      "huggingface.co.",
			wantMultiRec: false,
		},
		{
			name:         "already_has_trailing_dot",
			serverName:   "example.com.",
			maxVersion:   tls.VersionTLS13,
			opts:         Options{FirstFragmentLen: 0, TrailingDotSNI: true},
			wantSNI:      "example.com.",
			wantMultiRec: false,
		},
		{
			name:         "ip_literal_omits_sni",
			serverName:   "127.0.0.1",
			maxVersion:   tls.VersionTLS13,
			opts:         Options{FirstFragmentLen: 0, TrailingDotSNI: true},
			wantSNI:      "",
			wantMultiRec: false,
		},
		{
			name:         "fragment_only_no_trailing_dot",
			serverName:   "huggingface.co",
			maxVersion:   tls.VersionTLS13,
			opts:         Options{FirstFragmentLen: 4, TrailingDotSNI: false},
			wantSNI:      "huggingface.co",
			wantFirstRec: 4,
			wantMultiRec: true,
		},
		{
			name:         "disabled_standard_clienthello",
			serverName:   "huggingface.co",
			maxVersion:   tls.VersionTLS13,
			opts:         Options{FirstFragmentLen: 0, TrailingDotSNI: false},
			wantSNI:      "huggingface.co",
			wantMultiRec: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientConn, serverConn := net.Pipe()
			defer clientConn.Close()
			defer serverConn.Close()

			type captureResult struct {
				recLens []int
				sni     string
				err     error
			}
			ch := make(chan captureResult, 1)
			go func() {
				recLens, sni, err := readClientHelloFromWire(serverConn)
				_ = serverConn.Close()
				ch <- captureResult{recLens: recLens, sni: sni, err: err}
			}()

			tlsConn := tls.Client(clientConn, &tls.Config{
				ServerName:         tc.serverName,
				MinVersion:         tls.VersionTLS12,
				MaxVersion:         tc.maxVersion,
				InsecureSkipVerify: true,
			})
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = Use(tlsConn).HandshakeContextWithOptions(ctx, tc.opts)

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

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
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
	caDER, err := x509.CreateCertificate(cryptorand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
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
	leafDER, err := x509.CreateCertificate(cryptorand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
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

func TestHandshakeFragmentationAgainstGoTLSServer(t *testing.T) {
	const host = "example.com"
	_, _, _, cert, roots := generateTestCertBundle(t, host)

	for _, maxVer := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		srvErr := make(chan error, 1)
		go func() {
			raw, err := ln.Accept()
			if err != nil {
				srvErr <- err
				return
			}
			defer raw.Close()
			sconn := tls.Server(raw, &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   maxVer,
			})
			if err := sconn.Handshake(); err != nil {
				srvErr <- err
				return
			}
			_, err = sconn.Write([]byte("pong"))
			srvErr <- err
		}()

		rawClient, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer rawClient.Close()

		cconn := tls.Client(rawClient, &tls.Config{
			ServerName: host,
			RootCAs:    roots,
			MinVersion: tls.VersionTLS12,
			MaxVersion: maxVer,
		})
		if err := Use(cconn).HandshakeWithOptions(Options{
			FirstFragmentLen: 3,
			TrailingDotSNI:   false,
		}); err != nil {
			t.Fatalf("version 0x%x handshake failed: %v", maxVer, err)
		}
		if got := cconn.ConnectionState().ServerName; got != host {
			t.Errorf("ConnectionState().ServerName = %q, want %q", got, host)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(cconn, buf); err != nil {
			t.Fatalf("read failed: %v", err)
		}
		if string(buf) != "pong" {
			t.Fatalf("got %q, want pong", string(buf))
		}
		if err := <-srvErr; err != nil {
			t.Fatalf("server error: %v", err)
		}
	}
}

func TestHandshakeTrailingDotSNIWithOpenSSL(t *testing.T) {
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

	// Pick a free loopback port.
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

	// Wait for openssl s_server to listen.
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

	type testCase struct {
		name       string
		maxVersion uint16
		opts       Options
	}
	cases := []testCase{
		{"tls13_dot_only", tls.VersionTLS13, Options{FirstFragmentLen: 0, TrailingDotSNI: true}},
		{"tls13_dot_and_split3", tls.VersionTLS13, Options{FirstFragmentLen: 3, TrailingDotSNI: true}},
		{"tls12_dot_only", tls.VersionTLS12, Options{FirstFragmentLen: 0, TrailingDotSNI: true}},
		{"tls12_dot_and_split3", tls.VersionTLS12, Options{FirstFragmentLen: 3, TrailingDotSNI: true}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cache := tls.NewLRUClientSessionCache(4)
			for attempt := 1; attempt <= 2; attempt++ {
				raw, err := net.DialTimeout("tcp", addr, 2*time.Second)
				if err != nil {
					t.Fatalf("attempt %d dial failed: %v", attempt, err)
				}
				tlsConn := tls.Client(raw, &tls.Config{
					ServerName:         host,
					RootCAs:            roots,
					MinVersion:         tls.VersionTLS12,
					MaxVersion:         tc.maxVersion,
					ClientSessionCache: cache,
				})
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				err = Use(tlsConn).HandshakeContextWithOptions(ctx, tc.opts)
				cancel()
				if err != nil {
					_ = raw.Close()
					t.Fatalf("attempt %d handshake failed: %v", attempt, err)
				}
				state := tlsConn.ConnectionState()
				if state.ServerName != host {
					t.Errorf("attempt %d ConnectionState().ServerName = %q, want %q", attempt, state.ServerName, host)
				}
				if _, err := tlsConn.Write([]byte("GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")); err != nil {
					_ = tlsConn.Close()
					t.Fatalf("attempt %d write failed: %v", attempt, err)
				}
				resp, err := io.ReadAll(tlsConn)
				_ = tlsConn.Close()
				if err != nil && len(resp) == 0 {
					t.Fatalf("attempt %d read failed: %v", attempt, err)
				}
				if !bytes.Contains(resp, []byte("HTTP/1.0 200 ok")) {
					previewLen := len(resp)
					if previewLen > 120 {
						previewLen = 120
					}
					t.Fatalf("attempt %d unexpected response: %q", attempt, string(resp[:previewLen]))
				}
				if attempt == 2 && !state.DidResume {
					t.Logf("attempt 2 did not resume session (openssl s_server variant may not issue tickets for this mode)")
				}
			}
		})
	}
}
