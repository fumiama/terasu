//go:build go1.24

package trs

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"
)

func TestClientKeepsExplicitMLKEMCurve(t *testing.T) {
	// Go 1.24 disables ML-KEM by default for modules targeting Go 1.22.
	t.Setenv("GODEBUG", "tlsmlkem=1")

	const host = "example.com"
	_, _, _, cert, roots := generateTestCertBundle(t, host)
	raw, peer := net.Pipe()
	defer raw.Close()
	defer peer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	server := tls.Server(peer, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	serverResult := make(chan error, 1)
	go func() { serverResult <- server.HandshakeContext(ctx) }()

	client, ok := Client(raw, &tls.Config{
		ServerName:       host,
		RootCAs:          roots,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}).(*tls.Conn)
	if !ok {
		t.Fatal("expected the standard TLS backend for ML-KEM")
	}
	if err := client.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-serverResult; err != nil {
		t.Fatal(err)
	}
}
