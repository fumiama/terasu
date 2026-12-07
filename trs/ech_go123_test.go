//go:build go1.23

package trs

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"
)

func TestClientKeepsRequiredECH(t *testing.T) {
	raw, peer := net.Pipe()
	defer raw.Close()
	defer peer.Close()
	conn, ok := ClientWithOptions(raw, &tls.Config{
		ServerName:                     "example.com",
		MinVersion:                     tls.VersionTLS13,
		EncryptedClientHelloConfigList: []byte{0, 0},
	}, Options{TrailingDotSNI: true}).(*tls.Conn)
	if !ok {
		t.Fatal("expected the standard TLS backend for ECH")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err := conn.HandshakeContext(ctx)
	if err == nil || !strings.Contains(err.Error(), "EncryptedClientHelloConfigList") {
		t.Fatalf("handshake error = %v, want an invalid ECH config error", err)
	}
}
