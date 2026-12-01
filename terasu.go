package terasu

import (
	"context"
	"crypto/tls"
	"strings"
	"unsafe"
)

var (
	DefaultFirstFragmentLen uint8 = 3
	// DefaultTrailingDotSNI appends a trailing dot to the ClientHello SNI
	// hostname while keeping certificate verification against Config.ServerName.
	DefaultTrailingDotSNI = true
)

// Options configures terasu TLS ClientHello evasion behavior.
type Options struct {
	// FirstFragmentLen splits the initial ClientHello TLS record payload to
	// this many bytes when > 0. Zero disables ClientHello record fragmentation.
	FirstFragmentLen uint8
	// TrailingDotSNI appends a trailing dot to the ClientHello SNI hostname
	// when non-empty and ECH is not active.
	TrailingDotSNI bool
}

// Enabled reports whether any terasu ClientHello modification is enabled.
func (o Options) Enabled() bool {
	return o.FirstFragmentLen > 0 || o.TrailingDotSNI
}

// DefaultOptions returns Options populated from the package defaults.
func DefaultOptions() Options {
	return Options{
		FirstFragmentLen: DefaultFirstFragmentLen,
		TrailingDotSNI:   DefaultTrailingDotSNI,
	}
}

func applyTrailingDotSNI(serverName string) string {
	if serverName == "" || strings.HasSuffix(serverName, ".") {
		return serverName
	}
	return serverName + "."
}

// Use terasu in this TLS conn
func Use(conn *tls.Conn) *Conn {
	return (*Conn)(conn)
}

// Handshake do terasu handshake in this TLS conn
func (conn *Conn) Handshake(firstFragmentLen uint8) error {
	return conn.HandshakeWithOptions(Options{
		FirstFragmentLen: firstFragmentLen,
		TrailingDotSNI:   DefaultTrailingDotSNI,
	})
}

// HandshakeContext do terasu handshake with ctx in this TLS conn
func (conn *Conn) HandshakeContext(ctx context.Context, firstFragmentLen uint8) error {
	return conn.HandshakeContextWithOptions(ctx, Options{
		FirstFragmentLen: firstFragmentLen,
		TrailingDotSNI:   DefaultTrailingDotSNI,
	})
}

// HandshakeWithOptions performs a terasu handshake with explicit options.
func (conn *Conn) HandshakeWithOptions(opts Options) error {
	if !opts.Enabled() {
		return (*tls.Conn)(conn).Handshake()
	}
	expose := (*_trsconn)(unsafe.Pointer(conn))
	fnbak := expose.handshakeFn
	expose.handshakeFn = conn.clientHandshake(opts)
	defer func() { expose.handshakeFn = fnbak }()
	return (*tls.Conn)(conn).Handshake()
}

// HandshakeContextWithOptions performs a terasu handshake with ctx and explicit options.
func (conn *Conn) HandshakeContextWithOptions(ctx context.Context, opts Options) error {
	if !opts.Enabled() {
		return (*tls.Conn)(conn).HandshakeContext(ctx)
	}
	expose := (*_trsconn)(unsafe.Pointer(conn))
	fnbak := expose.handshakeFn
	expose.handshakeFn = conn.clientHandshake(opts)
	defer func() { expose.handshakeFn = fnbak }()
	return (*tls.Conn)(conn).HandshakeContext(ctx)
}
