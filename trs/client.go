// Package trs provides TLS clients with trailing-dot SNI.
package trs

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/fumiama/terasu"
)

// Options configures terasu TLS client evasion behavior.
type Options struct {
	// TrailingDotSNI appends a single trailing dot to the ClientHello SNI
	// hostname when non-empty while keeping certificate verification against
	// Config.ServerName.
	TrailingDotSNI bool
}

// DefaultOptions returns Options populated from the package defaults.
func DefaultOptions() Options {
	return Options{
		TrailingDotSNI: terasu.DefaultTrailingDotSNI,
	}
}

// ClientConn is a TLS connection backed by either crypto/tls or uTLS.
// Its concrete type is *tls.Conn or *Conn, respectively.
type ClientConn interface {
	net.Conn
	Handshake() error
	HandshakeContext(context.Context) error
}

// Conn is a uTLS client connection with trailing-dot SNI.
type Conn struct {
	uConn      *utls.UConn
	uCfg       *utls.Config
	maxVersion uint16

	prepOnce sync.Once
	prepErr  error
	cleanSNI string

	handshakeDone atomic.Bool
}

// Client returns a new TLS client connection using conn as the underlying
// transport. It enables trailing-dot SNI by default.
func Client(conn net.Conn, config *tls.Config) ClientConn {
	return ClientWithOptions(conn, config, DefaultOptions())
}

// ClientWithOptions returns a new TLS client connection with explicit options.
// ECH, a session cache, GetClientCertificate, VerifyConnection, or explicit
// curves unsupported by uTLS select crypto/tls to preserve those settings.
func ClientWithOptions(conn net.Conn, config *tls.Config, opts Options) ClientConn {
	if config == nil {
		config = &tls.Config{}
	}
	if !opts.TrailingDotSNI || config.ClientSessionCache != nil ||
		config.GetClientCertificate != nil || config.VerifyConnection != nil ||
		requiresECH(config) || !supportsCurvePreferences(config.CurvePreferences) {
		return tls.Client(conn, config)
	}
	ucfg := toUTLSConfig(config)
	maxVer := ucfg.MaxVersion
	if maxVer != 0 && maxVer < tls.VersionTLS13 {
		// utls v1.6.7 HelloGolang requires a TLS 1.3 key share during
		// BuildHandshakeState; we restore MaxVersion and prune TLS 1.3
		// fields from ClientHello immediately afterward in prepare().
		ucfg.MaxVersion = 0
	}
	uconn := utls.UClient(conn, ucfg, utls.HelloGolang)
	return &Conn{
		uConn:      uconn,
		uCfg:       ucfg,
		maxVersion: maxVer,
	}
}

func supportsCurvePreferences(curves []tls.CurveID) bool {
	// These are the crypto/tls groups supported by the pinned uTLS version.
	for _, curve := range curves {
		switch curve {
		case tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521:
		default:
			return false
		}
	}
	return true
}

func applyTrailingDotSNI(serverName string) string {
	if serverName == "" || strings.HasSuffix(serverName, ".") {
		return serverName
	}
	return serverName + "."
}

func (c *Conn) prepare() error {
	c.prepOnce.Do(func() {
		if err := c.uConn.BuildHandshakeState(); err != nil {
			c.prepErr = err
			return
		}
		hello := c.uConn.HandshakeState.Hello
		if c.maxVersion != 0 && c.maxVersion < tls.VersionTLS13 {
			c.uCfg.MaxVersion = c.maxVersion
			if hello != nil {
				filtered := make([]uint16, 0, len(hello.SupportedVersions))
				for _, v := range hello.SupportedVersions {
					if v <= c.maxVersion {
						filtered = append(filtered, v)
					}
				}
				if len(filtered) == 0 {
					c.prepErr = errors.New("tls: no supported versions satisfy MinVersion and MaxVersion")
					return
				}
				hello.SupportedVersions = filtered
				hello.Vers = filtered[0]
				hello.KeyShares = nil
				suites := make([]uint16, 0, len(hello.CipherSuites))
				for _, id := range hello.CipherSuites {
					switch id {
					case tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256:
						continue
					default:
						suites = append(suites, id)
					}
				}
				hello.CipherSuites = suites
			}
		}
		if hello != nil {
			c.cleanSNI = hello.ServerName
			hello.ServerName = applyTrailingDotSNI(hello.ServerName)
		}
	})
	return c.prepErr
}

// Handshake runs the client handshake protocol if it has not yet been run.
func (c *Conn) Handshake() error {
	return c.HandshakeContext(context.Background())
}

// HandshakeContext runs the client handshake protocol with ctx.
func (c *Conn) HandshakeContext(ctx context.Context) error {
	if err := c.prepare(); err != nil {
		return err
	}
	err := c.uConn.HandshakeContext(ctx)
	if err == nil {
		c.handshakeDone.Store(true)
	}
	return err
}

// ConnectionState returns the native uTLS state, including its key exporter
// after a successful handshake. ServerName is reported without the trailing dot.
func (c *Conn) ConnectionState() utls.ConnectionState {
	state := c.uConn.ConnectionState()
	if state.HandshakeComplete {
		state.ServerName = c.cleanSNI
	}
	return state
}

// Read reads data from the connection.
func (c *Conn) Read(b []byte) (int, error) {
	if !c.handshakeDone.Load() {
		if err := c.Handshake(); err != nil {
			return 0, err
		}
	}
	return c.uConn.Read(b)
}

// Write writes data to the connection.
func (c *Conn) Write(b []byte) (int, error) {
	if !c.handshakeDone.Load() {
		if err := c.Handshake(); err != nil {
			return 0, err
		}
	}
	return c.uConn.Write(b)
}

// Close closes the connection.
func (c *Conn) Close() error {
	return c.uConn.Close()
}

// LocalAddr returns the local network address.
func (c *Conn) LocalAddr() net.Addr {
	return c.uConn.LocalAddr()
}

// RemoteAddr returns the remote network address.
func (c *Conn) RemoteAddr() net.Addr {
	return c.uConn.RemoteAddr()
}

// SetDeadline sets the read and write deadlines associated with the connection.
func (c *Conn) SetDeadline(t time.Time) error {
	return c.uConn.SetDeadline(t)
}

// SetReadDeadline sets the deadline for future Read calls.
func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.uConn.SetReadDeadline(t)
}

// SetWriteDeadline sets the deadline for future Write calls.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	return c.uConn.SetWriteDeadline(t)
}

func toUTLSConfig(cfg *tls.Config) *utls.Config {
	ucfg := &utls.Config{
		Rand:                        cfg.Rand,
		Time:                        cfg.Time,
		VerifyPeerCertificate:       cfg.VerifyPeerCertificate,
		RootCAs:                     cfg.RootCAs,
		NextProtos:                  append([]string(nil), cfg.NextProtos...),
		ServerName:                  cfg.ServerName,
		InsecureSkipVerify:          cfg.InsecureSkipVerify,
		CipherSuites:                slices.Clone(cfg.CipherSuites),
		SessionTicketsDisabled:      cfg.SessionTicketsDisabled,
		MinVersion:                  cfg.MinVersion,
		MaxVersion:                  cfg.MaxVersion,
		DynamicRecordSizingDisabled: cfg.DynamicRecordSizingDisabled,
		Renegotiation:               utls.RenegotiationSupport(cfg.Renegotiation),
		KeyLogWriter:                cfg.KeyLogWriter,
	}
	if len(cfg.Certificates) > 0 {
		ucfg.Certificates = make([]utls.Certificate, len(cfg.Certificates))
		for i, cert := range cfg.Certificates {
			ucfg.Certificates[i] = toUTLSCertificate(cert)
		}
	}
	if len(cfg.CurvePreferences) > 0 {
		ucfg.CurvePreferences = make([]utls.CurveID, len(cfg.CurvePreferences))
		for i, id := range cfg.CurvePreferences {
			ucfg.CurvePreferences[i] = utls.CurveID(id)
		}
	}
	return ucfg
}

func toUTLSCertificate(cert tls.Certificate) utls.Certificate {
	return utls.Certificate{
		Certificate:                  cert.Certificate,
		PrivateKey:                   cert.PrivateKey,
		SupportedSignatureAlgorithms: toUTLSSignatureSchemes(cert.SupportedSignatureAlgorithms),
		OCSPStaple:                   cert.OCSPStaple,
		SignedCertificateTimestamps:  cert.SignedCertificateTimestamps,
		Leaf:                         cert.Leaf,
	}
}

func toUTLSSignatureSchemes(schemes []tls.SignatureScheme) []utls.SignatureScheme {
	if schemes == nil {
		return nil
	}
	out := make([]utls.SignatureScheme, len(schemes))
	for i, s := range schemes {
		out[i] = utls.SignatureScheme(s)
	}
	return out
}
