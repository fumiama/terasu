// Package tls provides TLS client helpers with terasu ClientHello evasion.
package tls

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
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

// Conn represents a TLS client connection compatible with net/http and
// golang.org/x/net/http2 via net.Conn, HandshakeContext, and ConnectionState.
type Conn struct {
	stdConn *tls.Conn
	uConn   *utls.UConn
	uCfg    *utls.Config

	trailingDotSNI bool
	maxVersion     uint16

	prepOnce sync.Once
	prepErr  error
	cleanSNI string

	handshakeDone atomic.Bool
}

// Client returns a new TLS client connection using conn as the underlying
// transport and DefaultOptions().
func Client(conn net.Conn, config *tls.Config) *Conn {
	return ClientWithOptions(conn, config, DefaultOptions())
}

// ClientWithOptions returns a new TLS client connection with explicit options.
func ClientWithOptions(conn net.Conn, config *tls.Config, opts Options) *Conn {
	if !opts.TrailingDotSNI {
		return &Conn{
			stdConn: tls.Client(conn, config),
		}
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
		uConn:          uconn,
		uCfg:           ucfg,
		trailingDotSNI: true,
		maxVersion:     maxVer,
	}
}

func applyTrailingDotSNI(serverName string) string {
	if serverName == "" || strings.HasSuffix(serverName, ".") {
		return serverName
	}
	return serverName + "."
}

func (c *Conn) prepare() error {
	if c.uConn == nil {
		return nil
	}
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
			if c.trailingDotSNI {
				hello.ServerName = applyTrailingDotSNI(c.cleanSNI)
			}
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
	if c.stdConn != nil {
		return c.stdConn.HandshakeContext(ctx)
	}
	if err := c.prepare(); err != nil {
		return err
	}
	err := c.uConn.HandshakeContext(ctx)
	if err == nil {
		c.handshakeDone.Store(true)
	}
	return err
}

// ConnectionState returns basic TLS details about the connection.
func (c *Conn) ConnectionState() tls.ConnectionState {
	if c.stdConn != nil {
		return c.stdConn.ConnectionState()
	}
	return fromUTLSConnectionState(c.uConn.ConnectionState(), c.cleanSNI)
}

// Read reads data from the connection.
func (c *Conn) Read(b []byte) (int, error) {
	if c.stdConn != nil {
		return c.stdConn.Read(b)
	}
	if !c.handshakeDone.Load() {
		if err := c.Handshake(); err != nil {
			return 0, err
		}
	}
	return c.uConn.Read(b)
}

// Write writes data to the connection.
func (c *Conn) Write(b []byte) (int, error) {
	if c.stdConn != nil {
		return c.stdConn.Write(b)
	}
	if !c.handshakeDone.Load() {
		if err := c.Handshake(); err != nil {
			return 0, err
		}
	}
	return c.uConn.Write(b)
}

// Close closes the connection.
func (c *Conn) Close() error {
	if c.stdConn != nil {
		return c.stdConn.Close()
	}
	return c.uConn.Close()
}

// LocalAddr returns the local network address.
func (c *Conn) LocalAddr() net.Addr {
	if c.stdConn != nil {
		return c.stdConn.LocalAddr()
	}
	return c.uConn.LocalAddr()
}

// RemoteAddr returns the remote network address.
func (c *Conn) RemoteAddr() net.Addr {
	if c.stdConn != nil {
		return c.stdConn.RemoteAddr()
	}
	return c.uConn.RemoteAddr()
}

// SetDeadline sets the read and write deadlines associated with the connection.
func (c *Conn) SetDeadline(t time.Time) error {
	if c.stdConn != nil {
		return c.stdConn.SetDeadline(t)
	}
	return c.uConn.SetDeadline(t)
}

// SetReadDeadline sets the deadline for future Read calls.
func (c *Conn) SetReadDeadline(t time.Time) error {
	if c.stdConn != nil {
		return c.stdConn.SetReadDeadline(t)
	}
	return c.uConn.SetReadDeadline(t)
}

// SetWriteDeadline sets the deadline for future Write calls.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	if c.stdConn != nil {
		return c.stdConn.SetWriteDeadline(t)
	}
	return c.uConn.SetWriteDeadline(t)
}

func toUTLSConfig(cfg *tls.Config) *utls.Config {
	if cfg == nil {
		return &utls.Config{}
	}
	ucfg := &utls.Config{
		Rand:                        cfg.Rand,
		Time:                        cfg.Time,
		VerifyPeerCertificate:       cfg.VerifyPeerCertificate,
		RootCAs:                     cfg.RootCAs,
		NextProtos:                  append([]string(nil), cfg.NextProtos...),
		ServerName:                  cfg.ServerName,
		InsecureSkipVerify:          cfg.InsecureSkipVerify,
		CipherSuites:                append([]uint16(nil), cfg.CipherSuites...),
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
	if cfg.GetClientCertificate != nil {
		getCert := cfg.GetClientCertificate
		ucfg.GetClientCertificate = func(info *utls.CertificateRequestInfo) (*utls.Certificate, error) {
			req := &tls.CertificateRequestInfo{
				AcceptableCAs:    info.AcceptableCAs,
				SignatureSchemes: make([]tls.SignatureScheme, len(info.SignatureSchemes)),
				Version:          info.Version,
			}
			for i, s := range info.SignatureSchemes {
				req.SignatureSchemes[i] = tls.SignatureScheme(s)
			}
			cert, err := getCert(req)
			if err != nil || cert == nil {
				return nil, err
			}
			uc := toUTLSCertificate(*cert)
			return &uc, nil
		}
	}
	if len(cfg.CurvePreferences) > 0 {
		ucfg.CurvePreferences = make([]utls.CurveID, len(cfg.CurvePreferences))
		for i, id := range cfg.CurvePreferences {
			ucfg.CurvePreferences[i] = utls.CurveID(id)
		}
	}
	if cfg.VerifyConnection != nil {
		verifyConn := cfg.VerifyConnection
		cleanSNI := strings.TrimRight(cfg.ServerName, ".")
		ucfg.VerifyConnection = func(st utls.ConnectionState) error {
			return verifyConn(fromUTLSConnectionState(st, cleanSNI))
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
	if len(schemes) == 0 {
		return nil
	}
	out := make([]utls.SignatureScheme, len(schemes))
	for i, s := range schemes {
		out[i] = utls.SignatureScheme(s)
	}
	return out
}

func fromUTLSConnectionState(st utls.ConnectionState, cleanSNI string) tls.ConnectionState {
	serverName := strings.TrimSuffix(st.ServerName, ".")
	if serverName == "" {
		serverName = cleanSNI
	}
	return tls.ConnectionState{
		Version:                     st.Version,
		HandshakeComplete:           st.HandshakeComplete,
		DidResume:                   st.DidResume,
		CipherSuite:                 st.CipherSuite,
		NegotiatedProtocol:          st.NegotiatedProtocol,
		ServerName:                  serverName,
		PeerCertificates:            st.PeerCertificates,
		VerifiedChains:              st.VerifiedChains,
		SignedCertificateTimestamps: st.SignedCertificateTimestamps,
		OCSPResponse:                st.OCSPResponse,
		TLSUnique:                   st.TLSUnique,
	}
}
