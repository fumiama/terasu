package tls

import (
	"context"
	"crypto/tls"
	"errors"
	"net"

	"github.com/fumiama/terasu"
	"github.com/fumiama/terasu/dialer"
)

// ErrEmptyHostAddress is returned when DNS lookup for a host returns no addresses
var ErrEmptyHostAddress = errors.New("empty host addr")

// DialTLSContextWithConfigAndSystemResolver fills http2.Transport method with terasu and system DNS
func DialTLSContextWithConfigAndSystemResolver(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
	return DialTLSContextCL(ctx, network, addr, cfg, nil)
}

// DialTLSContextCL fills http2.Transport method with terasu
func DialTLSContextCL(
	ctx context.Context, network, addr string,
	cfg *tls.Config, lookup func(ctx context.Context, host string,
	) (addrs []string, err error)) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var addrs []string
	if lookup != nil {
		addrs, err = lookup(ctx, host)
	} else {
		addrs, err = net.DefaultResolver.LookupHost(ctx, host)
	}
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, ErrEmptyHostAddress
	}
	if cfg == nil {
		cfg = &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		}
	}
	var conn net.Conn
	var tlsConn net.Conn
	opts := DefaultOptions()
	useTerasu := terasu.DefaultFirstFragmentLen > 0 || opts.TrailingDotSNI
	for _, a := range addrs {
		dialCtx, dialCancel := dialContextWithDefaults(ctx)
		conn, err = dialer.DefaultDialer.DialContext(dialCtx, network, net.JoinHostPort(a, port))
		dialCancel()
		if err != nil {
			continue
		}
		if useTerasu {
			trsConn := ClientWithOptions(terasu.NewConn(conn), cfg, opts)
			hsCtx, hsCancel := dialContextWithDefaults(ctx)
			err = trsConn.HandshakeContext(hsCtx)
			hsCancel()
			if err == nil {
				tlsConn = trsConn
				break
			}
			_ = trsConn.Close()

			retryDialCtx, retryDialCancel := dialContextWithDefaults(ctx)
			conn, err = dialer.DefaultDialer.DialContext(retryDialCtx, network, net.JoinHostPort(a, port))
			retryDialCancel()
			if err != nil {
				continue
			}
		}
		plainConn := tls.Client(conn, cfg)
		hsCtx, hsCancel := dialContextWithDefaults(ctx)
		err = plainConn.HandshakeContext(hsCtx)
		hsCancel()
		if err == nil {
			tlsConn = plainConn
			break
		}
		_ = plainConn.Close()
	}
	return tlsConn, err
}

func dialContextWithDefaults(parent context.Context) (context.Context, context.CancelFunc) {
	if dialer.DefaultDialer.Timeout != 0 {
		return context.WithTimeout(parent, dialer.DefaultDialer.Timeout)
	}
	if !dialer.DefaultDialer.Deadline.IsZero() {
		return context.WithDeadline(parent, dialer.DefaultDialer.Deadline)
	}
	return parent, func() {}
}
