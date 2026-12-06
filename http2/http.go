// Package http2 is the same as the standard http lib with HTTP2 client support
package http2

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"

	"golang.org/x/net/http2"

	"github.com/fumiama/terasu/dns"
	trstls "github.com/fumiama/terasu/tls"
)

// DefaultClient is the default HTTP2 client that supports HTTP/2 and DNS resolution
var DefaultClient = http.Client{
	Transport: &http2.Transport{
		DialTLSContext: dialTLSContext,
	},
}

func dialTLSContext(ctx context.Context, network, addr string, config *tls.Config) (net.Conn, error) {
	conn, err := dns.DialTLSContextWithConfig(ctx, network, addr, config)
	if err != nil {
		return nil, err
	}
	var protocol string
	switch c := conn.(type) {
	case *tls.Conn:
		protocol = c.ConnectionState().NegotiatedProtocol
	case *trstls.Conn:
		protocol = c.ConnectionState().NegotiatedProtocol
	}
	if protocol != http2.NextProtoTLS {
		_ = conn.Close()
		return nil, fmt.Errorf("http2: unexpected ALPN protocol %q; want %q", protocol, http2.NextProtoTLS)
	}
	return conn, nil
}

// Get sends an HTTP GET request to the specified URL using the default HTTP2 client
func Get(url string) (resp *http.Response, err error) {
	return DefaultClient.Get(url)
}

// Head sends an HTTP HEAD request to the specified URL using the default HTTP2 client
func Head(url string) (resp *http.Response, err error) {
	return DefaultClient.Head(url)
}

// Post sends an HTTP POST request to the specified URL with the given content type and body using the default HTTP2 client
func Post(url string, contentType string, body io.Reader) (resp *http.Response, err error) {
	return DefaultClient.Post(url, contentType, body)
}

// PostForm sends an HTTP POST request with form data to the specified URL using the default HTTP2 client
func PostForm(url string, data url.Values) (resp *http.Response, err error) {
	return DefaultClient.PostForm(url, data)
}
