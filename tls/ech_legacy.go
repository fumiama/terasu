//go:build !go1.23

package tls

import "crypto/tls"

func requiresECH(*tls.Config) bool {
	return false
}
