//go:build !go1.23

package trs

import "crypto/tls"

func requiresECH(*tls.Config) bool {
	return false
}
