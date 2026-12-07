//go:build go1.23

package trs

import "crypto/tls"

func requiresECH(cfg *tls.Config) bool {
	return cfg.EncryptedClientHelloConfigList != nil || cfg.EncryptedClientHelloRejectionVerify != nil
}
