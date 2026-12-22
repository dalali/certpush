package paloalto

import (
	"crypto/ecdsa"
	"crypto/rsa"
)

func asRSA(k any) *rsa.PrivateKey {
	r, _ := k.(*rsa.PrivateKey)
	return r
}

func asEC(k any) *ecdsa.PrivateKey {
	e, _ := k.(*ecdsa.PrivateKey)
	return e
}
