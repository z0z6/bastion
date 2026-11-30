package main

import (
	"crypto/ed25519"

	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

func mustSk(seed []byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(seed) }
func mustPk(seed []byte) []byte {
	return []byte(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
}
func msgpackEncode(s types.SignedTxn) []byte { return msgpack.Encode(s) }
