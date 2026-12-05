// mldsa65-oracle prints the exact ML-DSA-65 binding Xray's REALITY server puts
// in the leaf's first extension, so the Rust signer can be gated byte-identical
// against the reference implementation. The inputs are fixed here and in the
// Rust test; only the signature is allowed to move.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"os"
)

// The Ed25519 seed the bound leaf's key is derived from, matching
// ED25519_SEED in ferrox-core's REALITY module.
const ed25519SeedHex = "646f76657461696c2d7265616c6974792d6564323531392d736565642d763163"

func mustHex(text string) []byte {
	value, err := hex.DecodeString(text)
	if err != nil {
		panic(err)
	}
	return value
}

func main() {
	seed := bytes.Repeat([]byte{0x42}, 32)
	auth := bytes.Repeat([]byte{0x24}, 32)
	client := []byte("client hello")
	server := []byte("server hello")

	edSeed := mustHex(ed25519SeedHex)
	if len(edSeed) != ed25519.SeedSize {
		fmt.Fprintln(os.Stderr, "ed25519 seed is not 32 bytes")
		os.Exit(1)
	}
	edPub := ed25519.NewKeyFromSeed(edSeed).Public().(ed25519.PublicKey)

	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		panic(err)
	}
	verify := key.PublicKey().Bytes()

	mac := hmac.New(sha512.New, auth)
	mac.Write(edPub)
	mac.Write(client)
	mac.Write(server)
	digest := mac.Sum(nil)

	signature, err := key.SignDeterministic(digest, nil)
	if err != nil {
		panic(err)
	}

	fmt.Printf("seed %x\n", seed)
	fmt.Printf("auth %x\n", auth)
	fmt.Printf("ed25519 %x\n", edPub)
	fmt.Printf("client %x\n", client)
	fmt.Printf("server %x\n", server)
	fmt.Printf("verify %x\n", verify)
	fmt.Printf("digest %x\n", digest)
	fmt.Printf("signature %x\n", signature)
}
