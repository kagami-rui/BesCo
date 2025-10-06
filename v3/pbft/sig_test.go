package pbft

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"testing"
)

func BenchmarkSign(b *testing.B) {
	pri, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	msg := make([]byte, 1024)
	rand.Read(msg)

	for i := 0; i < b.N; i++ {
		digest := sha256.Sum256(msg)
		_, err = ecdsa.SignASN1(rand.Reader, pri, digest[:])
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	pri, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	msg := make([]byte, 1024)
	rand.Read(msg)
	digest := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, pri, digest[:])
	if err != nil {
		b.Fatal(err)
	}
	pub := &pri.PublicKey

	for i := 0; i < b.N; i++ {
		digest = sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(pub, digest[:], sig) {
			b.Fatal("verification error")
		}
	}
}
