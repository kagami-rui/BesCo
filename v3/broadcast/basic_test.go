package broadcast_test

import (
	"crypto/rand"
	"github.com/Nik-U/pbc"
	"report/broadcast"
	"testing"
)

func BenchmarkG1Mul(b *testing.B) {
	params := pbc.GenerateA(256, 512)
	pairing := params.NewPairing()

	x := pairing.NewG1().Rand()
	y := pairing.NewG1().Rand()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pairing.NewG1().Mul(x, y)
	}
	b.StopTimer()
}

func BenchmarkG1Pow(b *testing.B) {
	params := pbc.GenerateA(256, 512)
	pairing := params.NewPairing()

	x := pairing.NewG1().Rand()
	y := pairing.NewZr().Rand()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pairing.NewG1().PowZn(x, y)
	}
	b.StopTimer()
}

func BenchmarkGTMul(b *testing.B) {
	params := pbc.GenerateA(256, 512)
	pairing := params.NewPairing()

	x := pairing.NewGT().Rand()
	y := pairing.NewGT().Rand()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pairing.NewGT().Mul(x, y)
	}
	b.StopTimer()

}

func BenchmarkGTPow(b *testing.B) {
	params := pbc.GenerateA(256, 512)
	pairing := params.NewPairing()

	x := pairing.NewGT().Rand()
	y := pairing.NewZr().Rand()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pairing.NewGT().PowZn(x, y)
	}
	b.StopTimer()
}

func BenchmarkPair(b *testing.B) {
	params := pbc.GenerateA(256, 512)
	pairing := params.NewPairing()

	x := pairing.NewG1().Rand()
	y := pairing.NewG1().Rand()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pairing.NewGT().Pair(x, y)
	}
	b.StopTimer()

}

func BenchmarkBlockCipherEnc(b *testing.B) {
	data := make([]byte, 1024)
	nonce := make([]byte, 12)
	key := make([]byte, 32)
	rand.Read(data)
	rand.Read(nonce)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		broadcast.CCA2Enc256(data, key, nonce)
	}
	b.StopTimer()
}

func BenchmarkBlockCipherDec(b *testing.B) {
	data := make([]byte, 1024)
	nonce := make([]byte, 12)
	key := make([]byte, 32)
	rand.Read(data)
	rand.Read(nonce)
	cipher, err := broadcast.CCA2Enc256(data, key, nonce)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		broadcast.CCA2Dec256(cipher, key)
	}
	b.StopTimer()
}

func BenchmarkGTDiv(b *testing.B) {
	params := pbc.GenerateA(256, 512)
	pairing := params.NewPairing()

	x := pairing.NewGT().Rand()
	y := pairing.NewGT().Rand()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pairing.NewGT().Div(x, y)
	}
	b.StopTimer()
}

func BenchmarkG1Rand(b *testing.B) {
	params := pbc.GenerateA(256, 512)
	pairing := params.NewPairing()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pairing.NewG1().Rand()
	}
	b.StopTimer()
}

func BenchmarkGTRand(b *testing.B) {
	params := pbc.GenerateA(256, 512)
	pairing := params.NewPairing()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pairing.NewGT().Rand()
	}
	b.StopTimer()
}
