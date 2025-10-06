package broadcast

import (
	"github.com/Nik-U/pbc"
)

func InitParams() *pbc.Params {
	return pbc.GenerateA(256, 512)
}

func Setup(params *pbc.Params, n int) ([]*PrivateKey, *PublicKey, error) {
	pairing := params.NewPairing()
	g := pairing.NewG1().Rand()
	pub := &PublicKey{
		G:       make([]*pbc.Element, 2*n+1),
		Pairing: pairing,
		Params:  params,
	}
	pub.G[0] = g
	alpha := pairing.NewZr().Rand()
	exp := pairing.NewZr().Set1()
	for i := 1; i <= 2*n; i++ {
		exp.Mul(exp, alpha)
		pub.G[i] = pairing.NewG1().PowZn(g, exp)
	}
	gamma := pairing.NewZr().Rand()
	pub.V = pairing.NewG1().PowZn(g, gamma)
	pub.E = pairing.NewGT().Pair(pub.G[n+1], g)
	pub.G[n+1] = nil

	priList := make([]*PrivateKey, n)
	for i := 1; i <= n; i++ {
		priList[i-1] = new(PrivateKey)
		priList[i-1].D = pairing.NewG1().PowZn(pub.G[i], gamma)
		priList[i-1].Index = uint32(i)
		priList[i-1].Pub = pub
	}
	return priList, pub, nil
}
