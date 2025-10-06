package broadcast

import (
	"crypto/sha256"
	"github.com/Nik-U/pbc"
	"io"
)

type PublicKey struct {
	G       []*pbc.Element
	V       *pbc.Element
	E       *pbc.Element
	Pairing *pbc.Pairing
	Params  *pbc.Params
}

func (pub *PublicKey) EncryptReport(rp *Report, sList []int, rnd io.Reader) (*EncryptedReport, error) {
	pairing := pub.Pairing
	n := (len(pub.G) - 1) / 2
	t := pairing.NewZr().Rand()
	k := pairing.NewGT().PowZn(pub.E, t)
	c0 := pairing.NewG1().PowZn(pub.G[0], t)
	vg1 := pairing.NewG1().Mul(pub.V, pub.G[1])
	c2 := pairing.NewG1().PowZn(vg1, t)
	product := pairing.NewG1().Set(pub.V)
	for _, index := range sList {
		product.Mul(product, pub.G[n+1-index])
	}
	c1 := pairing.NewG1().PowZn(product, t)
	ep := &EncryptedReport{
		M0: rp.M0,
		C0: c0.Bytes(),
		C1: c1.Bytes(),
		C2: c2.Bytes(),
	}
	key := sha256.Sum256(k.Bytes())
	nonce := make([]byte, 12)
	_, err := rnd.Read(nonce)
	if err != nil {
		return nil, err
	}
	c, err := CCA2Enc256(rp.M1, key[:], nonce)
	if err != nil {
		return nil, err
	}
	ep.M1 = c
	return ep, nil
}
