package broadcast

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"github.com/Nik-U/pbc"
)

type PrivateKey struct {
	D     *pbc.Element
	Index uint32
	Pub   *PublicKey
}

func (pri *PrivateKey) Serialize() ([]byte, error) {
	n := len(pri.Pub.G) / 2
	paramString := pri.Pub.Params.String()
	dataBytes := make([]byte, 4+4+4+len(paramString)+(2*n+2)*(4+int(pri.Pub.Pairing.G1Length()))+
		4+int(pri.Pub.Pairing.GTLength()))

	offset := 0
	binary.BigEndian.PutUint32(dataBytes[offset:], uint32(n))
	offset += 4
	binary.BigEndian.PutUint32(dataBytes[offset:], pri.Index)
	offset += 4
	binary.BigEndian.PutUint32(dataBytes[offset:], uint32(len(paramString)))
	offset += 4
	copy(dataBytes[offset:], []byte(paramString))
	offset += len(paramString)
	eBytes := pri.Pub.E.Bytes()
	binary.BigEndian.PutUint32(dataBytes[offset:], uint32(len(eBytes)))
	offset += 4
	copy(dataBytes[offset:], eBytes)
	offset += len(eBytes)
	vBytes := pri.Pub.V.Bytes()
	binary.BigEndian.PutUint32(dataBytes[offset:], uint32(len(vBytes)))
	offset += 4
	copy(dataBytes[offset:], vBytes)
	offset += len(vBytes)
	dBytes := pri.D.Bytes()
	binary.BigEndian.PutUint32(dataBytes[offset:], uint32(len(dBytes)))
	offset += 4
	copy(dataBytes[offset:], dBytes)
	offset += len(dBytes)
	for i := 0; i <= 2*n; i++ {
		if i == n+1 {
			continue
		}
		gBytes := pri.Pub.G[i].Bytes()
		binary.BigEndian.PutUint32(dataBytes[offset:], uint32(len(gBytes)))
		offset += 4
		copy(dataBytes[offset:], gBytes)
		offset += len(gBytes)
	}
	return dataBytes[0:offset], nil
}

func (pri *PrivateKey) Deserialize(dataBytes []byte) (err error) {
	defer func() {
		fatal := recover()
		if fatal != nil {
			err = fmt.Errorf("deserialize error: %v", fatal)
		}
	}()
	offset := 0
	n := int(binary.BigEndian.Uint32(dataBytes[offset:]))
	offset += 4
	pri.Index = binary.BigEndian.Uint32(dataBytes[offset:])
	offset += 4
	lenParams := int(binary.BigEndian.Uint32(dataBytes[offset:]))
	offset += 4
	paramString := string(dataBytes[offset : offset+lenParams])
	offset += lenParams
	pri.Pub = new(PublicKey)
	pri.Pub.Params, err = pbc.NewParamsFromString(paramString)
	if err != nil {
		return
	}
	pairing := pri.Pub.Params.NewPairing()
	pri.Pub.Pairing = pairing
	lenE := int(binary.BigEndian.Uint32(dataBytes[offset:]))
	offset += 4
	pri.Pub.E = pairing.NewGT().SetBytes(dataBytes[offset : offset+lenE])
	offset += lenE
	lenV := int(binary.BigEndian.Uint32(dataBytes[offset:]))
	offset += 4
	pri.Pub.V = pairing.NewG1().SetBytes(dataBytes[offset : offset+lenV])
	offset += lenV
	lenD := int(binary.BigEndian.Uint32(dataBytes[offset:]))
	offset += 4
	pri.D = pairing.NewG1().SetBytes(dataBytes[offset : offset+lenD])
	offset += lenD
	pri.Pub.G = make([]*pbc.Element, 2*n+1)
	for i := 0; i <= 2*n; i++ {
		if i == n+1 {
			continue
		}
		lenG := int(binary.BigEndian.Uint32(dataBytes[offset:]))
		offset += 4
		pri.Pub.G[i] = pairing.NewG1().SetBytes(dataBytes[offset : offset+lenG])
		offset += lenG
	}
	err = nil
	return
}

func (pri *PrivateKey) DecryptReport(ep *EncryptedReport, sList []int, verify bool) (*Report, error) {
	pub := pri.Pub
	n := (len(pub.G) - 1) / 2
	pairing := pub.Pairing
	vg1 := pairing.NewG1().Mul(pub.V, pub.G[1])
	product := pairing.NewG1().Set(pub.V)
	for _, index := range sList {
		product.Mul(product, pub.G[n+1-index])
	}
	c0 := pairing.NewG1().SetBytes(ep.C0)
	c1 := pairing.NewG1().SetBytes(ep.C1)
	c2 := pairing.NewG1().SetBytes(ep.C2)

	if verify {
		if !pairing.NewGT().Pair(product, c2).Equals(pairing.NewGT().Pair(c1, vg1)) {
			return nil, fmt.Errorf("pair not equal")
		}
	}

	product = pairing.NewG1().Set(pri.D)
	for _, index := range sList {
		if index != int(pri.Index) {
			product.Mul(product, pub.G[n+1-index+int(pri.Index)])
		}
	}

	k := pairing.NewGT().Div(pairing.NewGT().Pair(pri.Pub.G[pri.Index], c1), pairing.NewGT().Pair(product, c0))
	key := sha256.Sum256(k.Bytes())
	m, err := CCA2Dec256(ep.M1, key[:])
	if err != nil {
		return nil, err
	}
	return &Report{
		M0: ep.M0,
		M1: m,
	}, nil
}

func (pri *PrivateKey) SuperviseReport(ep *EncryptedReport) (*Report, error) {
	pub := pri.Pub
	pairing := pub.Pairing

	c0 := pairing.NewG1().SetBytes(ep.C0)
	//c1 := pairing.NewG1().SetBytes(ep.C1)
	c2 := pairing.NewG1().SetBytes(ep.C2)

	k := pairing.NewGT().Div(pairing.NewGT().Pair(pri.Pub.G[pri.Index], c2), pairing.NewGT().Pair(pri.D, c0))
	key := sha256.Sum256(k.Bytes())
	m, err := CCA2Dec256(ep.M1, key[:])
	if err != nil {
		return nil, err
	}
	return &Report{
		M0: ep.M0,
		M1: m,
	}, nil
}
