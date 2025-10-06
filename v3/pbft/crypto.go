package pbft

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"report/broadcast"
)

type ecdsaPrivateKey struct {
	*ecdsa.PrivateKey
}

func (e *ecdsaPrivateKey) Sign(msg []byte) ([]byte, error) {
	digest := sha256.Sum256(msg)
	return ecdsa.SignASN1(rand.Reader, e.PrivateKey, digest[:])
}

func (e *ecdsaPrivateKey) Public() PublicKey {
	return &ecdsaPublicKey{
		PublicKey: &e.PublicKey,
	}
}

func (e *ecdsaPrivateKey) Serialize() []byte {
	data, err := x509.MarshalECPrivateKey(e.PrivateKey)
	if err != nil {
		panic(err)
	}
	return data
}

func DeserializePrivateKey(data []byte) (PrivateKey, error) {
	pri, err := x509.ParseECPrivateKey(data)
	if err != nil {
		return nil, err
	}
	return &ecdsaPrivateKey{
		PrivateKey: pri,
	}, nil
}

type ecdsaPublicKey struct {
	*ecdsa.PublicKey
}

func (e *ecdsaPublicKey) Verify(sig, msg []byte) bool {
	digest := sha256.Sum256(msg)
	return ecdsa.VerifyASN1(e.PublicKey, digest[:], sig)
}

func (e *ecdsaPublicKey) Serialize() []byte {
	data, err := x509.MarshalPKIXPublicKey(e.PublicKey)
	if err != nil {
		panic(err)
	}
	return data
}

func DeserializePublicKey(data []byte) (PublicKey, error) {
	pub, err := x509.ParsePKIXPublicKey(data)
	if err != nil {
		return nil, err
	}
	pk, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("unsupported format")
	}
	return &ecdsaPublicKey{
		PublicKey: pk,
	}, nil
}

func GenerateKey() (PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &ecdsaPrivateKey{
		PrivateKey: key,
	}, nil
}

type broadcastKey struct {
	*broadcast.PrivateKey
}

func (bk *broadcastKey) Encrypt(data []byte, sList []int) ([]byte, error) {
	report := new(broadcast.Report)
	err := report.Deserialize(data)
	if err != nil {
		return nil, err
	}
	er, err := bk.PrivateKey.Pub.EncryptReport(report, sList, rand.Reader)
	if err != nil {
		return nil, err
	}
	return er.Serialize(), nil
}

func (bk *broadcastKey) Decrypt(data []byte, sList []int, verify bool) ([]byte, error) {
	er := new(broadcast.EncryptedReport)
	err := er.Deserialize(data)
	if err != nil {
		return nil, err
	}
	report, err := bk.PrivateKey.DecryptReport(er, sList, true)
	if err != nil {
		return nil, err
	}
	return report.Serialize(), nil
}

func (bk *broadcastKey) Serialize() []byte {
	data, err := bk.PrivateKey.Serialize()
	if err != nil {
		panic(err)
	}
	return data
}

func DeserializeBroadcastKey(data []byte) (BroadcastKey, error) {
	bk := new(broadcastKey)
	bk.PrivateKey = new(broadcast.PrivateKey)
	err := bk.PrivateKey.Deserialize(data)
	if err != nil {
		return nil, err
	}
	return bk, nil
}

func InitBroadcastKeys(n int) ([]BroadcastKey, error) {
	params := broadcast.InitParams()
	priList, _, err := broadcast.Setup(params, n)
	if err != nil {
		return nil, err
	}
	keys := make([]BroadcastKey, n)
	for i := 0; i < n; i++ {
		keys[i] = &broadcastKey{
			PrivateKey: priList[i],
		}
	}
	return keys, nil
}
