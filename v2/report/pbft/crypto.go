package pbft

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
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

type ecdsaPublicKey struct {
	*ecdsa.PublicKey
}

func (e *ecdsaPublicKey) Verify(sig, msg []byte) bool {
	digest := sha256.Sum256(msg)
	return ecdsa.VerifyASN1(e.PublicKey, digest[:], sig)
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
