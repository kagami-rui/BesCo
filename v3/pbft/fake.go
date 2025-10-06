package pbft

import (
	"report/broadcast"
	"time"
)

type fakePrivateKey struct{}

func NewFPrivate() PrivateKey { return new(fakePrivateKey) }
func (fp *fakePrivateKey) Sign(msg []byte) ([]byte, error) {
	time.Sleep(time.Microsecond * 27)
	return make([]byte, 72), nil
}
func (fp *fakePrivateKey) Public() PublicKey {
	return new(fakePublicKey)
}
func (fp *fakePrivateKey) Serialize() []byte {
	return []byte{1}
}

type fakePublicKey struct{}

func NewFPublic() PublicKey { return new(fakePublicKey) }
func NewFPublicList(n int) []PublicKey {
	pList := make([]PublicKey, n)
	for i := 0; i < n; i++ {
		pList[i] = new(fakePublicKey)
	}
	return pList
}
func (fp *fakePublicKey) Verify(sig, msg []byte) bool {
	time.Sleep(time.Microsecond * 69)
	return true
}

func (fp *fakePublicKey) Serialize() []byte {
	return []byte{2}
}

type fakeBroadcastKey struct{}

func NewFBroadcastKey() BroadcastKey { return new(fakeBroadcastKey) }
func (fb *fakeBroadcastKey) Encrypt(report []byte, sList []int) ([]byte, error) {
	time.Sleep(time.Microsecond * 5064)
	cipher := make([]byte, len(report))
	copy(cipher, report)
	return cipher, nil
}

func (fb *fakeBroadcastKey) Decrypt(cipher []byte, sList []int, verify bool) ([]byte, error) {
	if verify {
		time.Sleep(time.Microsecond * (7055 - 3884))
	}
	time.Sleep(time.Microsecond * 3884)
	report := make([]byte, len(cipher))
	copy(report, cipher)
	return report, nil
}

func (fb *fakeBroadcastKey) Serialize() []byte {
	return []byte{3}
}

func (node *Node) GenerateInitialReport(request []byte) []byte {
	time.Sleep(0)
	r := broadcast.Report{
		M0: make([]byte, M0Length),
		M1: make([]byte, M1Length),
	}
	return r.Serialize()
}

func (node *Node) CheckReport(report []byte) bool {
	time.Sleep(0)
	return true
}
