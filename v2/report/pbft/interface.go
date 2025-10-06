package pbft

type PrivateKey interface {
	Sign([]byte) ([]byte, error)
	Public() PublicKey
}

type PublicKey interface {
	Verify([]byte, []byte) bool
}

type BroadcastKey interface {
	Encrypt([]byte, []int) ([]byte, error)
	Decrypt([]byte, []int, bool) ([]byte, error)
}
