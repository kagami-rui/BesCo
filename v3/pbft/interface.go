package pbft

type PrivateKey interface {
	Sign([]byte) ([]byte, error)
	Public() PublicKey
	Serialize() []byte
}

type PublicKey interface {
	Verify([]byte, []byte) bool
	Serialize() []byte
}

type BroadcastKey interface {
	Encrypt([]byte, []int) ([]byte, error)
	Decrypt([]byte, []int, bool) ([]byte, error)
	Serialize() []byte
}
