package broadcast

type Report struct {
	M0 []byte
	M1 []byte
}

type EncryptedReport struct {
	M0 []byte
	M1 []byte
	C0 []byte
	C1 []byte
	C2 []byte
}
