package broadcast

import (
	"encoding/binary"
	"fmt"
)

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

func (r *Report) Serialize() []byte {
	data := make([]byte, 4+len(r.M0)+4+len(r.M1))
	offset := 0
	binary.BigEndian.PutUint32(data[offset:], uint32(len(r.M0)))
	offset += 4
	copy(data[offset:], r.M0)
	offset += len(r.M0)
	binary.BigEndian.PutUint32(data[offset:], uint32(len(r.M1)))
	offset += 4
	copy(data[offset:], r.M1)
	offset += len(r.M1)
	return data
}

func (r *Report) Deserialize(data []byte) (err error) {
	defer func() {
		fatal := recover()
		if fatal != nil {
			err = fmt.Errorf("deserialization error: %v", fatal)
		}
	}()
	offset := 0
	lenM0 := int(binary.BigEndian.Uint32(data[offset:]))
	offset += 4
	r.M0 = data[offset : offset+lenM0]
	offset += lenM0
	lenM1 := int(binary.BigEndian.Uint32(data[offset:]))
	offset += 4
	r.M1 = data[offset : offset+lenM1]
	offset += lenM1
	err = nil
	return
}

func (er *EncryptedReport) Serialize() []byte {
	data := make([]byte, 4+len(er.M0)+4+len(er.M1)+4+len(er.C0)+4+len(er.C1)+4+len(er.C2))
	offset := 0
	binary.BigEndian.PutUint32(data[offset:], uint32(len(er.M0)))
	offset += 4
	copy(data[offset:], er.M0)
	offset += len(er.M0)

	binary.BigEndian.PutUint32(data[offset:], uint32(len(er.M1)))
	offset += 4
	copy(data[offset:], er.M1)
	offset += len(er.M1)

	binary.BigEndian.PutUint32(data[offset:], uint32(len(er.C0)))
	offset += 4
	copy(data[offset:], er.C0)
	offset += len(er.C0)

	binary.BigEndian.PutUint32(data[offset:], uint32(len(er.C1)))
	offset += 4
	copy(data[offset:], er.C1)
	offset += len(er.C1)

	binary.BigEndian.PutUint32(data[offset:], uint32(len(er.C2)))
	offset += 4
	copy(data[offset:], er.C2)
	offset += len(er.C2)
	return data
}

func (er *EncryptedReport) Deserialize(data []byte) (err error) {
	defer func() {
		fatal := recover()
		if fatal != nil {
			err = fmt.Errorf("deserialization error: %v", fatal)
		}
	}()
	offset := 0

	lenM0 := int(binary.BigEndian.Uint32(data[offset:]))
	offset += 4
	er.M0 = data[offset : offset+lenM0]
	offset += lenM0

	lenM1 := int(binary.BigEndian.Uint32(data[offset:]))
	offset += 4
	er.M1 = data[offset : offset+lenM1]
	offset += lenM1

	lenC0 := int(binary.BigEndian.Uint32(data[offset:]))
	offset += 4
	er.C0 = data[offset : offset+lenC0]
	offset += lenC0

	lenC1 := int(binary.BigEndian.Uint32(data[offset:]))
	offset += 4
	er.C1 = data[offset : offset+lenC1]
	offset += lenC1

	lenC2 := int(binary.BigEndian.Uint32(data[offset:]))
	offset += 4
	er.C2 = data[offset : offset+lenC2]
	offset += lenC2

	err = nil
	return
}
