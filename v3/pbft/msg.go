package pbft

import (
	"encoding/binary"
	"fmt"
)

const (
	MsgTypeRequest    = 0
	MsgTypePrePrepare = 1
	MsgTypePrePare    = 2
	MsgTypeCommit     = 3
	MsgTypeReply      = 4
	MsgTypeReset      = 5
	MsgTypeExit       = 6
)

type Message struct {
	MsgType   uint32
	Index     uint32
	Payload   []byte
	Signature []byte
}

func (msg *Message) TBS() []byte {
	tbs := make([]byte, 4+4+len(msg.Payload))
	binary.BigEndian.PutUint32(tbs, msg.MsgType)
	binary.BigEndian.PutUint32(tbs[4:], msg.Index)
	copy(tbs[8:], msg.Payload)
	return tbs
}

func (msg *Message) Serialize() []byte {
	dataBytes := make([]byte, 4+4+4+4+len(msg.Payload)+4+len(msg.Signature))
	binary.BigEndian.PutUint32(dataBytes, uint32(len(dataBytes))-4)
	offset := 4
	binary.BigEndian.PutUint32(dataBytes[offset:], msg.MsgType)
	offset += 4
	binary.BigEndian.PutUint32(dataBytes[offset:], msg.Index)
	offset += 4
	binary.BigEndian.PutUint32(dataBytes[offset:], uint32(len(msg.Payload)))
	offset += 4
	copy(dataBytes[offset:], msg.Payload)
	offset += len(msg.Payload)
	binary.BigEndian.PutUint32(dataBytes[offset:], uint32(len(msg.Signature)))
	offset += 4
	copy(dataBytes[offset:], msg.Signature)
	offset += len(msg.Signature)
	return dataBytes
}

func (msg *Message) Deserialize(dataBytes []byte) (err error) {
	defer func() {
		fatal := recover()
		if fatal != nil {
			err = fmt.Errorf("deserialization error")
		}
	}()
	msg.MsgType = binary.BigEndian.Uint32(dataBytes)
	offset := 4
	msg.Index = binary.BigEndian.Uint32(dataBytes[offset:])
	offset += 4
	lenPayload := int(binary.BigEndian.Uint32(dataBytes[offset:]))
	offset += 4
	msg.Payload = dataBytes[offset : offset+lenPayload]
	offset += lenPayload
	lenSig := int(binary.BigEndian.Uint32(dataBytes[offset:]))
	offset += 4
	msg.Signature = dataBytes[offset : offset+lenSig]
	offset += lenSig
	err = nil
	return
}

type RequestPayload struct {
	TestData  []byte
	Timestamp int64
}

func (rp *RequestPayload) Serialize() []byte {
	data := make([]byte, 8+4+len(rp.TestData))
	binary.BigEndian.PutUint64(data, uint64(rp.Timestamp))
	offset := 8
	binary.BigEndian.PutUint32(data[offset:], uint32(len(rp.TestData)))
	offset += 4
	copy(data[offset:], rp.TestData)
	offset += len(rp.TestData)
	return data
}

func (rp *RequestPayload) Deserialize(data []byte) error {
	rp.Timestamp = int64(binary.BigEndian.Uint64(data))
	offset := 8
	lenTD := binary.BigEndian.Uint32(data[offset:])
	offset += 4
	rp.TestData = data[12 : 12+lenTD]
	return nil
}

type Payload struct {
	View            uint32
	Vn              uint32
	EncryptedReport []byte
}

func (pp *Payload) Serialize() []byte {
	data := make([]byte, 4+4+4+len(pp.EncryptedReport))
	binary.BigEndian.PutUint32(data, pp.View)
	binary.BigEndian.PutUint32(data[4:], pp.Vn)
	binary.BigEndian.PutUint32(data[8:], uint32(len(pp.EncryptedReport)))
	copy(data[12:], pp.EncryptedReport)
	return data
}

func (pp *Payload) Deserialize(data []byte) error {
	pp.View = binary.BigEndian.Uint32(data)
	pp.Vn = binary.BigEndian.Uint32(data[4:])
	lenE := int(binary.BigEndian.Uint32(data[8:12]))
	pp.EncryptedReport = data[12 : 12+lenE]
	return nil
}

type ReplyPayload struct {
	TestData  []byte
	Vn        uint32
	Timestamp int64
}

func (rp *ReplyPayload) Serialize() []byte {
	data := make([]byte, 8+4+4+len(rp.TestData))
	binary.BigEndian.PutUint64(data, uint64(rp.Timestamp))
	binary.BigEndian.PutUint32(data[8:], rp.Vn)
	binary.BigEndian.PutUint32(data[12:], uint32(len(rp.TestData)))
	copy(data[16:], rp.TestData)
	return data
}

func (rp *ReplyPayload) Deserialize(data []byte) error {
	rp.Timestamp = int64(binary.BigEndian.Uint64(data))
	rp.Vn = binary.BigEndian.Uint32(data[8:])
	lenT := int(binary.BigEndian.Uint32(data[12:]))
	rp.TestData = data[16 : 16+lenT]
	return nil
}
