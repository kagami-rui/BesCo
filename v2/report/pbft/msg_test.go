package pbft_test

import (
	"crypto/rand"
	"encoding/binary"
	"reflect"
	"report/pbft"
	"testing"
)

func TestSerialization(t *testing.T) {
	randBytes := make([]byte, 4)
	for i := 0; i < 10000; i++ {
		msg := new(pbft.Message)
		rand.Read(randBytes)
		msg.MsgType = binary.BigEndian.Uint32(randBytes) % 5
		rand.Read(randBytes)
		msg.Index = binary.BigEndian.Uint32(randBytes) % 101
		rand.Read(randBytes)
		msg.Payload = make([]byte, 10+binary.BigEndian.Uint32(randBytes)%100)
		rand.Read(msg.Payload)
		msg.Signature = make([]byte, 72)
		rand.Read(msg.Signature)

		dataBytes := msg.Serialize()
		msg2 := new(pbft.Message)
		err := msg2.Deserialize(dataBytes[4:])
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(msg, msg2) {
			t.Fatal("not equal")
		}
	}
}
