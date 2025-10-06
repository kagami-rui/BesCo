package pbft

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"time"
)

func (node *Node) SendRequest(inform chan int) error {
	if !node.IsClient {
		return fmt.Errorf("non-client can not send request")
	}
	if node.state != StateInitial {
		return fmt.Errorf("msg/state not match: %d, %d", MsgTypeRequest, node.state)
	}

	rp := &RequestPayload{
		Timestamp: time.Now().Unix(),
		TestData:  make([]byte, TestDataLength),
	}
	rand.Read(rp.TestData)

	msg := &Message{
		MsgType:   MsgTypeRequest,
		Index:     uint32(node.Index),
		Payload:   rp.Serialize(),
		Signature: nil,
	}
	sig, err := node.privateKey.Sign(msg.TBS())
	msg.Signature = sig
	msgBytes := msg.Serialize()

	node.logger.Info("Start request")
	_, err = node.sCons[node.LeaderIndex].Write(msgBytes)
	if err != nil {
		panic(err)
	}
	node.requestData = rp.TestData
	node.inform = inform
	node.state = StateAfterRequest
	return err
}

func (node *Node) HandleRequest(request *Message) error {
	node.logger.Debugf("receive request from %d", request.Index)
	if !node.IsLeader {
		return fmt.Errorf("non-leader can not send pre-prepare")
	}
	if request.Index != uint32(node.ClientIndex) {
		return fmt.Errorf("request must be sent by client")
	}
	if node.state != StateInitial {
		return fmt.Errorf("msg/state not match: %d, %d", request.MsgType, node.state)
	}
	if !node.publicKeyList[request.Index].Verify(request.Signature, request.TBS()) {
		return fmt.Errorf("msg verification error from %d", request.Index)
	}

	rp := new(RequestPayload)
	err := rp.Deserialize(request.Payload)
	if err != nil {
		return err
	}

	report := node.GenerateInitialReport(rp.TestData)
	n := len(node.sCons) - 1
	sList := make([]int, n)
	for i := 0; i < n; i++ {
		sList[i] = i + 1
	}

	encryptedReport, err := node.broadcastKey.Encrypt(report, sList)
	if err != nil {
		panic(err)
	}
	pp := &Payload{
		View:            node.view,
		Vn:              node.vn,
		EncryptedReport: encryptedReport,
	}
	payload := pp.Serialize()
	digest := sha256.Sum256(pp.EncryptedReport)
	msg := &Message{
		MsgType: MsgTypePrePrepare,
		Index:   uint32(node.Index),
		Payload: payload,
	}
	sig, err := node.privateKey.Sign(msg.TBS())
	if err != nil {
		panic(err)
	}
	msg.Signature = sig
	msgBytes := msg.Serialize()

	collection := make(map[uint32]*Message)
	node.prepareMap[string(digest[:])] = collection
	collection[uint32(node.Index)] = msg
	commits := make(map[uint32]*Message)
	commits[0] = request
	node.commitMap[string(digest[:])] = commits

	for i, conn := range node.sCons {
		if i != node.ClientIndex && i != node.Index {
			_, err = conn.Write(msgBytes)
			if err != nil {
				panic(err)
			}
		}
	}

	node.state = StatePreprepare
	return nil
}

func (node *Node) HandleCommitMsg(msg *Message) error {
	node.logger.Debugf("receive commit msg from %d", msg.Index)
	if !node.IsLeader {
		return fmt.Errorf("non-leader can not send pre-prepare: %d", msg.Index)
	}
	if node.state != StatePrepare && node.state != StatePreprepare {
		node.logger.Debugf("msg/state not match: %d, %d", msg.MsgType, node.state)
		return nil
	}
	if msg.Index < 1 || msg.Index >= uint32(len(node.sCons)) {
		return fmt.Errorf("unrecognized index: %d", msg.Index)
	}
	if !node.publicKeyList[msg.Index].Verify(msg.Signature, msg.TBS()) {
		return fmt.Errorf("msg verification error from %d", msg.Index)
	}
	p := new(Payload)
	err := p.Deserialize(msg.Payload)
	if err != nil {
		return err
	}
	commits := node.commitMap[string(p.EncryptedReport)]
	if commits == nil {
		panic("state p/pp must initialize commit map")
	}
	commits[msg.Index] = msg
	if uint32(len(commits))-1 < node.safe {
		return nil
	}
	request := commits[0]
	rp := new(RequestPayload)
	err = rp.Deserialize(request.Payload)
	if err != nil {
		panic(err)
	}

	rp2 := &ReplyPayload{
		TestData:  rp.TestData,
		Timestamp: rp.Timestamp,
		Vn:        p.Vn,
	}
	reply := &Message{
		MsgType: MsgTypeReply,
		Index:   uint32(node.Index),
		Payload: rp2.Serialize(),
	}
	sig, err := node.privateKey.Sign(reply.TBS())
	if err != nil {
		panic(err)
	}
	reply.Signature = sig
	_, err = node.sCons[node.ClientIndex].Write(reply.Serialize())
	if err != nil {
		return err
	}

	node.state = StateEnd
	return nil
}

func (node *Node) HandleReply(reply *Message) error {
	node.logger.Debugf("receive reply from %d", reply.Index)
	if !node.IsClient {
		return fmt.Errorf("non-client can not send reply: %d", node.Index)
	}
	if node.state != StateAfterRequest {
		return fmt.Errorf("msg/state not match: %d, %d", reply.MsgType, node.state)
	}
	if reply.Index != uint32(node.LeaderIndex) {
		return fmt.Errorf("reply must be sent by leader: %d", reply.Index)
	}
	if !node.publicKeyList[node.LeaderIndex].Verify(reply.Signature, reply.TBS()) {
		return fmt.Errorf("msg verification error from %d", reply.Index)
	}
	payload := new(ReplyPayload)
	err := payload.Deserialize(reply.Payload)
	if err != nil {
		return err
	}
	if bytes.Equal(node.requestData, payload.TestData) {
		node.logger.Info("Receive correct reply")
	} else {
		node.logger.Errorf("Reply not match")
	}
	select {
	case node.inform <- 1:
	default:
	}
	return nil
}
