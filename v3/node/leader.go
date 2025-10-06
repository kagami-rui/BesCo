package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/rand"
	"report/pbft"
	"time"
)

func (node *Node) SendRequest() error {
	if !node.IsClient {
		return fmt.Errorf("non-client can not send request")
	}
	if node.state != pbft.StateInitial {
		return fmt.Errorf("msg/state not match: %d, %d", pbft.MsgTypeRequest, node.state)
	}

	rp := &pbft.RequestPayload{
		Timestamp: time.Now().Unix(),
		TestData:  make([]byte, node.cfg.RequestLength),
	}
	rand.Read(rp.TestData)

	msg := &pbft.Message{
		MsgType:   pbft.MsgTypeRequest,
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
	//node.inform = inform
	node.state = pbft.StateAfterRequest
	return err
}

func (node *Node) HandleRequest(request *pbft.Message) error {
	node.logger.Debugf("receive request from %d", request.Index)
	if !node.IsLeader {
		return fmt.Errorf("non-leader can not send pre-prepare")
	}
	if request.Index != uint32(node.ClientIndex) {
		return fmt.Errorf("request must be sent by client")
	}
	if node.state != pbft.StateInitial {
		return fmt.Errorf("msg/state not match: %d, %d", request.MsgType, node.state)
	}
	if !node.publicKeyList[request.Index].Verify(request.Signature, request.TBS()) {
		return fmt.Errorf("msg verification error from %d", request.Index)
	}

	rp := new(pbft.RequestPayload)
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
	pp := &pbft.Payload{
		View:            node.view,
		Vn:              node.vn,
		EncryptedReport: encryptedReport,
	}
	payload := pp.Serialize()
	digest := sha256.Sum256(pp.EncryptedReport)
	msg := &pbft.Message{
		MsgType: pbft.MsgTypePrePrepare,
		Index:   uint32(node.Index),
		Payload: payload,
	}
	sig, err := node.privateKey.Sign(msg.TBS())
	if err != nil {
		panic(err)
	}
	msg.Signature = sig
	msgBytes := msg.Serialize()

	collection := make(map[uint32]*pbft.Message)
	node.prepareMap[string(digest[:])] = collection
	collection[uint32(node.Index)] = msg
	commits := make(map[uint32]*pbft.Message)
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

	node.state = pbft.StatePreprepare
	return nil
}

func (node *Node) HandleCommitMsg(msg *pbft.Message) error {
	node.logger.Debugf("receive commit msg from %d", msg.Index)
	if !node.IsLeader {
		return fmt.Errorf("non-leader can not send pre-prepare: %d", msg.Index)
	}
	if node.state != pbft.StatePrepare && node.state != pbft.StatePreprepare {
		node.logger.Debugf("msg/state not match: %d, %d", msg.MsgType, node.state)
		return nil
	}
	if msg.Index < 1 || msg.Index >= uint32(len(node.sCons)) {
		return fmt.Errorf("unrecognized index: %d", msg.Index)
	}
	if !node.publicKeyList[msg.Index].Verify(msg.Signature, msg.TBS()) {
		return fmt.Errorf("msg verification error from %d", msg.Index)
	}
	p := new(pbft.Payload)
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
	rp := new(pbft.RequestPayload)
	err = rp.Deserialize(request.Payload)
	if err != nil {
		panic(err)
	}

	rp2 := &pbft.ReplyPayload{
		TestData:  rp.TestData,
		Timestamp: rp.Timestamp,
		Vn:        p.Vn,
	}
	reply := &pbft.Message{
		MsgType: pbft.MsgTypeReply,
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

	node.state = pbft.StateEnd
	return nil
}

func (node *Node) HandleReply(reply *pbft.Message) error {
	node.logger.Debugf("receive reply from %d", reply.Index)
	if !node.IsClient {
		return fmt.Errorf("non-client can not send reply: %d", node.Index)
	}
	if node.state != pbft.StateAfterRequest {
		return fmt.Errorf("msg/state not match: %d, %d", reply.MsgType, node.state)
	}
	if reply.Index != uint32(node.LeaderIndex) {
		return fmt.Errorf("reply must be sent by leader: %d", reply.Index)
	}
	if !node.publicKeyList[node.LeaderIndex].Verify(reply.Signature, reply.TBS()) {
		return fmt.Errorf("msg verification error from %d", reply.Index)
	}
	payload := new(pbft.ReplyPayload)
	err := payload.Deserialize(reply.Payload)
	if err != nil {
		return err
	}
	if bytes.Equal(node.requestData, payload.TestData) {
		node.logger.Info("Receive correct reply")
	} else {
		node.logger.Errorf("Reply not match")
	}
	node.state = pbft.StateEnd
	select {
	case node.inform <- 1:
	default:
	}
	return nil
}

func (node *Node) ResetOrder() error {
	if !node.IsClient {
		return fmt.Errorf("non-client can not send reset order")
	}
	if node.state != pbft.StateEnd {
		return fmt.Errorf("msg/state not match: %d, %d", pbft.MsgTypeReply, node.state)
	}

	msg := &pbft.Message{
		MsgType:   pbft.MsgTypeReset,
		Index:     uint32(node.Index),
		Payload:   []byte{},
		Signature: nil,
	}
	sig, err := node.privateKey.Sign(msg.TBS())
	msg.Signature = sig
	msgBytes := msg.Serialize()

	node.logger.Info("reset order sent")
	_, err = node.sCons[node.LeaderIndex].Write(msgBytes)
	if err != nil {
		panic(err)
	}
	node.requestData = nil
	node.prepareMap = make(map[string]map[uint32]*pbft.Message)
	node.commitMap = make(map[string]map[uint32]*pbft.Message)
	node.state = pbft.StateInitial
	return nil
}

func (node *Node) ExitOrder() error {
	if !node.IsClient {
		return fmt.Errorf("non-client can not send exit order")
	}

	msg := &pbft.Message{
		MsgType:   pbft.MsgTypeExit,
		Index:     uint32(node.Index),
		Payload:   []byte{},
		Signature: nil,
	}
	sig, err := node.privateKey.Sign(msg.TBS())
	msg.Signature = sig
	msgBytes := msg.Serialize()

	node.logger.Info("exit order sent")
	_, err = node.sCons[node.LeaderIndex].Write(msgBytes)
	if err != nil {
		panic(err)
	}
	node.requestData = nil
	node.prepareMap = make(map[string]map[uint32]*pbft.Message)
	node.commitMap = make(map[string]map[uint32]*pbft.Message)
	node.state = pbft.StateEnd
	return nil
}

func (node *Node) HandleResetOrder(request *pbft.Message) error {
	node.logger.Debugf("receive reset order from %d", request.Index)

	if node.state != pbft.StateEnd {
		return fmt.Errorf("msg/state not match: %d, %d", request.MsgType, node.state)
	}
	if request.Index != uint32(node.ClientIndex) && request.Index != uint32(node.LeaderIndex) {
		return fmt.Errorf("reset order can only sent by client or leader: %d", request.Index)
	}

	if !node.publicKeyList[request.Index].Verify(request.Signature, request.TBS()) {
		return fmt.Errorf("msg verification error from %d", request.Index)
	}

	node.requestData = nil
	node.prepareMap = make(map[string]map[uint32]*pbft.Message)
	node.commitMap = make(map[string]map[uint32]*pbft.Message)
	node.state = pbft.StateInitial
	fmt.Println("State reset")
	if !node.IsLeader {
		return nil
	}

	msg := &pbft.Message{
		MsgType: pbft.MsgTypeReset,
		Index:   uint32(node.Index),
		Payload: []byte{},
	}
	sig, err := node.privateKey.Sign(msg.TBS())
	if err != nil {
		panic(err)
	}
	msg.Signature = sig
	msgBytes := msg.Serialize()

	for i, conn := range node.sCons {
		if i != node.ClientIndex && i != node.Index {
			_, err = conn.Write(msgBytes)
			if err != nil {
				panic(err)
			}
		}
	}

	return nil
}

func (node *Node) HandleExitOrder(request *pbft.Message) error {
	node.logger.Debugf("receive reset order from %d", request.Index)

	if request.Index != uint32(node.ClientIndex) && request.Index != uint32(node.LeaderIndex) {
		return fmt.Errorf("exit order can only sent by client or leader: %d", request.Index)
	}

	if !node.publicKeyList[request.Index].Verify(request.Signature, request.TBS()) {
		return fmt.Errorf("msg verification error from %d", request.Index)
	}
	node.requestData = nil
	node.prepareMap = make(map[string]map[uint32]*pbft.Message)
	node.commitMap = make(map[string]map[uint32]*pbft.Message)
	node.state = pbft.StateEnd

	if !node.IsLeader {
		for _, conn := range node.sCons {
			if conn != nil {
				_ = conn.Close()
			}
		}
		for _, conn := range node.rCons {
			if conn != nil {
				_ = conn.Close()
			}
		}
		fmt.Println("Exit gracefully")
		node.inform <- 1
		return nil
	}

	msg := &pbft.Message{
		MsgType: pbft.MsgTypeExit,
		Index:   uint32(node.Index),
		Payload: []byte{},
	}
	sig, err := node.privateKey.Sign(msg.TBS())
	if err != nil {
		panic(err)
	}
	msg.Signature = sig
	msgBytes := msg.Serialize()

	for i, conn := range node.sCons {
		if i != node.ClientIndex && i != node.Index {
			_, err = conn.Write(msgBytes)
			if err != nil {
				panic(err)
			}
		}
	}

	for _, conn := range node.sCons {
		if conn != nil {
			_ = conn.Close()
		}
	}
	for _, conn := range node.rCons {
		if conn != nil {
			_ = conn.Close()
		}
	}
	fmt.Println("Exit gracefully")
	node.inform <- 1
	return nil
}
