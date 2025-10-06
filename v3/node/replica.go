package main

import (
	"crypto/sha256"
	"fmt"
	"report/pbft"
)

func (node *Node) HandlePreprepareMsg(msg *pbft.Message) error {
	node.logger.Debugf("receive pre-prepare msg from %d", msg.Index)
	if node.IsLeader || node.IsClient {
		return fmt.Errorf("non-replica do not handle pre-prepare msg: %d", node.Index)
	}
	if node.state == pbft.StateEnd {
		node.logger.Debugf("msg/state not match: %d, %d", msg.MsgType, node.state)
		return nil
	}
	if node.state != pbft.StateInitial {
		return fmt.Errorf("msg/state not match: %d, %d", msg.MsgType, node.state)
	}
	if msg.Index != uint32(node.LeaderIndex) {
		return fmt.Errorf("pre-prepare msg must be sent by leader: %d", msg.Index)
	}
	if !node.publicKeyList[node.LeaderIndex].Verify(msg.Signature, msg.TBS()) {
		return fmt.Errorf("msg verification error from %d", msg.Index)
	}

	p := new(pbft.Payload)
	err := p.Deserialize(msg.Payload)
	if err != nil {
		return err
	}
	n := len(node.sCons) - 1
	sList := make([]int, n)
	for i := 0; i < n; i++ {
		sList[i] = i + 1
	}
	report, err := node.broadcastKey.Decrypt(p.EncryptedReport, sList, true)
	if err != nil {
		panic(err)
	}
	if !node.CheckReport(report) {
		return fmt.Errorf("report not passed")
	}
	digest := sha256.Sum256(p.EncryptedReport)
	p.EncryptedReport = digest[:]

	pMsg := &pbft.Message{
		MsgType: pbft.MsgTypePrePare,
		Index:   uint32(node.Index),
		Payload: p.Serialize(),
	}
	sig, err := node.privateKey.Sign(pMsg.TBS())
	if err != nil {
		panic(err)
	}
	pMsg.Signature = sig

	collection := node.prepareMap[string(digest[:])]
	if collection == nil {
		collection = make(map[uint32]*pbft.Message)
		node.prepareMap[string(digest[:])] = collection
	}
	collection[uint32(node.Index)] = pMsg
	collection[uint32(node.LeaderIndex)] = msg

	for i, conn := range node.sCons {
		if i != node.Index && i != node.ClientIndex {
			_, err = conn.Write(pMsg.Serialize())
			if err != nil {
				panic(err)
			}
		}
	}

	node.state = pbft.StatePreprepare

	return nil
}

func (node *Node) HandlePrepareMsg(msg *pbft.Message) error {
	node.logger.Debugf("receive prepare msg from %d", msg.Index)
	if node.IsClient {
		return fmt.Errorf("client do not handle pre-prepare msg: %d", node.Index)
	}
	if node.state > pbft.StatePreprepare {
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
	collection := node.prepareMap[string(p.EncryptedReport)]
	if collection == nil {
		collection = make(map[uint32]*pbft.Message)
		node.prepareMap[string(p.EncryptedReport)] = collection
	}
	collection[msg.Index] = msg
	if uint32(len(collection)) < node.safe {
		return nil
	}
	pMsg := &pbft.Message{
		MsgType: pbft.MsgTypeCommit,
		Index:   uint32(node.Index),
		Payload: msg.Payload,
	}
	sig, err := node.privateKey.Sign(pMsg.TBS())
	if err != nil {
		panic(err)
	}
	pMsg.Signature = sig

	if node.IsLeader {
		collection = node.commitMap[string(p.EncryptedReport)]
		collection[uint32(node.Index)] = pMsg
		node.state = pbft.StatePrepare
	} else {
		_, err = node.sCons[node.LeaderIndex].Write(pMsg.Serialize())
		if err != nil {
			return err
		}
		node.state = pbft.StateEnd
	}
	return nil
}
