package main

import (
	"fmt"
	"report/pbft"
)

const (
	N           = 30
	PortBase    = 12000
	LeaderIndex = 1
	ClientIndex = 0
	FakeCrypto  = true
)

func main() {
	nodeList := make([]*pbft.Node, N+1)
	priList := make([]pbft.PrivateKey, N+1)
	pubList := make([]pbft.PublicKey, N+1)
	var broadcastKeys []pbft.BroadcastKey
	var err error
	if FakeCrypto {
		for i := 0; i < N+1; i++ {
			pubList[i] = pbft.NewFPublic()
		}
	} else {
		for i := 0; i < N+1; i++ {
			priList[i], err = pbft.GenerateKey()
			if err != nil {
				panic(err)
			}
			pubList[i] = priList[i].Public()
		}
		broadcastKeys, err = pbft.InitBroadcastKeys(N + 1)
		if err != nil {
			panic(err)
		}
	}

	for i := 0; i <= N; i++ {
		logger := pbft.NewFmtLogger(i, pbft.LogLevelInfo)
		nodeList[i] = pbft.NewNode(N, i, LeaderIndex, ClientIndex, PortBase+i, logger)
		if FakeCrypto {
			nodeList[i].LoadPrivateKey(pbft.NewFPrivate())
			nodeList[i].LoadPublicKeyList(pubList)
			nodeList[i].LoadBroadcastKey(pbft.NewFBroadcastKey())
		} else {
			nodeList[i].LoadPrivateKey(priList[i])
			nodeList[i].LoadPublicKeyList(pubList)
			if i > 0 {
				nodeList[i].LoadBroadcastKey(broadcastKeys[i-1])
			}
		}
	}
	client := nodeList[ClientIndex]
	leader := nodeList[LeaderIndex]

	for i := 0; i <= N; i++ {
		err = nodeList[i].Listen()
		if err != nil {
			panic(err)
		}
	}
	fmt.Println("Listen done")
	for i := 1; i <= N; i++ {
		for j := 1; j <= N; j++ {
			if i == j {
				continue
			}
			err := nodeList[i].Connect(j, PortBase+j)
			if err != nil {
				panic(err)
			}
		}
	}
	err = client.Connect(LeaderIndex, PortBase+LeaderIndex)
	if err != nil {
		panic(err)
	}
	err = leader.Connect(ClientIndex, PortBase+ClientIndex)
	if err != nil {
		panic(err)
	}
	fmt.Println("All connection done")
	inform := make(chan int, 1)
	err = client.SendRequest(inform)
	if err != nil {
		panic(err)
	}
	<-inform
}
