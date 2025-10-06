package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"report/broadcast"
	"report/pbft"
	"strconv"
	"time"
)

type Node struct {
	Index       int
	LeaderIndex int
	ClientIndex int
	ListenPort  int
	IsLeader    bool
	IsClient    bool

	listener net.Listener
	logger   pbft.Logger

	client net.Conn
	rCons  []net.Conn
	sCons  []net.Conn

	msgChannel chan *pbft.Message
	quit       chan int

	state int

	privateKey      pbft.PrivateKey
	publicKeyList   []pbft.PublicKey
	broadcastKey    pbft.BroadcastKey
	nodeAddressList []string

	view uint32
	vn   uint32
	safe uint32

	prepareMap  map[string]map[uint32]*pbft.Message
	commitMap   map[string]map[uint32]*pbft.Message
	requestData []byte
	inform      chan int

	cfg *Config
}

func NewNode(cfg *Config, logger pbft.Logger) *Node {

	if cfg.Index > cfg.MaxIndex {
		panic(fmt.Sprintf("index %d > max_index %d", cfg.Index, cfg.MaxIndex))
	}
	var nodeAddressList []string
	if len(cfg.NodeAddressList) == cfg.MaxIndex+1 {
		nodeAddressList = cfg.NodeAddressList
	} else if len(cfg.NodeIPList)*len(cfg.NodePortList) >= cfg.MaxIndex+1 {
		nodeAddressList = make([]string, 0, cfg.MaxIndex+1)
	addressLoop:
		for _, port := range cfg.NodePortList {
			for _, ip := range cfg.NodeIPList {
				address := fmt.Sprintf("%s:%d", ip, port)
				nodeAddressList = append(nodeAddressList, address)
				if len(nodeAddressList) >= cfg.MaxIndex+1 {
					break addressLoop
				}
			}
		}
	}
	_, portStr, err := net.SplitHostPort(nodeAddressList[cfg.Index])
	if err != nil {
		panic(err)
	}
	port, err := strconv.ParseInt(portStr, 10, 64)
	if err != nil {
		panic(err)
	}

	node := &Node{
		Index:           cfg.Index,
		LeaderIndex:     cfg.LeaderIndex,
		ClientIndex:     cfg.ClientIndex,
		ListenPort:      int(port),
		IsLeader:        cfg.Index == cfg.LeaderIndex,
		IsClient:        cfg.Index == cfg.ClientIndex,
		nodeAddressList: nodeAddressList,
		sCons:           make([]net.Conn, cfg.MaxIndex+1),
		rCons:           make([]net.Conn, 0, cfg.MaxIndex),
		msgChannel:      make(chan *pbft.Message, 1024),
		quit:            make(chan int, 1),
		state:           pbft.StateInitial,
		logger:          logger,
		prepareMap:      make(map[string]map[uint32]*pbft.Message),
		commitMap:       make(map[string]map[uint32]*pbft.Message),
		cfg:             cfg,
		inform:          make(chan int, 1),
	}
	if cfg.MaxIndex%3 == 0 {
		node.safe = uint32(cfg.MaxIndex) / 3 * 2
	} else {
		node.safe = uint32(cfg.MaxIndex)/3*2 + 1
	}

	return node
}

func (node *Node) LoadBroadcastKey(keyPath string) error {
	data, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	node.broadcastKey, err = pbft.DeserializeBroadcastKey(data)
	if err != nil {
		return err
	}
	return nil
}

func (node *Node) LoadPrivateKey(keyPath string) error {
	data, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	node.privateKey, err = pbft.DeserializePrivateKey(data)
	if err != nil {
		return err
	}
	return nil
}

func (node *Node) LoadPublicKeyList(pathList []string) error {
	node.publicKeyList = make([]pbft.PublicKey, len(node.sCons))
	for i, path := range pathList {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		node.publicKeyList[i], err = pbft.DeserializePublicKey(data)
		if err != nil {
			return err
		}
	}
	return nil
}

func (node *Node) Listen() error {
	listener, err := net.Listen("tcp4", fmt.Sprintf(":%d", node.ListenPort))
	if err != nil {
		return err
	}
	node.listener = listener
	go func(n *Node) {
		for {
			conn, lErr := n.listener.Accept()
			if lErr != nil {
				return
			}
			n.rCons = append(n.rCons, conn)
			go n.handleRCons(conn)
		}
	}(node)
	go node.HandleMsg()
	time.Sleep(time.Second)
	return nil
}

func (node *Node) handleRCons(conn net.Conn) {
	lengthBytes := make([]byte, 4)
	for {
		n, err := conn.Read(lengthBytes)
		if err != nil || n != 4 {
			return
		}
		l := int(binary.BigEndian.Uint32(lengthBytes))
		msgBytes := make([]byte, l)
		acc := 0
		for acc < l {
			n, err = conn.Read(msgBytes[acc:])
			if err != nil {
				panic(err)
			}
			acc += n
		}
		msg := new(pbft.Message)
		err = msg.Deserialize(msgBytes)
		if err != nil {
			panic(err)
		}
		node.msgChannel <- msg
	}
}

func (node *Node) HandleMsg() {
	for {
		select {
		case msg := <-node.msgChannel:
			if msg.MsgType == pbft.MsgTypeRequest {
				err := node.HandleRequest(msg)
				if err != nil {
					node.logger.Error(err.Error())
				}
			}
			if msg.MsgType == pbft.MsgTypePrePrepare {
				err := node.HandlePreprepareMsg(msg)
				if err != nil {
					node.logger.Error(err.Error())
				}
			}
			if msg.MsgType == pbft.MsgTypePrePare {
				err := node.HandlePrepareMsg(msg)
				if err != nil {
					node.logger.Error(err.Error())
				}
			}
			if msg.MsgType == pbft.MsgTypeCommit {
				err := node.HandleCommitMsg(msg)
				if err != nil {
					node.logger.Error(err.Error())
				}
			}
			if msg.MsgType == pbft.MsgTypeReply {
				err := node.HandleReply(msg)
				if err != nil {
					node.logger.Error(err.Error())
				}
			}
			if msg.MsgType == pbft.MsgTypeReset {
				err := node.HandleResetOrder(msg)
				if err != nil {
					node.logger.Error(err.Error())
				}
			}
			if msg.MsgType == pbft.MsgTypeExit {
				err := node.HandleExitOrder(msg)
				if err != nil {
					node.logger.Error(err.Error())
				}
			}
		case <-node.quit:
			return
		}
	}
}

func (node *Node) GenerateInitialReport(request []byte) []byte {
	time.Sleep(time.Duration(node.cfg.ReportGenerationNano))
	r := broadcast.Report{
		M0: make([]byte, node.cfg.ReportM0Length),
		M1: make([]byte, node.cfg.ReportM1Length),
	}
	return r.Serialize()
}

func (node *Node) CheckReport(report []byte) bool {
	time.Sleep(time.Duration(node.cfg.ReportCheckNano))
	return true
}

func (node *Node) ConnectToAllPeers(timeLimit time.Duration) error {
	start := time.Now()
	var errCount int
	errStr := make([]string, len(node.sCons))
	for {
		errCount = 0
		for i := 0; i < len(node.sCons); i++ {
			if node.sCons[i] != nil {
				continue
			}
			if i == node.ClientIndex || i == node.Index {
				continue
			}
			conn, err := net.Dial("tcp4", node.nodeAddressList[i])
			if err != nil {
				if err.Error() != errStr[i] {
					errStr[i] = err.Error()
					node.logger.Error(err.Error())
				}
				errCount++
				if time.Since(start) > timeLimit {
					return fmt.Errorf("time out")
				}
			} else {
				node.sCons[i] = conn
			}
		}
		if errCount == 0 {
			return nil
		}
	}
}

func (node *Node) Connect(index int) error {
	conn, err := net.Dial("tcp4", node.nodeAddressList[index])
	if err != nil {
		return err
	}
	node.sCons[index] = conn
	return nil
}

func (node *Node) Disconnect(index int) error {
	conn := node.sCons[index]
	if conn == nil {
		return nil
	}
	_ = conn.Close()
	node.sCons[index] = nil
	return nil
}
