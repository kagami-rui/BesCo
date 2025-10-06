package pbft

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

const (
	StateInitial      = 0
	StateAfterRequest = 1
	StatePreprepare   = 1
	StatePrepare      = 2
	StateEnd          = 3
)

type Node struct {
	Index       int
	LeaderIndex int
	ClientIndex int
	ListenPort  int
	IsLeader    bool
	IsClient    bool

	listener net.Listener
	logger   Logger

	client net.Conn
	rCons  []net.Conn
	sCons  []net.Conn

	msgChannel chan *Message
	quit       chan int

	state int

	privateKey    PrivateKey
	publicKeyList []PublicKey
	broadcastKey  BroadcastKey

	view uint32
	vn   uint32
	safe uint32

	prepareMap  map[string]map[uint32]*Message
	commitMap   map[string]map[uint32]*Message
	requestData []byte
	inform      chan int
}

func NewNode(n, index, leader, client, port int, logger Logger) *Node {
	node := &Node{
		Index:       index,
		LeaderIndex: leader,
		ClientIndex: client,
		ListenPort:  port,
		IsLeader:    index == leader,
		IsClient:    index == client,
		sCons:       make([]net.Conn, n+1),
		rCons:       make([]net.Conn, 0, n),
		msgChannel:  make(chan *Message, 1024),
		quit:        make(chan int, 1),
		state:       StateInitial,
		logger:      logger,
		prepareMap:  make(map[string]map[uint32]*Message),
		commitMap:   make(map[string]map[uint32]*Message),
	}
	if n%3 == 0 {
		node.safe = uint32(n) / 3 * 2
	} else {
		node.safe = uint32(n)/3*2 + 1
	}

	return node
}

func (node *Node) LoadBroadcastKey(key BroadcastKey) error {
	node.broadcastKey = key
	return nil
}

func (node *Node) LoadPrivateKey(key PrivateKey) error {
	node.privateKey = key
	return nil
}

func (node *Node) LoadPublicKeyList(pubList []PublicKey) error {
	node.publicKeyList = make([]PublicKey, len(node.sCons))
	for i := 0; i < len(node.publicKeyList); i++ {
		node.publicKeyList[i] = pubList[i]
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

func (node *Node) Connect(index, port int) error {
	conn, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	node.sCons[index] = conn
	return nil
}

func (node *Node) ConnectClient(port int) error {
	conn, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	node.client = conn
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
		msg := new(Message)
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
			if msg.MsgType == MsgTypeRequest {
				err := node.HandleRequest(msg)
				if err != nil {
					node.logger.Error(err.Error())
				}
			}
			if msg.MsgType == MsgTypePrePrepare {
				err := node.HandlePreprepareMsg(msg)
				if err != nil {
					node.logger.Error(err.Error())
				}
			}
			if msg.MsgType == MsgTypePrePare {
				err := node.HandlePrepareMsg(msg)
				if err != nil {
					node.logger.Error(err.Error())
				}
			}
			if msg.MsgType == MsgTypeCommit {
				err := node.HandleCommitMsg(msg)
				if err != nil {
					node.logger.Error(err.Error())
				}
			}
			if msg.MsgType == MsgTypeReply {
				err := node.HandleReply(msg)
				if err != nil {
					node.logger.Error(err.Error())
				}
			}
		case <-node.quit:
			return
		}
	}
}
