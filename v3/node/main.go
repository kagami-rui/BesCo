package main

import (
	"fmt"
	"report/pbft"
	"time"
)

func main() {
	cfg, err := NewConfig("./config.yml")
	if err != nil {
		panic(err)
	}
	var logLevel int
	switch cfg.LogLevel {
	case "info":
		logLevel = pbft.LogLevelInfo
	case "debug":
		logLevel = pbft.LogLevelDebug
	case "error":
		logLevel = pbft.LogLevelError
	default:
		panic("unsupported log level")
	}

	logger := pbft.NewFmtLogger(cfg.Index, logLevel)
	node := NewNode(cfg, logger)
	err = node.LoadPrivateKey(cfg.PrivateKeyPath)
	if err != nil {
		panic(err)
	}
	err = node.LoadPublicKeyList(cfg.PublicKeyPathList)
	if err != nil {
		panic(err)
	}
	if !node.IsClient {
		err = node.LoadBroadcastKey(cfg.BroadcastKeyPath)
		if err != nil {
			panic(err)
		}
	}
	err = node.Listen()
	if err != nil {
		panic(err)
	}
	if !node.IsClient {
		err = node.ConnectToAllPeers(time.Minute * 3)
		if err != nil {
			panic(err)
		}
		fmt.Println("Connected to all peers")
	}
	if node.IsLeader {
		start := time.Now()
		var errStr string = ""
		for {
			err = node.Connect(cfg.ClientIndex)
			if err != nil {
				if err.Error() != errStr {
					errStr = err.Error()
					logger.Error(errStr)
				}
				if time.Since(start) > time.Minute*3 {
					panic("time out")
				}
			} else {
				break
			}
		}
		fmt.Println("Connected to client")
	}
	if node.IsClient {
		start := time.Now()
		var errStr string = ""
		for {
			err = node.Connect(cfg.LeaderIndex)
			if err != nil {
				if err.Error() != errStr {
					errStr = err.Error()
					logger.Error(errStr)
				}
				if time.Since(start) > time.Minute*3 {
					panic("time out")
				}
			} else {
				break
			}
		}
		fmt.Println("Connected to leader")
	}

	if !node.IsClient {
		<-node.inform
	} else {

		var cmd string
		for {
			fmt.Println("Valid command: start/reset/exit:")
			_, _ = fmt.Scanf("%s", &cmd)
			switch cmd {
			case "start":
				err = node.SendRequest()
				if err != nil {
					panic(err)
				}
				<-node.inform
			case "reset":
				_ = node.ResetOrder()
			case "exit":
				_ = node.ExitOrder()
				return
			}
		}
	}
}
