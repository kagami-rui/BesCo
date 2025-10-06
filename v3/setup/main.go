package main

import (
	"fmt"
	"os"
	"report/pbft"
	"strconv"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Println("usage: setup [number]")
		return
	}
	n, err := strconv.ParseInt(os.Args[1], 10, 64)
	if err != nil {
		panic(err)
	}
	if n <= 0 || n > 64 {
		fmt.Println("invalid n:", n)
		return
	}
	priList := make([]pbft.PrivateKey, n+1)
	pubList := make([]pbft.PublicKey, n+1)

	for i := int64(0); i < n+1; i++ {
		priList[i], err = pbft.GenerateKey()
		if err != nil {
			panic(err)
		}
		pubList[i] = priList[i].Public()
	}
	broadcastKeys, err := pbft.InitBroadcastKeys(int(n))
	if err != nil {
		panic(err)
	}

	err = os.Mkdir("output", 0755)
	if err != nil && !os.IsExist(err) {
		fmt.Println("failed to create output directory:", err)
		return
	}

	for index := int64(0); index <= n; index++ {
		err = os.WriteFile(fmt.Sprintf("./output/private_%02d.dat", index), priList[index].Serialize(), os.ModePerm)
		if err != nil {
			panic(err)
		}
		err = os.WriteFile(fmt.Sprintf("./output/public_%02d.dat", index), pubList[index].Serialize(), os.ModePerm)
		if err != nil {
			panic(err)
		}
	}

	for index := int64(1); index <= n; index++ {
		err = os.WriteFile(fmt.Sprintf("./output/broadcast_%02d.dat", index), broadcastKeys[index-1].Serialize(), os.ModePerm)
		if err != nil {
			panic(err)
		}
	}
}
