package broadcast_test

import (
	"bytes"
	"crypto/rand"
	"report/broadcast"
	"testing"
)

func TestCompleteFlow(t *testing.T) {
	params := broadcast.InitParams()
	priList, _, err := broadcast.Setup(params, 10)
	if err != nil {
		t.Fatal(err)
	}
	priBytesList := make([][]byte, len(priList))
	for i, pri := range priList {
		priBytesList[i], err = pri.Serialize()
		if err != nil {
			panic(err)
		}
	}

	rp := &broadcast.Report{
		M0: make([]byte, 1024),
		M1: make([]byte, 1024),
	}
	rand.Read(rp.M0)
	rand.Read(rp.M1)

	sList := []int{2, 3, 6, 7}
	leader := new(broadcast.PrivateKey)
	err = leader.Deserialize(priBytesList[2-1])
	if err != nil {
		t.Fatal(err)
	}

	encryptedRp, err := leader.Pub.EncryptReport(rp, sList, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var recoveredRp *broadcast.Report
	for _, index := range sList {
		pri := new(broadcast.PrivateKey)
		err = pri.Deserialize(priBytesList[index-1])
		if err != nil {
			t.Fatal(err)
		}

		recoveredRp, err = pri.DecryptReport(encryptedRp, sList, true)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(rp.M0, recoveredRp.M0) {
			t.Fatal("m0 not equal")
		}
		if !bytes.Equal(rp.M1, recoveredRp.M1) {
			t.Fatal("m1 not equal")
		}
	}
	supervisor := new(broadcast.PrivateKey)
	err = supervisor.Deserialize(priBytesList[10-1])
	if err != nil {
		t.Fatal(err)
	}
	recoveredRp, err = supervisor.SuperviseReport(encryptedRp)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rp.M0, recoveredRp.M0) {
		t.Fatal("supervisor m0 not equal")
	}
	if !bytes.Equal(rp.M1, recoveredRp.M1) {
		t.Fatal("supervisor m1 not equal")
	}
}

func TestCCA2(t *testing.T) {
	plain := make([]byte, 1024)
	key := make([]byte, 32)
	for i := 0; i < 32; i++ {
		key[i] = byte(i)
	}
	nonce := make([]byte, 12)
	for i := 0; i < 12; i++ {
		nonce[i] = byte(i * 2)
	}

	cipher, err := broadcast.CCA2Enc256(plain, key, nonce)
	if err != nil {
		panic(err)
	}

	plain2, err := broadcast.CCA2Dec256(cipher, key)
	if err != nil {
		panic(err)
	}
	if !bytes.Equal(plain, plain2) {
		t.Fatal("not equal")
	}
}

func BenchmarkSetup(b *testing.B) {
	n := 30
	params := broadcast.InitParams()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		broadcast.Setup(params, n)
	}
	b.StopTimer()
}

func BenchmarkReportEncryption(b *testing.B) {
	n := 30
	report := &broadcast.Report{
		M0: make([]byte, 1024),
		M1: make([]byte, 1024),
	}
	rand.Read(report.M0)
	rand.Read(report.M1)

	params := broadcast.InitParams()
	priList, _, err := broadcast.Setup(params, n)
	if err != nil {
		b.Fatal(err)
	}
	sList := make([]int, n-1)
	for i := 0; i < n-1; i++ {
		sList[i] = i + 1
	}
	leader := priList[sList[0]-1]

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		leader.Pub.EncryptReport(report, sList, rand.Reader)
	}
	b.StopTimer()
}

func BenchmarkReportDecryption(b *testing.B) {
	n := 30
	report := &broadcast.Report{
		M0: make([]byte, 1024),
		M1: make([]byte, 1024),
	}
	rand.Read(report.M0)
	rand.Read(report.M1)

	params := broadcast.InitParams()
	priList, _, err := broadcast.Setup(params, n)
	if err != nil {
		b.Fatal(err)
	}
	sList := make([]int, n-1)
	for i := 0; i < n-1; i++ {
		sList[i] = i + 1
	}
	leader := priList[sList[0]-1]
	ep, err := leader.Pub.EncryptReport(report, sList, rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	pri := priList[3-1]

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err = pri.DecryptReport(ep, sList, true)
		if err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
}

func BenchmarkReportQuery(b *testing.B) {
	n := 30
	report := &broadcast.Report{
		M0: make([]byte, 1024),
		M1: make([]byte, 1024),
	}
	rand.Read(report.M0)
	rand.Read(report.M1)

	params := broadcast.InitParams()
	priList, _, err := broadcast.Setup(params, n)
	if err != nil {
		b.Fatal(err)
	}
	sList := make([]int, n-1)
	for i := 0; i < n-1; i++ {
		sList[i] = i + 1
	}
	leader := priList[sList[0]-1]
	ep, err := leader.Pub.EncryptReport(report, sList, rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	pri := priList[3-1]

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err = pri.DecryptReport(ep, sList, false)
		if err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
}

func BenchmarkReportSupervising(b *testing.B) {
	n := 30
	report := &broadcast.Report{
		M0: make([]byte, 1024),
		M1: make([]byte, 1024),
	}
	rand.Read(report.M0)
	rand.Read(report.M1)

	params := broadcast.InitParams()
	priList, _, err := broadcast.Setup(params, n)
	if err != nil {
		b.Fatal(err)
	}
	sList := make([]int, n-1)
	for i := 0; i < n-1; i++ {
		sList[i] = i + 1
	}
	leader := priList[sList[0]-1]
	ep, err := leader.Pub.EncryptReport(report, sList, rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	supervisor := priList[n-1]

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err = supervisor.SuperviseReport(ep)
		if err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
}
