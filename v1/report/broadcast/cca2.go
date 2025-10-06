package broadcast

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

func CCA2Enc256(plaintext []byte, key []byte, nonce []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("key must be 256 bits (32 bytes)")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	ciphertext := gcm.Seal(nil, nonce, []byte(plaintext), nil)
	ciphertext = append(nonce, ciphertext...)
	return ciphertext, nil
}

func CCA2Dec256(cipherText []byte, key []byte) ([]byte, error) {
	// 确保密钥是256位的
	if len(key) != 32 {
		return nil, errors.New("key must be 256 bits (32 bytes)")
	}

	// 提取nonce和密文部分
	if len(cipherText) < 12 {
		return nil, errors.New("ciphertext too short")
	}
	nonce, cipherText := cipherText[:12], cipherText[12:]

	// 创建AES加密器
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	// 创建GCM实例
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	// 使用GCM进行解密
	plainText, err := gcm.Open(nil, nonce, cipherText, nil)
	if err != nil {
		return nil, err
	}

	return plainText, nil
}
