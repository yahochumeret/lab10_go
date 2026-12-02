package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strings"
)

func encrypt(plaintext, passphrase string) (string, error) {
	key := sha256.Sum256([]byte(passphrase))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func decrypt(encoded, passphrase string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	key := sha256.Sum256([]byte(passphrase))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return "", fmt.Errorf("данные слишком короткие")
	}
	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func main() {
	in := bufio.NewReader(os.Stdin)
	fmt.Println("=== AES-256-GCM (Лаба 10) ===")
	fmt.Print("Строка: ")
	text, _ := in.ReadString('\n')
	text = strings.TrimSpace(text)
	fmt.Print("Секретный ключ: ")
	key, _ := in.ReadString('\n')
	key = strings.TrimSpace(key)
	if key == "" {
		fmt.Println("Ключ не может быть пустым")
		return
	}

	enc, err := encrypt(text, key)
	if err != nil {
		fmt.Println("Ошибка шифрования:", err)
		return
	}
	fmt.Println("Зашифровано (base64):", enc)

	fmt.Print("Расшифровать? (y/n): ")
	ans, _ := in.ReadString('\n')
	if strings.TrimSpace(strings.ToLower(ans)) == "y" {
		fmt.Print("Введите ключ для расшифровки: ")
		key2, _ := in.ReadString('\n')
		key2 = strings.TrimSpace(key2)
		dec, err := decrypt(enc, key2)
		if err != nil {
			fmt.Println("Ошибка расшифровки:", err)
		} else {
			fmt.Println("Расшифровано:", dec)
		}
	}
}
