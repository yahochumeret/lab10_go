package main

import (
	"bufio"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
)

func generateKeys() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
}

func savePrivateKey(key *rsa.PrivateKey, filename string) error {
	data := x509.MarshalPKCS1PrivateKey(key)
	block := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: data}
	return os.WriteFile(filename, pem.EncodeToMemory(block), 0600)
}

func savePublicKey(pub *rsa.PublicKey, filename string) error {
	data, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	block := &pem.Block{Type: "PUBLIC KEY", Bytes: data}
	return os.WriteFile(filename, pem.EncodeToMemory(block), 0644)
}

func loadPrivateKey(filename string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("не удалось декодировать PEM")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

func loadPublicKey(filename string) (*rsa.PublicKey, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("не удалось декодировать PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	return pub.(*rsa.PublicKey), nil
}

func sign(msg []byte, priv *rsa.PrivateKey) ([]byte, error) {
	h := sha256.Sum256(msg)
	return rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])
}

func verify(msg, sig []byte, pub *rsa.PublicKey) error {
	h := sha256.Sum256(msg)
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig)
}

func main() {
	in := bufio.NewReader(os.Stdin)
	fmt.Println("=== RSA подпись (Лаба 10) ===")
	fmt.Print("Сообщение для подписи: ")
	msg, _ := in.ReadString('\n')
	msg = strings.TrimSpace(msg)

	fmt.Println("\n[Сторона А] Генерация ключей...")
	priv, err := generateKeys()
	if err != nil {
		panic(err)
	}
	if err := savePrivateKey(priv, "private.pem"); err != nil {
		panic(err)
	}
	if err := savePublicKey(&priv.PublicKey, "public.pem"); err != nil {
		panic(err)
	}
	fmt.Println("Ключи сохранены: private.pem / public.pem")

	fmt.Println("[Сторона А] Подписание сообщения...")
	sig, err := sign([]byte(msg), priv)
	if err != nil {
		panic(err)
	}
	fmt.Printf("Подпись (первые 32 байта hex): %x\n", sig[:32])

	fmt.Println("\n[Сторона Б] Загрузка открытого ключа и проверка подписи...")
	pub, err := loadPublicKey("public.pem")
	if err != nil {
		panic(err)
	}
	if err := verify([]byte(msg), sig, pub); err != nil {
		fmt.Println("❌ Подпись НЕВЕРНА:", err)
	} else {
		fmt.Println("✅ Подпись верна")
	}

	fmt.Println("\n[Проверка подделки] Меняем сообщение на 'hacked'...")
	if err := verify([]byte("hacked"), sig, pub); err != nil {
		fmt.Println("✅ Подпись для изменённого сообщения отвергнута (ожидаемо)")
	} else {
		fmt.Println("❌ Подпись принята для чужого сообщения — ошибка!")
	}
}
