package main

import (
	"bufio"
	"crypto/md5"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"hash"
	"os"
	"strings"
)

func hashString(algo, s string) string {
	var h hash.Hash
	switch strings.ToLower(algo) {
	case "md5":
		h = md5.New()
	case "sha256":
		h = sha256.New()
	case "sha512":
		h = sha512.New()
	default:
		return ""
	}
	h.Write([]byte(s))
	return hex.EncodeToString(h.Sum(nil))
}

func main() {
	in := bufio.NewReader(os.Stdin)
	fmt.Println("=== Хэширование (Лаба 10) ===")
	fmt.Println("1. Вычислить хэш")
	fmt.Println("2. Проверить целостность")
	fmt.Print("Выбор: ")
	choice, _ := in.ReadString('\n')
	choice = strings.TrimSpace(choice)

	if choice == "1" {
		fmt.Print("Строка: ")
		s := readInputLine(in)
		fmt.Print("Алгоритм (md5/sha256/sha512): ")
		algo, _ := in.ReadString('\n')
		algo = strings.TrimSpace(algo)
		result := hashString(algo, s)
		if result == "" {
			fmt.Println("Неизвестный алгоритм")
			return
		}
		fmt.Println("Хэш:", result)
	} else if choice == "2" {
		fmt.Print("Строка: ")
		s := readInputLine(in)
		fmt.Print("Ожидаемый хэш: ")
		expected := strings.TrimSpace(readInputLine(in))
		fmt.Print("Алгоритм (md5/sha256/sha512): ")
		algo, _ := in.ReadString('\n')
		algo = strings.TrimSpace(algo)
		actual := hashString(algo, s)
		if actual == "" {
			fmt.Println("Неизвестный алгоритм")
			return
		}
		if actual == expected {
			fmt.Println("✅ Целостность подтверждена")
		} else {
			fmt.Println("❌ Хэши не совпадают")
			fmt.Println("Фактический хэш:", actual)
		}
	} else {
		fmt.Println("Неизвестный пункт меню")
	}
}

// readInputLine удаляет только перевод строки, сохраняя пробелы в исходных данных.
func readInputLine(in *bufio.Reader) string {
	value, _ := in.ReadString('\n')
	return strings.TrimSuffix(strings.TrimSuffix(value, "\n"), "\r")
}
