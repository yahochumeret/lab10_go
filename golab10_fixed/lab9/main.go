package main

import (
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"log"
	"net/http"
	"os"
	"time"

	_ "modernc.org/sqlite"
)

func main() {
	// Инициализация БД
	db, err := sql.Open("sqlite", "users.db")
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(10)
	if err := initDB(db); err != nil {
		log.Fatal(err)
	}

	server := newServer(db)

	// --- НАСТРОЙКА TLS ---
	// 1. Загружаем наш CA, чтобы проверять клиентов
	caCert, err := os.ReadFile("certs/ca.crt")
	if err != nil {
		log.Fatal("Ошибка чтения CA:", err)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caCert)

	// 2. Загружаем сертификат и ключ сервера
	cert, err := tls.LoadX509KeyPair("certs/server.crt", "certs/server.key")
	if err != nil {
		log.Fatal("Ошибка загрузки ключей сервера:", err)
	}

	// 3. Конфигурация mTLS
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert, // ТРЕБУЕМ сертификат клиента!
		ClientCAs:    caPool,
		MinVersion:   tls.VersionTLS12,
	}

	// 4. Создаем HTTP-сервер с TLS
	httpServer := &http.Server{
		Addr:              ":8443", // HTTPS обычно на 8443
		Handler:           server,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Println("TLS-сервер запущен: https://localhost:8443")
	// Запускаем с пустыми путями, так как сертификаты уже в tlsConfig
	log.Fatal(httpServer.ListenAndServeTLS("", ""))
}
