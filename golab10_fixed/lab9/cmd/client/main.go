package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type User struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	Age  int    `json:"age"`
}

type APIClient struct {
	baseURL    string
	token      string
	httpClient *http.Client
}

func newAPIClient(baseURL string) *APIClient {
	// Загружаем CA для проверки сервера
	caCert, err := os.ReadFile("certs/ca.crt")
	if err != nil {
		panic("Не найден certs/ca.crt. Запустите go run ./cmd/gencerts")
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caCert)

	// Загружаем клиентский сертификат для mTLS
	clientCert, err := tls.LoadX509KeyPair("certs/client.crt", "certs/client.key")
	if err != nil {
		panic("Не найден клиентский сертификат. Запустите go run ./cmd/gencerts")
	}

	// Настраиваем HTTP-клиент
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:      caPool,
			Certificates: []tls.Certificate{clientCert},
			ServerName:   "localhost",
		},
	}

	return &APIClient{
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{Timeout: 10 * time.Second, Transport: transport},
	}
}

func (c *APIClient) request(method, path string, body any) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, c.baseURL+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	fmt.Println("\n========== ИСХОДЯЩИЙ ЗАПРОС ==========")
	fmt.Printf("Метод: %s\nURL: %s\n", method, req.URL.String())
	if c.token == "" {
		fmt.Println("Токен: отсутствует (запрос авторизации/регистрации)")
	} else {
		fmt.Printf("Токен: %s\n", c.token)
	}
	fmt.Println("=====================================")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ошибка соединения с сервером: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var apiErr struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &apiErr)
		if apiErr.Error == "" {
			apiErr.Error = strings.TrimSpace(string(data))
		}
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, apiErr.Error)
	}
	return data, nil
}

func (c *APIClient) login(in *bufio.Reader) error {
	fmt.Print("Логин: ")
	username := readLine(in)
	fmt.Print("Пароль: ")
	password := readLine(in)
	data, err := c.request(http.MethodPost, "/login", map[string]string{"username": username, "password": password})
	if err != nil {
		return err
	}
	var result struct {
		Token   string `json:"token"`
		Message string `json:"message"`
		Role    string `json:"role"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return err
	}
	c.token = result.Token
	fmt.Println(result.Message)
	fmt.Printf("Получен токен сессии: %s\n", c.token)
	if result.Role != "" {
		fmt.Printf("Роль: %s\n", result.Role)
	}
	return nil
}

func (c *APIClient) register(in *bufio.Reader) error {
	fmt.Print("Логин: ")
	username := readLine(in)
	fmt.Print("Пароль: ")
	password := readLine(in)
	fmt.Print("Повторите пароль: ")
	password2 := readLine(in)
	if password != password2 {
		return fmt.Errorf("пароли не совпадают")
	}
	if username == "" || password == "" {
		return fmt.Errorf("логин и пароль не могут быть пустыми")
	}

	c.token = ""
	data, err := c.request(http.MethodPost, "/register", map[string]string{
		"username": username,
		"password": password,
	})
	if err != nil {
		return err
	}

	var result struct {
		Token   string `json:"token"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return err
	}

	fmt.Println(result.Message)
	if result.Token != "" {
		c.token = result.Token
		fmt.Printf("Получен токен сессии: %s\n", c.token)
	} else {
		fmt.Println("Регистрация успешна. Выполните вход через пункт меню «Войти».")
	}
	return nil
}

func (c *APIClient) listUsers(in *bufio.Reader) error {
	fmt.Print("Фильтр по имени (Enter — без фильтра): ")
	name := readLine(in)
	fmt.Print("Фильтр по возрасту (Enter — без фильтра): ")
	age := readLine(in)
	q := url.Values{}
	q.Set("limit", "100")
	if name != "" {
		q.Set("name", name)
	}
	if age != "" {
		q.Set("age", age)
	}
	data, err := c.request(http.MethodGet, "/users?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	var users []User
	if err := json.Unmarshal(data, &users); err != nil {
		return err
	}
	if len(users) == 0 {
		fmt.Println("Пользователи не найдены.")
		return nil
	}
	fmt.Println("\nСписок пользователей:")
	for _, u := range users {
		fmt.Printf("ID: %-5d Имя: %-24s Возраст: %d\n", u.ID, u.Name, u.Age)
	}
	return nil
}

func (c *APIClient) getUser(in *bufio.Reader) error {
	id, ok := readID(in)
	if !ok {
		return nil
	}
	data, err := c.request(http.MethodGet, fmt.Sprintf("/users/%d", id), nil)
	if err != nil {
		return err
	}
	var u User
	if err := json.Unmarshal(data, &u); err != nil {
		return err
	}
	printUser(u)
	return nil
}

func (c *APIClient) createUser(in *bufio.Reader) error {
	u := promptUser(in)
	data, err := c.request(http.MethodPost, "/users", u)
	if err != nil {
		return err
	}
	var created User
	if err := json.Unmarshal(data, &created); err != nil {
		return err
	}
	fmt.Println("Пользователь добавлен:")
	printUser(created)
	return nil
}

func (c *APIClient) updateUser(in *bufio.Reader) error {
	id, ok := readID(in)
	if !ok {
		return nil
	}
	u := promptUser(in)
	data, err := c.request(http.MethodPut, fmt.Sprintf("/users/%d", id), u)
	if err != nil {
		return err
	}
	var updated User
	if err := json.Unmarshal(data, &updated); err != nil {
		return err
	}
	fmt.Println("Данные обновлены:")
	printUser(updated)
	return nil
}

func (c *APIClient) deleteUser(in *bufio.Reader) error {
	id, ok := readID(in)
	if !ok {
		return nil
	}
	data, err := c.request(http.MethodDelete, fmt.Sprintf("/users/%d", id), nil)
	if err != nil {
		return err
	}
	fmt.Println("Ответ сервера:", strings.TrimSpace(string(data)))
	return nil
}

func promptUser(in *bufio.Reader) map[string]any {
	fmt.Print("Имя: ")
	name := readLine(in)
	fmt.Print("Возраст: ")
	ageText := readLine(in)
	age, err := strconv.Atoi(ageText)
	if err != nil {
		age = -1
	}
	return map[string]any{"name": name, "age": age}
}

func readID(in *bufio.Reader) (int, bool) {
	fmt.Print("ID пользователя: ")
	id, err := strconv.Atoi(readLine(in))
	if err != nil || id < 1 {
		fmt.Println("Некорректный ID.")
		return 0, false
	}
	return id, true
}

func printUser(u User) { fmt.Printf("ID: %d | Имя: %s | Возраст: %d\n", u.ID, u.Name, u.Age) }
func readLine(in *bufio.Reader) string {
	value, _ := in.ReadString('\n')
	return strings.TrimSpace(value)
}
func (c *APIClient) testCSRF(in *bufio.Reader) error {
	fmt.Println("\n--- Тест 1: Отправка с кукой, но БЕЗ CSRF-токена (должен быть 403) ---")
	// Имитируем браузер: ставим session-cookie, но не передаём CSRF-токен.
	req, _ := http.NewRequest(http.MethodPost, c.baseURL+"/users", bytes.NewBufferString(`{"name":"Hacker","age":1}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.AddCookie(&http.Cookie{Name: "session", Value: "abc123"}) // <-- Кука есть

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	fmt.Printf("Статус ответа: %d\nОтвет: %s\n", resp.StatusCode, strings.TrimSpace(string(data)))

	fmt.Println("\n--- Тест 2: Отправка с кукой И С CSRF-заголовками (должен быть 201) ---")
	req2, _ := http.NewRequest(http.MethodPost, c.baseURL+"/users", bytes.NewBufferString(`{"name":"GoodUser","age":25}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Authorization", "Bearer "+c.token)
	csrfToken := "demo-csrf-token"
	req2.AddCookie(&http.Cookie{Name: "session", Value: "abc123"})
	req2.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrfToken})
	req2.Header.Set("X-CSRF-Token", csrfToken)

	resp2, err := c.httpClient.Do(req2)
	if err != nil {
		return err
	}
	defer resp2.Body.Close()
	data2, _ := io.ReadAll(resp2.Body)
	fmt.Printf("Статус ответа: %d\nОтвет: %s\n", resp2.StatusCode, strings.TrimSpace(string(data2)))

	return nil
}

func main() {
	in := bufio.NewReader(os.Stdin)
	baseURL := os.Getenv("API_URL")
	if baseURL == "" {
		baseURL = "https://localhost:8443" // было http://localhost:8080
	}
	client := newAPIClient(baseURL)
	fmt.Println("Клиент REST API лабораторной работы №10")
	fmt.Println("Учётные данные по умолчанию: admin / admin")

	for client.token == "" {
		fmt.Println("\n========== АВТОРИЗАЦИЯ ==========")
		fmt.Println("1. Войти")
		fmt.Println("2. Зарегистрироваться")
		fmt.Println("0. Выход")
		fmt.Print("Выберите действие: ")
		switch readLine(in) {
		case "1":
			if err := client.login(in); err != nil {
				fmt.Println("Ошибка авторизации:", err)
			}
		case "2":
			if err := client.register(in); err != nil {
				fmt.Println("Ошибка регистрации:", err)
			}
		case "0":
			fmt.Println("Завершение работы клиента.")
			return
		default:
			fmt.Println("Неизвестный пункт меню.")
		}
	}

	for {
		fmt.Println("\n========== МЕНЮ ==========")
		fmt.Println("1. Показать всех пользователей")
		fmt.Println("2. Найти пользователя по ID")
		fmt.Println("3. Добавить пользователя")
		fmt.Println("4. Обновить пользователя")
		fmt.Println("5. Удалить пользователя")
		fmt.Println("6. Повторная авторизация")
		fmt.Println("7. Зарегистрировать нового пользователя")
		fmt.Println("8. Тест CSRF-защиты (пункт 6 лабы)") // <-- НОВЫЙ ПУНКТ
		fmt.Println("0. Выход")

		fmt.Print("Выберите действие: ")
		switch readLine(in) {
		case "1":
			report(client.listUsers(in))
		case "2":
			report(client.getUser(in))
		case "3":
			report(client.createUser(in))
		case "4":
			report(client.updateUser(in))
		case "5":
			report(client.deleteUser(in))
		case "6":
			client.token = ""
			report(client.login(in))
		case "7":
			report(client.register(in))

		case "8": // <-- НОВЫЙ БЛОК
			report(client.testCSRF(in))

		case "0":
			fmt.Println("Завершение работы клиента.")
			return
		default:
			fmt.Println("Неизвестный пункт меню.")
		}
	}
}

func report(err error) {
	if err != nil {
		fmt.Println("ОШИБКА:", err)
	} else {
		fmt.Println("Операция выполнена успешно.")
	}
}
