package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	_ "modernc.org/sqlite"
)

func testServer(t *testing.T) *Server {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}

	db.SetMaxOpenConns(1)
	if err := initDB(db); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return newServer(db)
}

func loginToken(t *testing.T, s *Server, username, password string) string {
	t.Helper()
	body := `{"username":"` + username + `","password":"` + password + `"}`
	req := httptest.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("логин %s не удался: %d %s", username, rec.Code, rec.Body.String())
	}
	var res struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	return res.Token
}

func request(t *testing.T, s *Server, method, path, body, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func TestCreateAndGetUser(t *testing.T) {
	s := testServer(t)
	token := loginToken(t, s, "admin", "admin")

	created := request(t, s, http.MethodPost, "/users", `{"name":"Ivan","age":20}`, token)
	if created.Code != http.StatusCreated {
		t.Fatalf("ожидали 201, получили %d: %s", created.Code, created.Body.String())
	}

	var user User
	if err := json.Unmarshal(created.Body.Bytes(), &user); err != nil {
		t.Fatal(err)
	}
	got := request(t, s, http.MethodGet, "/users/"+itoa(user.ID), "", token)
	if got.Code != http.StatusOK {
		t.Fatalf("ожидали 200, получили %d", got.Code)
	}
}

func TestGetUsers(t *testing.T) {
	s := testServer(t)
	token := loginToken(t, s, "admin", "admin")
	request(t, s, http.MethodPost, "/users", `{"name":"Ivan","age":20}`, token)
	request(t, s, http.MethodPost, "/users", `{"name":"Anna","age":22}`, token)

	got := request(t, s, http.MethodGet, "/users?name=Ann&limit=1&offset=0", "", token)
	if got.Code != http.StatusOK {
		t.Fatalf("ожидали 200, получили %d", got.Code)
	}
	var users []User
	if err := json.Unmarshal(got.Body.Bytes(), &users); err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[0].Name != "Anna" {
		t.Fatalf("неверный результат фильтрации: %+v", users)
	}
}

func TestUpdateUser(t *testing.T) {
	s := testServer(t)
	token := loginToken(t, s, "admin", "admin")
	created := request(t, s, http.MethodPost, "/users", `{"name":"Ivan","age":20}`, token)
	var user User
	_ = json.Unmarshal(created.Body.Bytes(), &user)

	got := request(t, s, http.MethodPut, "/users/"+itoa(user.ID), `{"name":"Petr","age":25}`, token)
	if got.Code != http.StatusOK {
		t.Fatalf("ожидали 200, получили %d", got.Code)
	}
}

func TestDeleteUser(t *testing.T) {
	s := testServer(t)
	token := loginToken(t, s, "admin", "admin")
	created := request(t, s, http.MethodPost, "/users", `{"name":"Ivan","age":20}`, token)
	var user User
	_ = json.Unmarshal(created.Body.Bytes(), &user)

	got := request(t, s, http.MethodDelete, "/users/"+itoa(user.ID), "", token)
	if got.Code != http.StatusOK {
		t.Fatalf("ожидали 200, получили %d", got.Code)
	}
}

func TestValidationAndNotFound(t *testing.T) {
	s := testServer(t)
	token := loginToken(t, s, "admin", "admin")
	bad := request(t, s, http.MethodPost, "/users", `{"name":"","age":200}`, token)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("ожидали 400, получили %d", bad.Code)
	}
	missing := request(t, s, http.MethodGet, "/users/999", "", token)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("ожидали 404, получили %d", missing.Code)
	}
}

func TestNoToken(t *testing.T) {
	s := testServer(t)
	got := request(t, s, http.MethodGet, "/users", "", "")
	if got.Code != http.StatusUnauthorized {
		t.Fatalf("ожидали 401 без токена, получили %d", got.Code)
	}
}

func TestInvalidToken(t *testing.T) {
	s := testServer(t)
	got := request(t, s, http.MethodGet, "/users", "", "invalid.jwt.token")
	if got.Code != http.StatusUnauthorized {
		t.Fatalf("ожидали 401 с невалидным токеном, получили %d", got.Code)
	}
}

func TestRoleForbidden(t *testing.T) {
	s := testServer(t)

	reg := request(t, s, http.MethodPost, "/register", `{"username":"bob","password":"bob"}`, "")
	if reg.Code != http.StatusCreated {
		t.Fatalf("регистрация не удалась: %d %s", reg.Code, reg.Body.String())
	}
	userToken := loginToken(t, s, "bob", "bob")

	got := request(t, s, http.MethodPost, "/users", `{"name":"X","age":1}`, userToken)
	if got.Code != http.StatusForbidden {
		t.Fatalf("ожидали 403 для user, получили %d", got.Code)
	}

	ok := request(t, s, http.MethodGet, "/users", "", userToken)
	if ok.Code != http.StatusOK {
		t.Fatalf("ожидали 200 для GET, получили %d", ok.Code)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	result := ""
	for n > 0 {
		result = string(rune('0'+n%10)) + result
		n /= 10
	}
	return result
}

func TestCookieSessionAndCSRF(t *testing.T) {
	s := testServer(t)
	loginReq := httptest.NewRequest(http.MethodPost, "/login", bytes.NewBufferString(`{"username":"admin","password":"admin"}`))
	loginRec := httptest.NewRecorder()
	s.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("логин не удался: %d", loginRec.Code)
	}

	var sessionCookie, csrfCookie *http.Cookie
	for _, cookie := range loginRec.Result().Cookies() {
		switch cookie.Name {
		case "session":
			sessionCookie = cookie
		case "csrf_token":
			csrfCookie = cookie
		}
	}
	if sessionCookie == nil || csrfCookie == nil {
		t.Fatal("сервер не выдал session и csrf_token cookies")
	}

	withoutCSRF := httptest.NewRequest(http.MethodPost, "/users", bytes.NewBufferString(`{"name":"Blocked","age":20}`))
	withoutCSRF.AddCookie(sessionCookie)
	withoutCSRFRec := httptest.NewRecorder()
	s.ServeHTTP(withoutCSRFRec, withoutCSRF)
	if withoutCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("ожидали 403 без CSRF-токена, получили %d", withoutCSRFRec.Code)
	}

	withCSRF := httptest.NewRequest(http.MethodPost, "/users", bytes.NewBufferString(`{"name":"Allowed","age":20}`))
	withCSRF.AddCookie(sessionCookie)
	withCSRF.AddCookie(csrfCookie)
	withCSRF.Header.Set("X-CSRF-Token", csrfCookie.Value)
	withCSRF.Header.Set("Content-Type", "application/json")
	withCSRFRec := httptest.NewRecorder()
	s.ServeHTTP(withCSRFRec, withCSRF)
	if withCSRFRec.Code != http.StatusCreated {
		t.Fatalf("ожидали 201 с корректным CSRF-токеном, получили %d: %s", withCSRFRec.Code, withCSRFRec.Body.String())
	}
}
