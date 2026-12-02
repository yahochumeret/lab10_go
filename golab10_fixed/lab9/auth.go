package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var jwtSecret = []byte("lab10-secret-key-change-me")

type AuthManager struct {
	db *sql.DB
}

func newAuthManager(db *sql.DB) *AuthManager {
	return &AuthManager{db: db}
}

type credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type customClaims struct {
	Username string `json:"username"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

type ctxKey string

const (
	ctxKeyUsername ctxKey = "username"
	ctxKeyRole     ctxKey = "role"
)

func (a *AuthManager) register(w http.ResponseWriter, r *http.Request) {
	var c credentials
	if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
		sendError(w, http.StatusBadRequest, "некорректный JSON")
		return
	}
	c.Username = strings.TrimSpace(c.Username)
	if c.Username == "" || c.Password == "" {
		sendError(w, http.StatusBadRequest, "логин и пароль не могут быть пустыми")
		return
	}

	_, err := a.db.Exec(
		`INSERT INTO auth_users(username, password, role) VALUES(?, ?, 'user')`,
		c.Username, c.Password,
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") || strings.Contains(err.Error(), "constraint") {
			sendError(w, http.StatusConflict, "пользователь уже существует")
			return
		}
		sendError(w, http.StatusInternalServerError, "ошибка базы данных")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]string{
		"message": "Пользователь зарегистрирован",
	})
}

func (a *AuthManager) login(w http.ResponseWriter, r *http.Request) {
	var c credentials
	if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
		sendError(w, http.StatusBadRequest, "некорректный JSON")
		return
	}
	c.Username = strings.TrimSpace(c.Username)

	var stored, role string
	err := a.db.QueryRow(`SELECT password, role FROM auth_users WHERE username = ?`, c.Username).Scan(&stored, &role)
	if err == sql.ErrNoRows || stored != c.Password {
		sendError(w, http.StatusUnauthorized, "неверный логин или пароль")
		return
	}
	if err != nil {
		sendError(w, http.StatusInternalServerError, "ошибка базы данных")
		return
	}

	claims := customClaims{
		Username: c.Username,
		Role:     role,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    "lab10-rest-api",
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	tokenString, err := token.SignedString(jwtSecret)
	if err != nil {
		sendError(w, http.StatusInternalServerError, "ошибка генерации токена")
		return
	}

	// JWT-cookie создаёт браузерную сессию; CSRF-токен выдаётся отдельно.
	csrfBytes := make([]byte, 32)
	if _, err := rand.Read(csrfBytes); err != nil {
		sendError(w, http.StatusInternalServerError, "ошибка создания CSRF-токена")
		return
	}
	csrfToken := base64.RawURLEncoding.EncodeToString(csrfBytes)
	http.SetCookie(w, &http.Cookie{
		Name: "session", Value: tokenString, Path: "/", HttpOnly: true,
		Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: 24 * 60 * 60,
	})
	http.SetCookie(w, &http.Cookie{
		Name: "csrf_token", Value: csrfToken, Path: "/", HttpOnly: false,
		Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: 24 * 60 * 60,
	})

	writeJSON(w, http.StatusOK, map[string]string{
		"token":   tokenString,
		"message": "Авторизация успешна",
		"role":    role,
	})
}

func (a *AuthManager) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" || r.URL.Path == "/register" {
			next.ServeHTTP(w, r)
			return
		}

		header := r.Header.Get("Authorization")
		tokenString := ""
		if strings.HasPrefix(header, "Bearer ") {
			tokenString = strings.TrimPrefix(header, "Bearer ")
		} else if cookie, err := r.Cookie("session"); err == nil {
			// Для браузерной сессии JWT передаётся в HttpOnly-cookie.
			tokenString = cookie.Value
		}
		if tokenString == "" {
			sendError(w, http.StatusUnauthorized, "требуется токен")
			return
		}

		token, err := jwt.ParseWithClaims(tokenString, &customClaims{}, func(t *jwt.Token) (interface{}, error) {
			if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, jwt.ErrSignatureInvalid
			}
			return jwtSecret, nil
		})
		if err != nil || !token.Valid {
			sendError(w, http.StatusUnauthorized, "недействительный токен")
			return
		}

		claims, ok := token.Claims.(*customClaims)
		if !ok {
			sendError(w, http.StatusUnauthorized, "некорректные claims")
			return
		}

		ctx := context.WithValue(r.Context(), ctxKeyUsername, claims.Username)
		ctx = context.WithValue(ctx, ctxKeyRole, claims.Role)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func csrfMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
			next.ServeHTTP(w, r)
			return
		}
		// CSRF-защита нужна для запросов, аутентифицированных cookie.
		if _, err := r.Cookie("session"); err == nil {
			csrfCookie, cookieErr := r.Cookie("csrf_token")
			csrfHeader := r.Header.Get("X-CSRF-Token")
			if cookieErr != nil || csrfHeader == "" ||
				subtle.ConstantTimeCompare([]byte(csrfCookie.Value), []byte(csrfHeader)) != 1 {
				sendError(w, http.StatusForbidden, "CSRF-токен отсутствует или неверен")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// logout завершает браузерную сессию, удаляя аутентификационную и CSRF-cookie.
func (a *AuthManager) logout(w http.ResponseWriter, r *http.Request) {
	for _, name := range []string{"session", "csrf_token"} {
		http.SetCookie(w, &http.Cookie{
			Name: name, Value: "", Path: "/", MaxAge: -1,
			HttpOnly: name == "session", Secure: true, SameSite: http.SameSiteStrictMode,
		})
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "Сессия завершена"})
}
