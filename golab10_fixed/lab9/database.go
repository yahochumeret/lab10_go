package main

import "database/sql"

func initDB(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS users (
			id   INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT    NOT NULL,
			age  INTEGER NOT NULL
		);

		CREATE TABLE IF NOT EXISTS auth_users (
			username TEXT PRIMARY KEY,
			password TEXT NOT NULL,
			role     TEXT NOT NULL DEFAULT 'user'
		);
	`)
	if err != nil {
		return err
	}

	_, err = db.Exec(`INSERT OR IGNORE INTO auth_users(username, password, role) VALUES('admin', 'admin', 'admin')`)
	if err != nil {
		return err
	}

	// миграция для старой БД без колонки role
	_, _ = db.Exec(`ALTER TABLE auth_users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'`)
	_, _ = db.Exec(`UPDATE auth_users SET role = 'admin' WHERE username = 'admin'`)
	return nil
}
