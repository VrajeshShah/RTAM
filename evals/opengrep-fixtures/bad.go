package fixtures

import (
	"database/sql"
	"html/template"
	"net/http"
)

var BadClient = http.Client{Transport: http.DefaultTransport}

func BadServer(db *sql.DB, id, raw string) {
	_ = http.ListenAndServe(":8080", nil)
	_ = template.HTML(raw)
	_, _ = db.Query("SELECT id FROM users WHERE id = " + id)
}
