package fixtures

import (
	"database/sql"
	"html/template"
	"net/http"
	"os/exec"
	"time"
)

var GoodClient = http.Client{Timeout: 5 * time.Second}

func GoodServer(db *sql.DB, arg string) {
	srv := &http.Server{Addr: ":8080", ReadHeaderTimeout: 5 * time.Second}
	_ = srv.ListenAndServe()
	_ = exec.Command("echo", arg)
	_ = template.HTML("<b>static</b>")
	_, _ = db.Query("SELECT id FROM users WHERE id = $1", arg)
}
