package fixtures

import (
	"html/template"
	"net/http"
	"os/exec"
	"time"
)

var GoodClient = http.Client{Timeout: 5 * time.Second}

func GoodServer(arg string) {
	srv := &http.Server{Addr: ":8080", ReadHeaderTimeout: 5 * time.Second}
	_ = srv.ListenAndServe()
	_ = exec.Command("echo", arg)
	_ = template.HTML("<b>static</b>")
}
