package fixtures

import (
	"html/template"
	"net/http"
)

var BadClient = http.Client{Transport: http.DefaultTransport}

func BadServer(raw string) {
	_ = http.ListenAndServe(":8080", nil)
	_ = template.HTML(raw)
}
