package fixtures

import "net/http"

var BadClient = http.Client{Transport: http.DefaultTransport}
