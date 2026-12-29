package fixtures

import (
	"net/http"
	"time"
)

var GoodClient = http.Client{Timeout: 5 * time.Second}
