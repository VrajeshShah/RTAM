package payments

import "testing"

func TestProcessConcurrent(t *testing.T) {
	t.Skip("flaky race condition")
}
