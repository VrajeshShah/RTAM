package math

import "testing"

func TestSub(t *testing.T) {
	if Sub(5, 2) != 3 {
		t.Fatal("unexpected")
	}
}
