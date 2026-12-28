package gates

import (
	"slices"
	"testing"
)

func TestExtractChangedExportedSymbols(t *testing.T) {
	diff := `--- a/pkg/auth.go
+++ b/pkg/auth.go
-func VerifyTenantToken(raw string) error {
+func VerifyTenantToken(ctx context.Context, raw string) error {
-func init() {
-export function handleCheckout(orderId: string) {
`
	got := ExtractChangedExportedSymbols(diff)
	want := []string{"VerifyTenantToken", "handleCheckout"}
	if !slices.Equal(got, want) {
		t.Fatalf("ExtractChangedExportedSymbols = %v, want %v", got, want)
	}
}
