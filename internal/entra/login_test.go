package entra

import (
	"strings"
	"testing"
)

func TestWithFavicon(t *testing.T) {
	page := withFavicon(defaultCallbackHTML, "data:image/png;base64,AAAA")
	if !strings.Contains(page, `<link rel="icon" href="data:image/png;base64,AAAA">`) {
		t.Error("no icon link")
	}
	if page := withFavicon(defaultCallbackHTML, "https://example.com/x.png"); strings.Contains(page, "<link rel=\"icon\"") || strings.Contains(page, "<!--favicon-->") {
		t.Error("a non-data URI was used, or the placeholder left")
	}
}
