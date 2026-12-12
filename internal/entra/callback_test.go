package entra

import (
	"strings"
	"testing"
)

func TestCallbackPageVersion(t *testing.T) {
	if n := strings.Count(defaultCallbackHTML, "<!--version-->"); n != 1 {
		t.Fatalf("callback.html has %d version placeholders, want 1", n)
	}

	page := withVersion(defaultCallbackHTML, "0.2.0")
	if !strings.Contains(page, `<div class="version">version 0.2.0</div>`) || strings.Contains(page, "<!--version-->") {
		t.Error("the version line isn't filled in")
	}

	// Development builds include the commit; anything odd is escaped.
	page = withVersion(defaultCallbackHTML, `development build (abc123 + local changes) <b>&`)
	if !strings.Contains(page, "version development build (abc123 + local changes) &lt;b&gt;&amp;</div>") {
		t.Error("the version isn't escaped")
	}

	page = withVersion(defaultCallbackHTML, "")
	if strings.Contains(page, `class="version"`) || strings.Contains(page, "<!--version-->") {
		t.Error("an empty version should leave no line")
	}
}
