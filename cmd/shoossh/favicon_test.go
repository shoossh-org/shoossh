package main

import (
	"bytes"
	"html"
	"html/template"
	"strings"
	"testing"
)

func TestFavicon(t *testing.T) {
	uri := faviconURI()
	if !strings.HasPrefix(uri, "data:image/png;base64,iVBORw0KGgo") {
		t.Fatalf("not a PNG data URI: %.40s", uri)
	}
	var b bytes.Buffer
	if err := settingsTemplate.Execute(&b, settingsView{Favicon: template.URL(uri)}); err != nil {
		t.Fatal(err)
	}
	// As a browser reads it: html/template writes + as &#43;.
	if !strings.Contains(html.UnescapeString(b.String()), `<link rel="icon" href="`+uri+`">`) {
		t.Error("the Settings page has no icon, or html/template rewrote it")
	}
}
