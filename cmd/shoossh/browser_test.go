package main

import "testing"

func TestCheckWebURL(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:5000/settings/x", "https://login.microsoftonline.com/x/oauth2/v2.0/authorize?a=b"} {
		if err := checkWebURL(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "file:///C:/Windows/System32/calc.exe", `C:\Windows\notepad.exe`, "javascript:alert(1)", "http:opaque", "ms-settings:", "https://"} {
		if checkWebURL(bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
