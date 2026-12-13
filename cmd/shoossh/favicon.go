package main

import (
	"encoding/base64"
	"sync"

	"github.com/shoossh-org/shoossh/internal/tray"
)

// faviconURI is the icon of shoossh's pages in the browser: the tray's
// green icon, as a data: URI, so the pages load nothing from elsewhere.
var faviconURI = sync.OnceValue(func() string {
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(tray.PNG(tray.KindOK, 64))
})
