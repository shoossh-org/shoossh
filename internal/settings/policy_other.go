//go:build !windows

package settings

// PolicyFile holds the organisation's locked values outside Windows, in
// the same form as the user's settings file. There's no installer layer.
var PolicyFile = "/etc/shoossh/client.json"

func policySettings() (Settings, error)  { return readFile(PolicyFile) }
func installSettings() (Settings, error) { return Settings{}, nil }
