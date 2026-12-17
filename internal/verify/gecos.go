package verify

import (
	"fmt"
	"strings"
	"unicode"

	"github.com/shoossh-org/shoossh/internal/authid"
)

// GECOSRule reads a grant from an account's GECOS field, for
// gecos_identities: the fifth, "other", comma-separated subfield holds
//
//	tid=<tenant-id> oid=<object-id> upn=<upn>
//
// in any order, among other words, which are ignored. This is how a
// directory that publishes Entra users as POSIX accounts, such as
// entra-ldap, says whose account it is. Like any grant it names the
// identity and the UPN, and the token's UPN must match.
//
// ok is false when the field names none of tid=, oid= and upn=: the
// account has no mapping. A mapping that is incomplete or malformed is an
// error, and grants nothing.
func GECOSRule(user, gecos string) (rule UserRule, ok bool, err error) {
	sub := strings.SplitN(gecos, ",", 5)
	if len(sub) < 5 {
		return UserRule{}, false, nil
	}
	values := map[string]string{}
	// Words end at spaces and at commas, should the other field hold more.
	words := strings.FieldsFunc(sub[4], func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	for _, word := range words {
		key, value, found := strings.Cut(word, "=")
		if !found || (key != "tid" && key != "oid" && key != "upn") {
			continue
		}
		if _, dup := values[key]; dup {
			return UserRule{}, true, fmt.Errorf("the GECOS of %s names %s= twice", user, key)
		}
		values[key] = value
	}
	if len(values) == 0 {
		return UserRule{}, false, nil
	}
	for _, key := range []string{"tid", "oid", "upn"} {
		if values[key] == "" {
			return UserRule{}, true, fmt.Errorf("the GECOS of %s has no %s=; a mapping needs tid=, oid= and upn=", user, key)
		}
	}
	id, err := authid.Parse(values["tid"] + ":" + values["oid"])
	if err != nil {
		return UserRule{}, true, fmt.Errorf("the GECOS of %s: tid= and oid= must be GUIDs", user)
	}
	if !authid.ValidUPN(values["upn"]) {
		return UserRule{}, true, fmt.Errorf("the GECOS of %s: %q is not a UPN, such as alice@example.com", user, values["upn"])
	}
	return UserRule{Identity: id, UPN: values["upn"], Source: "GECOS of " + user}, true, nil
}
