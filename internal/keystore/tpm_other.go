//go:build !windows

package keystore

import (
	"crypto"
	"fmt"
)

var errNotWindows = fmt.Errorf("%w: TPM keys are only supported on Windows", ErrNoTPM)

// TPM keys are created through Windows CNG; other platforms use a software
// key.

func openTPM(string) (crypto.Signer, error)   { return nil, errNotWindows }
func createTPM(string) (crypto.Signer, error) { return nil, errNotWindows }
func deleteTPM(string) error                  { return nil }
