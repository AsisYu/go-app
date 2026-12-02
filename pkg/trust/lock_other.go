//go:build !unix

package trust

import (
	"errors"
	"os"
)

func acquireManifestStateLock(string) (*os.File, error) {
	return nil, errors.New("manifest state file locking is unsupported on this platform")
}

func unlockManifestState(f *os.File) {
	if f != nil {
		_ = f.Close()
	}
}
