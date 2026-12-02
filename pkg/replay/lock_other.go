//go:build !unix

package replay

import (
	"os"
)

// Non-Unix platforms do not get a real advisory lock.  Rather than silently
// allowing concurrent writers we refuse to open a durable store.
func acquireLock(path string) (*os.File, error) {
	_ = path
	return nil, ErrLocked
}

func unlock(f *os.File) error {
	if f == nil {
		return nil
	}
	return f.Close()
}
