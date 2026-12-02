//go:build unix

package trust

import (
	"fmt"
	"os"
)

// syncManifestStateDir makes the atomic rename durable. Syncing the temporary
// file alone protects its contents, but the directory entry itself can still be
// lost in a crash until the parent directory is synced.
func syncManifestStateDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	return nil
}
