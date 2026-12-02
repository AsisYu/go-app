//go:build !unix

package trust

// Non-Unix platforms do not expose portable directory fsync semantics. Manifest
// state persistence is already unavailable there because the cross-process lock
// implementation returns an unsupported-platform error before save is reached.
func syncManifestStateDir(string) error {
	return nil
}
