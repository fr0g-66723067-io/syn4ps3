//go:build !linux

package sysmeta

// ResolveProcessLineage is not supported on non-Linux platforms.
func ResolveProcessLineage(pid uint32, maxDepth int) []ProcessAncestor {
	return nil
}
