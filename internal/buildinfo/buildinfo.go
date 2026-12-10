// Package buildinfo holds build-time metadata and default configuration injected via -ldflags.
package buildinfo

// Build-time variables overridden via -ldflags during release builds.
var (
	// Version is the semantic version of the mopheus-support binary.
	Version = "dev"

	// Commit is the short Git commit SHA of the build.
	Commit = "unknown"

	// DefaultAllowClientKey is the optional built-in Mopheus official dev client
	// node public key ("nodekey:...") injected at release build time.
	DefaultAllowClientKey = ""
)
