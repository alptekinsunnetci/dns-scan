package app

import "runtime/debug"

// Version is set at build time with -ldflags "-X .../internal/app.Version=...".
var Version = "2.0.0-dev"

// Commit returns the VCS revision embedded by the Go toolchain.
func Commit() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" {
				return s.Value[:min(12, len(s.Value))]
			}
		}
	}
	return ""
}
