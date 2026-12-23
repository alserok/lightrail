// Package version reports which build of Lightrail is running.
package version

import "runtime/debug"

// Version is the build version reported by the sidecar, the metrics
// build_info instrument, and the CLI.
//
// Release builds set it at link time:
//
//	go build -ldflags "-X github.com/alserok/lightrail/internal/version.Version=v1.2.3"
//
// Binaries installed with `go install ...@vX.Y.Z` are linked by the go
// command itself, which offers no ldflags, so init falls back to the module
// version the toolchain recorded in the build info. That makes an installed
// binary report the same version it was installed at.
var Version = "dev"

func init() {
	Version = resolve(Version, buildInfo())
}

// buildInfo returns the build info of the running binary, or nil when it is
// unavailable.
func buildInfo() *debug.BuildInfo {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return nil
	}
	return info
}

// resolve picks the version to report: an explicit stamp always wins, then
// the module version recorded by the go toolchain. Local builds report
// "(devel)", which says nothing useful, so they keep the default.
func resolve(stamp string, info *debug.BuildInfo) string {
	if stamp != "" && stamp != "dev" {
		return stamp
	}
	if info == nil {
		return "dev"
	}
	if v := info.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	return "dev"
}
