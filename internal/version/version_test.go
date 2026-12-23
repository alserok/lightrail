package version

import (
	"runtime/debug"
	"testing"
)

func TestResolve(t *testing.T) {
	tests := []struct {
		name  string
		stamp string
		info  *debug.BuildInfo
		want  string
	}{
		{
			name:  "link-time stamp wins",
			stamp: "v1.2.3",
			info:  &debug.BuildInfo{Main: debug.Module{Version: "v9.9.9"}},
			want:  "v1.2.3",
		},
		{
			name:  "go install falls back to the module version",
			stamp: "dev",
			info:  &debug.BuildInfo{Main: debug.Module{Version: "v0.1.0"}},
			want:  "v0.1.0",
		},
		{
			name:  "untagged install reports the pseudo-version",
			stamp: "dev",
			info:  &debug.BuildInfo{Main: debug.Module{Version: "v0.0.0-20261223120000-abcdef123456"}},
			want:  "v0.0.0-20261223120000-abcdef123456",
		},
		{
			name:  "local build keeps the default",
			stamp: "dev",
			info:  &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}},
			want:  "dev",
		},
		{
			name:  "missing module version keeps the default",
			stamp: "dev",
			info:  &debug.BuildInfo{},
			want:  "dev",
		},
		{
			name:  "no build info keeps the default",
			stamp: "dev",
			info:  nil,
			want:  "dev",
		},
		{
			name:  "empty stamp behaves like the default",
			stamp: "",
			info:  &debug.BuildInfo{Main: debug.Module{Version: "v0.2.0"}},
			want:  "v0.2.0",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolve(tc.stamp, tc.info); got != tc.want {
				t.Fatalf("resolve(%q, %+v) = %q; want %q", tc.stamp, tc.info, got, tc.want)
			}
		})
	}
}

func TestVersionReportedByPackageVar(t *testing.T) {
	// The package var is what every caller reads, so it must never be empty.
	if Version == "" {
		t.Fatal("Version is empty")
	}
}
