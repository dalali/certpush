package main

import (
	"runtime/debug"
	"testing"
)

func TestVersionString(t *testing.T) {
	commit := []debug.BuildSetting{{Key: "vcs.revision", Value: "0123abc"}}
	for _, c := range []struct {
		name string
		info debug.BuildInfo
		ok   bool
		want string
	}{
		{"go install of a version", debug.BuildInfo{Main: debug.Module{Version: "v0.1.0"}}, true, "v0.1.0"},
		{"built in a checkout", debug.BuildInfo{Main: debug.Module{Version: "(devel)"}, Settings: commit}, true, "dev (commit 0123abc)"},
		{"nothing recorded", debug.BuildInfo{}, true, "dev"},
		{"no build information", debug.BuildInfo{}, false, "dev"},
	} {
		if got := versionString(&c.info, c.ok); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	version = "v9.9.9"
	defer func() { version = "dev" }()
	if got := versionString(&debug.BuildInfo{Main: debug.Module{Version: "v0.1.0"}}, true); got != "v9.9.9" {
		t.Errorf("a release build's own version: %q", got)
	}
}
