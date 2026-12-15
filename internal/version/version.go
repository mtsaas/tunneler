// Package version reports which build is running, from the VCS information
// the Go toolchain stamps into binaries built inside a git checkout.
package version

import "runtime/debug"

// tag is the release, such as v0.1.0, set by the linker for release builds.
var tag string

// String returns the release, if this is a release build or was installed
// with "go install module@version", and the short commit the binary was
// built from, with "+dirty" if the tree had uncommitted
// changes. A build made outside a checkout (such as a Docker build that
// excludes .git) has no commit.
func String() string {
	if tag == "" {
		// "go install module@version" stamps no commit, but it records the
		// version it installed.
		if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
			return info.Main.Version
		}
	}
	switch rev := revision(); {
	case tag != "" && rev != "":
		return tag + " (" + rev + ")"
	case tag != "":
		return tag
	case rev != "":
		return rev
	}
	return "unknown"
}

const modulePath = "github.com/mtsaas/tunneler"

// Token returns a compact, whitespace-free version identifier suitable for a
// User-Agent product token (such as "v0.10.0", "ad4cab7", or "dev"). When
// github.com/mtsaas/tunneler is embedded as a library in another Go module, it
// reports the module's version from build info.
func Token() string {
	if tag != "" {
		return tag
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == modulePath {
				if dep.Replace != nil && dep.Replace.Version != "" && dep.Replace.Version != "(devel)" {
					return dep.Replace.Version
				}
				if dep.Version != "" && dep.Version != "(devel)" {
					return dep.Version
				}
			}
		}
		if info.Main.Path == modulePath && info.Main.Version != "" && info.Main.Version != "(devel)" {
			return info.Main.Version
		}
	}
	if rev := revision(); rev != "" {
		return rev
	}
	return "dev"
}

func revision() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	var rev, dirty string
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			if s.Value == "true" {
				dirty = "+dirty"
			}
		}
	}
	if rev == "" {
		return ""
	}
	return rev[:min(len(rev), 7)] + dirty
}
