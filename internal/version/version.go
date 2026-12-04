package version

import (
	"fmt"
	"strconv"
)

var (
	// Version is the base version derived from the nearest git tag.
	Version = "dev"
	// Commit is the short git commit hash.
	Commit = ""
	// CommitCount is the number of commits since Version.
	CommitCount = ""
	// Devel reports whether this is a development build.
	Devel = "false"
)

// String returns the full version string.
func String() string {
	return format(Version, CommitCount, Commit, Devel == "true")
}

func format(version, commitCount, commit string, devel bool) string {
	s := version
	if n, err := strconv.Atoi(commitCount); err == nil && n > 0 {
		s += fmt.Sprintf("-%d", n)
	}
	if commit != "" {
		s += fmt.Sprintf(" (%s)", commit)
	}
	if devel {
		s += " (devel)"
	}
	return s
}
