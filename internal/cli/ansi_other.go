//go:build !windows

package cli

import (
	"io"
	"os"
)

func enableANSI(io.Writer) bool { return os.Getenv("TERM") != "dumb" }
