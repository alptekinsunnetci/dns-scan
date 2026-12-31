// Command dns-scan is the command-line interface of DNS-SCAN.
package main

import (
	"os"

	"github.com/alptekinsunnetci/dns-scan/internal/cli"
)

func main() { os.Exit(cli.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }
