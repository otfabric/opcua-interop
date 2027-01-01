// SPDX-License-Identifier: MIT

// Command opcua-interop is the awcullen adapter of opcua-interop: the client and
// the server of github.com/awcullen/opcua behind the container contract
// (docs/CONTAINER_CONTRACT.md). print-capabilities declares what it covers, and
// README.md says what is left out and why.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
)

const (
	adapterName = "awcullen"
	stackName   = "awcullen/opcua"
	// adapterVersion is the interop_version of versions.yaml (scripts/check-release.sh).
	adapterVersion = "0.29.1"
	// stackVersion is the module version of go.mod (scripts/check-versions.sh).
	stackVersion = "1.5.0"
	// contractVersion is the schemaVersion of every document.
	contractVersion = "1.2"
)

// Exit codes (docs/CONTAINER_CONTRACT.md §5).
const (
	exitOK       = 0
	exitInput    = 2
	exitConnect  = 3
	exitService  = 4
	exitFixture  = 5
	exitInternal = 6
	exitTimeout  = 7
)

func main() {
	log.SetOutput(os.Stderr)
	os.Exit(run(os.Args[1:], os.Stdout))
}

const usage = "usage: opcua-interop server|client|validate-fixture|print-capabilities|test"

func run(args []string, out io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usage)
		return exitInput
	}
	switch args[0] {
	case "server":
		return runServer(args[1:])
	case "client":
		return runClient(args[1:], out)
	case "print-capabilities":
		if err := writeJSON(out, capabilities()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return exitInternal
		}
		return exitOK
	case "validate-fixture":
		return validateFixture(args[1:])
	case "test":
		return selfTest(append(args[1:], "/fixtures")[0])
	}
	fmt.Fprintln(os.Stderr, "opcua-interop: unknown command", args[0])
	fmt.Fprintln(os.Stderr, usage)
	return exitInput
}

func validateFixture(args []string) int {
	if len(args) == 2 && args[0] == "--fixture" {
		args = args[1:]
	}
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: opcua-interop validate-fixture --fixture <path>")
		return exitInput
	}
	if _, err := loadFixture(args[0]); err != nil {
		fmt.Fprintln(os.Stderr, "fixture:", err)
		return exitFixture
	}
	fmt.Fprintln(os.Stderr, "fixture", args[0], "OK")
	return exitOK
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}
