// Command suzumemcp is the single SuzumeMCP server binary.
//
// Subcommands (docs/suzumemcp-server-implementation-plan.md §1.4):
//
//	serve    start the HTTP server and the local Console socket
//	migrate  apply pending database migrations
//	init     explicitly generate the master key and initial server keys
//	version  print version information
//	doctor   check configuration, data directory, keys and permissions
//
// PR-01 provides the command skeleton only: version works, and the other
// subcommands report that they are not implemented yet and exit non-zero.
package main

import (
	"fmt"
	"io"
	"os"
	"runtime"
)

// Build metadata, injected with
//
//	go build -ldflags "-X main.version=<v> -X main.commit=<c>" ./cmd/suzumemcp
var (
	version = "dev"
	commit  = "none"
)

const appName = "SuzumeMCP"

// versionLine is the exact output of "suzumemcp version".
func versionLine() string {
	return fmt.Sprintf("name=%s version=%s commit=%s go=%s", appName, version, commit, runtime.Version())
}

const usage = `SuzumeMCP server

Usage:
  suzumemcp <command>

Commands:
  serve     Start the SuzumeMCP server (HTTP entry points and Console socket)
  migrate   Apply pending database migrations
  init      Generate the master key and initial server keys (explicit one-time setup)
  version   Print version information
  doctor    Check configuration, data directory, keys and permissions

Run "suzumemcp help" for this help.
`

// knownSubcommands is the closed set of subcommands in the §1.4 command skeleton.
// PR-01 wires only "version"; the rest land in later PRs.
var knownSubcommands = map[string]string{
	"serve":   "PR-03",
	"migrate": "PR-03",
	"init":    "PR-03",
	"doctor":  "PR-03+",
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the command line and returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmd := args[0]
	switch cmd {
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "version":
		fmt.Fprintln(stdout, versionLine())
		return 0
	}
	if pr, ok := knownSubcommands[cmd]; ok {
		fmt.Fprintf(stderr, "suzumemcp: %s is not implemented yet (PR-01 skeleton; planned in %s)\n", cmd, pr)
		return 1
	}
	fmt.Fprintf(stderr, "suzumemcp: unknown command %q\n\n", cmd)
	fmt.Fprint(stderr, usage)
	return 2
}
