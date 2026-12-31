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
// PR-02 wires the --config flag and configuration loading (flag > environment
// > file > default; failures are CO_CFG101 INVALID_CONFIG). The subcommand
// bodies themselves still report that they are not implemented and exit
// non-zero until PR-03.
package main

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/SuzumeMCP/server/internal/config"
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
  suzumemcp [flags] <command>

Commands:
  serve     Start the SuzumeMCP server (HTTP entry points and Console socket)
  migrate   Apply pending database migrations
  init      Generate the master key and initial server keys (explicit one-time setup)
  version   Print version information
  doctor    Check configuration, data directory, keys and permissions

Flags:
  --config PATH            Path to config.toml (default /etc/suzumemcp/config.toml; env SUZUMEMCP_CONFIG)
  --public-url URL         Override public_url (https://host, no trailing slash)
  --data-dir DIR           Override data_dir
  --master-key-path PATH   Override master_key_path
  --experimental-enabled   Turn on the experimental.enabled master switch (use =false to turn off)
  -h, --help               Show this help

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

type cliArgs struct {
	help         bool
	configPath   string
	overrides    map[string]string
	unknownFlags []string
	positional   []string
}

// parseArgs extracts the global flags. Recognized flags may appear before or
// after the subcommand. Tokens that are not flags become positional arguments.
func parseArgs(args []string) (*cliArgs, error) {
	out := &cliArgs{overrides: map[string]string{}}
	valueFlags := map[string]string{
		"config":          "configPath",
		"public-url":      "public_url",
		"data-dir":        "data_dir",
		"master-key-path": "master_key_path",
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			out.positional = append(out.positional, args[i+1:]...)
			break
		}
		if a == "-h" || a == "--help" {
			out.help = true
			continue
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			out.positional = append(out.positional, a)
			continue
		}
		name := strings.TrimLeft(a, "-")
		value := ""
		hasValue := false
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			value, hasValue = name[eq+1:], true
			name = name[:eq]
		}
		if name == "help" {
			out.help = true
			continue
		}
		if name == "experimental-enabled" {
			if hasValue {
				out.overrides["experimental.enabled"] = value
			} else {
				out.overrides["experimental.enabled"] = "true"
			}
			continue
		}
		if target, ok := valueFlags[name]; ok {
			if !hasValue {
				if i+1 >= len(args) {
					return nil, fmt.Errorf("flag --%s requires a value", name)
				}
				i++
				value = args[i]
			}
			if target == "configPath" {
				out.configPath = value
			} else {
				out.overrides[target] = value
			}
			continue
		}
		out.unknownFlags = append(out.unknownFlags, a)
	}
	return out, nil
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
	parsed, err := parseArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "suzumemcp: %v\n\n", err)
		fmt.Fprint(stderr, usage)
		return 2
	}
	if parsed.help {
		fmt.Fprint(stdout, usage)
		return 0
	}
	if len(parsed.positional) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmd := parsed.positional[0]
	switch cmd {
	case "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "version":
		fmt.Fprintln(stdout, versionLine())
		return 0
	}
	if pr, ok := knownSubcommands[cmd]; ok {
		if len(parsed.unknownFlags) > 0 {
			fmt.Fprintf(stderr, "suzumemcp: unknown flag %q\n\n", parsed.unknownFlags[0])
			fmt.Fprint(stderr, usage)
			return 2
		}
		// Validate configuration before doing anything else. On failure the
		// typed CO_CFG101 message is printed (it never carries configured
		// values) and the process exits non-zero.
		if _, err := config.Load(config.Options{
			ConfigPath: parsed.configPath,
			Flags:      parsed.overrides,
			LookupEnv:  os.LookupEnv,
		}); err != nil {
			fmt.Fprintf(stderr, "suzumemcp: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "suzumemcp: %s is not implemented yet (PR-01 skeleton; planned in %s)\n", cmd, pr)
		return 1
	}
	fmt.Fprintf(stderr, "suzumemcp: unknown command %q\n\n", cmd)
	fmt.Fprint(stderr, usage)
	return 2
}
