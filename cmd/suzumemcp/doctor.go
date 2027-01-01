package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/SuzumeMCP/server/internal/config"
	"github.com/SuzumeMCP/server/internal/consoleipc"
	"github.com/SuzumeMCP/server/internal/store"
)

// runDoctor checks the configuration, data directory, master key, database and
// the local Console socket permissions/owner (PR-09: socket mode 0600, socket
// directory mode 0750, owner = service OS user). Every problem is printed to
// stderr as "suzumemcp: doctor: <check>: <detail>" and makes the command exit
// 1; passing checks print "ok: <check>: ..." lines to stdout.
//
// A missing console socket is reported as "not present" and is not an error
// (serve may not be running); a present socket with a wrong mode, wrong owner,
// symbolic link or wrong file type is an error.
func runDoctor(cfg *config.Config, stdout, stderr io.Writer) int {
	issues := 0
	ok := func(check, detail string) { fmt.Fprintf(stdout, "ok: %s: %s\n", check, detail) }
	bad := func(check, detail string) {
		issues++
		fmt.Fprintf(stderr, "suzumemcp: doctor: %s: %s\n", check, detail)
	}

	// data_dir
	if info, err := os.Stat(cfg.DataDir); err != nil {
		bad("data_dir", "directory is missing or cannot be read")
	} else if !info.IsDir() {
		bad("data_dir", "path is not a directory")
	} else {
		ok("data_dir", cfg.DataDir)
	}

	// master key (0600 regular file)
	if info, err := os.Stat(cfg.MasterKeyPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			bad("master_key", "file not found; run \"suzumemcp init\"")
		} else {
			bad("master_key", "file cannot be inspected")
		}
	} else if !info.Mode().IsRegular() {
		bad("master_key", "path is not a regular file")
	} else if perm := info.Mode().Perm(); perm != 0o600 {
		bad("master_key", fmt.Sprintf("mode is %04o, want 0600", uint32(perm)))
	} else {
		ok("master_key", "mode 0600")
	}

	// database
	dbPath := filepath.Join(cfg.DataDir, store.DBFileName)
	if info, err := os.Stat(dbPath); err != nil {
		bad("database", "database file not found; run \"suzumemcp migrate\"")
	} else if !info.Mode().IsRegular() {
		bad("database", "database path is not a regular file")
	} else {
		ok("database", dbPath)
	}

	// console socket: mode 0600, socket directory mode 0750, owner = EUID
	sock := cfg.Console.SocketPath
	if sock == "" {
		sock = consoleipc.DefaultSocketPath
	}
	insp := consoleipc.InspectSocket(sock)
	switch {
	case len(insp.Issues) > 0:
		for _, issue := range insp.Issues {
			bad("console_socket", issue)
		}
	case !insp.Present:
		fmt.Fprintf(stdout, "console_socket: not present (%s)\n", sock)
	default:
		ok("console_socket", fmt.Sprintf("mode %04o, owner uid %d, dir mode %04o, dir uid %d",
			uint32(insp.SocketMode), insp.OwnerUID, uint32(insp.DirMode), insp.DirUID))
	}

	if issues > 0 {
		return 1
	}
	return 0
}
