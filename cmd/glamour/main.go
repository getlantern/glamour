// Command glamour inspects shaping specs.
//
//	glamour explain <spec.json | builtin:NAME>   properties and compiled ops
//	glamour check   [--max-level N] [--json] <spec.json | builtin:NAME>...
//	                                             compile; non-zero exit on error
//	glamour hash    <spec.json | builtin:NAME>   the bandit arm ID
//	glamour list                                 built-in specs
//	glamour vocab   [--level N]                  the rule grammar as a JSON Schema
//	glamour dns probe|select ...                 measure DNS strategies in-country
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/getlantern/glamour"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "dns":
		dnsCmd(args)
	case "list":
		for _, n := range glamour.BuiltinNames() {
			fmt.Println(n)
		}
	case "vocab":
		level := glamour.LevelMax
		lv, given := "", false
		switch {
		case len(args) == 2 && args[0] == "--level":
			lv, given = args[1], true
		case len(args) == 1 && strings.HasPrefix(args[0], "--level="):
			lv, given = strings.TrimPrefix(args[0], "--level="), true
		case len(args) != 0:
			usage()
		}
		if given {
			n, err := strconv.Atoi(lv)
			if err != nil {
				usage()
			}
			level = n
		}
		b, err := glamour.Vocab(level)
		if err != nil {
			fail(err)
		}
		fmt.Println(string(b))
	case "explain", "hash":
		if len(args) != 1 {
			usage()
		}
		p, err := load(args[0])
		if err != nil {
			fail(err)
		}
		if cmd == "hash" {
			fmt.Println(p.HashHex())
		} else {
			fmt.Print(p.Explain())
		}
	case "check":
		code := check(args, os.Stdout, os.Stderr)
		if code == 2 {
			usage()
		}
		os.Exit(code)
	default:
		usage()
	}
}

// checkResult is one spec's object in check --json.
type checkResult struct {
	Spec        string   `json:"spec"`
	OK          bool     `json:"ok"`
	Error       string   `json:"error,omitempty"`
	Class       string   `json:"class,omitempty"`
	Outer       string   `json:"outer,omitempty"`
	MaxOverhead int      `json:"max_overhead"`
	Level       int      `json:"level,omitempty"`
	Uses        []string `json:"uses"`
	Hash        string   `json:"hash,omitempty"`
	ContentHash string   `json:"content_hash,omitempty"`
	Notes       []string `json:"notes"`
	Warnings    []string `json:"warnings"`
}

// check compiles each spec and returns the exit code: 0 when every spec
// compiles at or below --max-level, 1 when any doesn't, and 2 for bad
// usage. With --json it writes one object per spec to stdout, failures,
// notes and warnings included; without it, notes, warnings and errors go
// to stderr.
func check(args []string, stdout, stderr io.Writer) int {
	maxLevel, asJSON := -1, false
	var specs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json":
			asJSON = true
		case a == "--max-level" || strings.HasPrefix(a, "--max-level="):
			v, ok := strings.CutPrefix(a, "--max-level=")
			if !ok {
				if i+1 == len(args) {
					return 2
				}
				i++
				v = args[i]
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return 2
			}
			maxLevel = n
		case strings.HasPrefix(a, "--"):
			return 2
		default:
			specs = append(specs, a)
		}
	}
	if len(specs) == 0 {
		return 2
	}
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	bad := false
	for _, a := range specs {
		p, err := load(a)
		if err == nil && maxLevel >= 0 && p.Level() > maxLevel {
			err = fmt.Errorf("%s: level %d is above --max-level %d", a, p.Level(), maxLevel)
		}
		if err != nil {
			bad = true
			if asJSON {
				if err := enc.Encode(checkResult{Spec: a, Error: err.Error(), Uses: []string{}, Notes: []string{}, Warnings: []string{}}); err != nil {
					fmt.Fprintln(stderr, err)
					return 1
				}
			} else {
				fmt.Fprintln(stderr, err)
			}
			continue
		}
		if asJSON {
			if err := enc.Encode(checkResult{
				Spec: a, OK: true,
				Class: p.Class().String(), Outer: p.Outer().String(), MaxOverhead: p.MaxOverhead(), Level: p.Level(),
				Uses: append([]string{}, p.Uses()...), Hash: p.HashHex(), ContentHash: p.ContentHashHex(),
				Notes: append([]string{}, p.Notes()...), Warnings: append([]string{}, p.Warnings()...),
			}); err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			continue
		}
		for _, n := range p.Notes() {
			fmt.Fprintf(stderr, "%s: note: %s\n", a, n)
		}
		for _, w := range p.Warnings() {
			fmt.Fprintf(stderr, "%s: warning: %s\n", a, w)
		}
		if _, err := fmt.Fprintf(stdout, "%s: ok (%s, %s, overhead %d, level %d)\n", a, p.Class(), p.Outer(), p.MaxOverhead(), p.Level()); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	if bad {
		return 1
	}
	return 0
}

func load(arg string) (*glamour.Program, error) {
	var b []byte
	var err error
	if name, ok := strings.CutPrefix(arg, "builtin:"); ok {
		b, err = glamour.BuiltinJSON(name)
	} else {
		b, err = os.ReadFile(arg)
	}
	if err != nil {
		return nil, err
	}
	return glamour.CompileJSON(b, glamour.CompileOptions{})
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: glamour explain|hash <spec.json | builtin:NAME> | glamour check [--max-level N] [--json] <spec.json | builtin:NAME>... | glamour list | glamour vocab [--level N] | glamour dns probe|select ...")
	os.Exit(2)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
