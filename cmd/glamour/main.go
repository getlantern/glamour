// Command glamour inspects shaping specs.
//
//	glamour explain <spec.json | builtin:NAME>   properties and compiled ops
//	glamour check   <spec.json | builtin:NAME>...  compile; non-zero exit on error
//	glamour hash    <spec.json | builtin:NAME>   the bandit arm ID
//	glamour list                                 built-in specs
//	glamour vocab   [--level N]                  the rule grammar as a JSON Schema
//	glamour dns probe|select ...                 measure DNS strategies in-country
package main

import (
	"fmt"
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
		p, err := load(args[0], false)
		if err != nil {
			fail(err)
		}
		if cmd == "hash" {
			fmt.Println(p.HashHex())
		} else {
			fmt.Print(p.Explain())
		}
	case "check":
		if len(args) == 0 {
			usage()
		}
		bad := false
		for _, a := range args {
			p, err := load(a, true)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				bad = true
				continue
			}
			fmt.Printf("%s: ok (%s, %s, overhead %d, level %d)\n", a, p.Class(), p.Outer(), p.MaxOverhead(), p.Level())
		}
		if bad {
			os.Exit(1)
		}
	default:
		usage()
	}
}

func load(arg string, strict bool) (*glamour.Program, error) {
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
	p, err := glamour.CompileJSON(b, glamour.CompileOptions{})
	if err != nil {
		return nil, err
	}
	if strict {
		for _, n := range p.Notes() {
			fmt.Fprintf(os.Stderr, "%s: note: %s\n", arg, n)
		}
		for _, w := range p.Warnings() {
			fmt.Fprintf(os.Stderr, "%s: warning: %s\n", arg, w)
		}
	}
	return p, nil
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: glamour explain|check|hash <spec.json | builtin:NAME> | glamour list | glamour vocab [--level N] | glamour dns probe|select ...")
	os.Exit(2)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
