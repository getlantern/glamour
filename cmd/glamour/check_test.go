package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const engineRules = `"rules":[{"on":{"unit":"quic.initial","dir":"out"},"do":[{"tamper":{"field":"header.reserved_bits","value":3}}]}]`

func specFile(t *testing.T, name, js string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(js), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func runCheck(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := check(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestCheckMaxLevel(t *testing.T) {
	f := specFile(t, "a.json", `{"shaping":1,`+engineRules+`}`)
	for args, want := range map[string]int{
		"--max-level 4": 0,
		"--max-level=4": 0,
		"--max-level 9": 0,
		"--max-level 3": 1,
		"--max-level=1": 1,
		"":              0,
		"--max-level":   2,
		"--max-level x": 2,
		"--max-level 0": 2,
		"--level 3":     2,
		"--max-level 3 " + "builtin:initial-split": 1,
	} {
		a := strings.Fields(args)
		a = append(a, f)
		code, _, stderr := runCheck(t, a...)
		if code != want {
			t.Errorf("%q: exit %d, want %d", args, code, want)
		}
		if want == 1 && !strings.Contains(stderr, "level 4 is above --max-level") {
			t.Errorf("%q: stderr %q", args, stderr)
		}
	}
	if code, _, _ := runCheck(t, "--json"); code != 2 {
		t.Errorf("no spec: exit %d", code)
	}
	if code, _, _ := runCheck(t, f, "--max-level"); code != 2 {
		t.Errorf("no level: exit %d", code)
	}
}

func TestCheckJSON(t *testing.T) {
	a := specFile(t, "a.json", `{"shaping":1,"name":"a",`+engineRules+`}`)
	b := specFile(t, "b.json", `{"shaping":1,"name":"b",`+engineRules+`}`)
	bad := specFile(t, "bad.json", `{"shaping":1,"rules":[{"on":{"unit":"quic.nope"},"do":[]}]}`)
	never := specFile(t, "never.json", `{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out"},"do":[{"drop":{}}]},{"on":{"unit":"quic.datagram","dir":"out"},"do":[{"drop":{}}]}]}`)
	code, out, stderr := runCheck(t, "--json", "--max-level", "4", a, b, bad, never, "builtin:utp-bt")
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	if stderr != "" {
		t.Fatalf("stderr %q", stderr)
	}
	var rs []checkResult
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		var r checkResult
		d := json.NewDecoder(strings.NewReader(sc.Text()))
		d.DisallowUnknownFields()
		if err := d.Decode(&r); err != nil {
			t.Fatalf("%q: %v", sc.Text(), err)
		}
		rs = append(rs, r)
	}
	if len(rs) != 5 {
		t.Fatalf("%d objects: %s", len(rs), out)
	}
	ra, rb, rbad, rnever, rutp := rs[0], rs[1], rs[2], rs[3], rs[4]
	if !ra.OK || ra.Spec != a || ra.Class != "engine" || ra.Outer != "quic" || ra.Level != 4 || ra.MaxOverhead != 0 {
		t.Errorf("a: %+v", ra)
	}
	if !slices.Equal(ra.Uses, []string{"header.reserved_bits", "quic.initial", "tamper"}) {
		t.Errorf("a uses %v", ra.Uses)
	}
	if ra.Hash == rb.Hash || ra.ContentHash != rb.ContentHash || len(ra.ContentHash) != 64 {
		t.Errorf("hashes: a %s %s, b %s %s", ra.Hash, ra.ContentHash, rb.Hash, rb.ContentHash)
	}
	if rbad.OK || rbad.Error == "" || rbad.Spec != bad {
		t.Errorf("bad: %+v", rbad)
	}
	if !rnever.OK || len(rnever.Notes) != 1 || !strings.Contains(rnever.Notes[0], "never fires") {
		t.Errorf("never: %+v", rnever)
	}
	if !rutp.OK || rutp.MaxOverhead != 20 || rutp.Outer != "utp" || len(rutp.Uses) != 0 {
		t.Errorf("utp-bt: %+v", rutp)
	}
	// The evaluator reads these names, so check them on the wire, not
	// through checkResult's own tags.
	var wire map[string]any
	if err := json.Unmarshal([]byte(strings.SplitN(out, "\n", 2)[0]), &wire); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"spec", "ok", "class", "outer", "max_overhead", "level", "uses", "hash", "content_hash", "notes", "warnings"} {
		if _, ok := wire[k]; !ok {
			t.Errorf("no %q in %s", k, out)
		}
	}
	if code, out, _ := runCheck(t, "--json", "--max-level", "4", a); code != 0 || !strings.Contains(out, `"ok":true`) {
		t.Errorf("a valid spec alone: exit %d, %s", code, out)
	}
	for _, field := range []string{`"uses":[]`, `"notes":[]`, `"warnings":[]`} {
		if !strings.Contains(strings.Split(out, "\n")[4], field) {
			t.Errorf("utp-bt's object lacks %s", field)
		}
	}
	code, out, _ = runCheck(t, "--max-level", "3", "--json", a)
	if code != 1 || !strings.Contains(out, `"error":"`+a+`: level 4 is above --max-level 3"`) {
		t.Errorf("exit %d, %s", code, out)
	}
}

func TestCheckText(t *testing.T) {
	never := specFile(t, "never.json", `{"shaping":1,"rules":[{"on":{"unit":"quic.datagram","dir":"out"},"do":[{"drop":{}}]},{"on":{"unit":"quic.datagram","dir":"out"},"do":[{"drop":{}}]}]}`)
	code, out, stderr := runCheck(t, never)
	if code != 0 || out != never+": ok (client_only, quic, overhead 0, level 2)\n" || !strings.Contains(stderr, never+": note: rules[1] never fires") {
		t.Errorf("exit %d, %q, %q", code, out, stderr)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("no space") }

// A result that can't be written fails the check, in either output mode.
func TestCheckWriteError(t *testing.T) {
	f := specFile(t, "a.json", `{"shaping":1,`+engineRules+`}`)
	for _, args := range [][]string{{f}, {"--json", f}} {
		var errb bytes.Buffer
		if code := check(args, failWriter{}, &errb); code != 1 || !strings.Contains(errb.String(), "no space") {
			t.Errorf("%v: exit %d, stderr %q", args, code, errb.String())
		}
	}
}
