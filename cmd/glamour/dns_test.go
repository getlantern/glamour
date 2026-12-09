package main

import (
	"net/netip"
	"strings"
	"testing"
)

func TestParseResolvers(t *testing.T) {
	got, err := parseResolvers(strings.NewReader("# Soar's format\n\n192.0.2.1\n  198.51.100.2:5353  # a comment\n[2001:db8::1]\n"), "ir.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53"), netip.MustParseAddrPort("198.51.100.2:5353"), netip.MustParseAddrPort("[2001:db8::1]:53")}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v", got)
		}
	}
	if _, err := parseResolvers(strings.NewReader("192.0.2.1\ndns.example\n"), "x.txt"); err == nil || !strings.HasPrefix(err.Error(), "x.txt:2:") {
		t.Fatalf("got %v", err)
	}
}
