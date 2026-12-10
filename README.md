# glamour

Declarative packet shaping for QUIC transports: one engine, driven by a
versioned JSON spec, that injects datagrams, adds headers, applies a
keystream, and pads or fragments packets, so a QUIC transport can look like
something else on the wire.

The design is in [DESIGN.md](DESIGN.md). This module implements the engine
(design phases 1–2, plus the server peer table and masquerade forwarder from
phase 3). The lantern-box, lantern-cloud and radiance integrations live in
those repos.

## Using it

```go
prog, err := glamour.CompileJSON(specJSON, glamour.CompileOptions{})
// prog.Class(), prog.Level(), prog.MaxOverhead(), prog.Hash(), prog.QUICHints(df)

// Client (lantern-box hysteria2x outbound): wrap each dialed UDP conn.
conn, err := prog.WrapConn(udpConn, glamour.Env{Key: routeKey, Role: glamour.RoleClient})

// Server (hysteria2x inbound): wrap the listener before Service.Start.
pc, err := prog.WrapPacketConn(udpListener, glamour.Env{Key: routeKey, Role: glamour.RoleServer},
	glamour.ServerLimits{Masquerade: &glamour.MasqueradeConfig{Server: "h3.example.net:443"}})

// warren: set hy2.Options.Shaper.
opts.Shaper = &glamour.Shaper{Program: prog}
```

Specs can also carry every hysteria2 and QUIC knob (windows, idle timeout,
keepalive, initial packet size, Brutal rates, BBR profile, hop interval,
Chrome parrot, QUIC versions, client source ports, an SNI transform) in a
`transport` section (§3.3), so tuning a track needs no client release. The
SNI transform (`tls.sni`: `punycode_hex`, `punycode_keyword` or `none`) is
applied with `Transport.ServerName`, and whenever it changes the name,
`Transport.RequirePin` tells the client to verify the server by a pinned
certificate and refuse to dial without one. §4.7 summarises what the
GFW and Russia's TSPU measurably do to QUIC, and which specs and knobs evade
each. An `initial` section (§3.4) rewrites the frames inside the client's
own QUIC Initials, the strategies §4.8 collects from CircumVolve.
A `rules` list (§17.2) holds Geneva-style rules, the form CircumVolve will
emit: each pairs a trigger (a unit such as `quic.datagram` with predicates
like `flow_start`, `nth`, `every_packets` and a percent chance `p`, or a
`periodic_ms` timer) with an action tree of `inject`, `duplicate`, `drop`,
`delay` (on created units only) and `choose` steps. The compiler bounds
every tree (16 rules, 32 steps, depth 4, 8 units out, 16 injected). In a
spec with rules, a write may block for at most 200 ms, counting prelude gaps, its rule's gaps
and delays, and a timer tick it may have to wait out. A tree applies whole
or not at all, and every unit it creates counts against the per-flow
budget.
A rule on `quic.initial` (with the predicates `carries: client_hello` and
`nth`) rewrites each client Initial it fires on in the order its steps say:
`split` the CRYPTO data into pieces (optionally cutting inside the SNI),
`reorder` CRYPTO frames or all frames, `insert` PINGs, `pad` PADDING
between frames and `encode` CRYPTO varints wider. Datagram rules then see
the rewritten Initial. Such a spec can't also have an `initial` section or
framing, and a tree that doesn't fit the room QUIC left goes out as QUIC
wrote it. Engine class, `insert` also adds a fake ACK (`frame: ack`) or a
decoy CRYPTO frame past the ClientHello (`frame: crypto`), and `tamper`
sets the header's reserved bits, as `initial`'s engine operations do and
within their bounds; the server's normalizer undoes them.
A spec with rules needs `glamour_v1.2`, one with `quic.initial` rules
`glamour_v1.3`, and one with their engine forms, or with insert's
`before_crypto` and `after_crypto` positions, `glamour_v1.4`. A decoy
offset below 8192 (as `initial` or a rule) needs `glamour_v1.5` and a
`key`: such a decoy carries a keyed tag, which only a server from then on
checks before stripping it (§3.4). A template using §17.3's newer elements
(a masked `const`, `hex`, `choice`, a `random` run past 8 bytes, a
`length` of the `rest`, or a `varint` length) needs `glamour_v1.6`, and a
framing whose outermost header uses them `glamour_v1.7`. A `dns.query`
rule, which reshapes a client's own plaintext DNS queries through a
`DNSShaper`, needs `glamour_v1.8`. `DNSClient` sends such queries over UDP
to resolvers you choose and learns which strategies each one answers. A
`DNSProfile` holds one country's resolvers, strategies and poisoned
addresses, and builds a `DNSClientConfig` whose `Accept` refuses them.
`glamour dns probe`, run in-country, measures every strategy at every
candidate resolver against a trusted DoH path (`DoHResolver`, through a
proxy), and `glamour dns select` turns its report into a profile.
`defs` names step lists for rules to reuse (§17.3). A def declares its
`params`, each with a default distribution, and writes `{"param": "n"}`
wherever a distribution goes; a rule's step
`{"use": "name", "with": {"n": 3}}` expands it in place. A def can't use
another def, and the expansion counts toward the caps (16 defs, 8 params
each, and the 16 KiB spec size). `Compile` expands defs before hashing, so
`prog.CanonicalJSON()` holds neither `defs` nor `use`, a spec and its
expansion share one hash and level, and defs need no newer client. Send
clients `prog.CanonicalJSON()`, never the spec as written: a client that
predates defs can't parse them. A def no rule uses is refused, since its
steps would go unchecked.
`glamour vocab [--level N]` (and `glamour.Vocab`) prints the rule grammar
at a client level as a JSON Schema, with each entry's level, units, class
and bound, for CircumVolve to mutate over and lantern-cloud to validate
with (§17.3).
`prog.Transport(df)` returns the values to apply over
hysteria2's `ClientOptions`/`ServiceOptions`.

If a spec fails to compile, the outbound should be built dead
(`glamour.Dead{Err: err}`) rather than failing sing-box, and it must never
dial unshaped (§5).

Built-in specs (`glamour.Builtin(name)`, files in [`specs/`](specs)):

| Spec | Class | What it is |
|---|---|---|
| `pre-initial-junk` | client_only | lantern-box `pre_initial_junk` (§4.1) |
| `quicprelude-default` | client_only | outline-sdk quicprelude default (§4.2); warns, see below |
| `salamander-compat` | stock_compatible | sing-quic Salamander (§4.3) |
| `gecko-compat` | stock_compatible | sing-quic Gecko (§4.4) |
| `utp-bt` | engine | warren utpshape (§4.5) |
| `webrtc-dtls` | engine | STUN preludes + DTLS 1.2 framing (§4.6) |
| `h3-tagged` | engine | short-header QUIC look, tagged, masquerade-eligible (§5.1) |
| `initial-split` | client_only | ClientHello cut into shuffled CRYPTO frames with PINGs, inside the client's own Initial (§3.4) |
| `initial-decoy` | engine | fake ACK and decoy CRYPTO frame ahead of the ClientHello; the server undoes them (§3.4, §4.8) |

The CLI prints what a spec compiles to:

```
go run ./cmd/glamour explain builtin:utp-bt
go run ./cmd/glamour check my-spec.json
go run ./cmd/glamour vocab --level 3
```

## Tests

```
go test ./...                       # unit, property, socket, masquerade tests
go test -fuzz FuzzCompile -fuzztime 1m .
go test -fuzz FuzzDecode -fuzztime 1m .
(cd interop && go test ./...)       # against warren utpshape, sing-quic, hysteria2
(cd interop && go test -fuzz FuzzVocabSound -fuzztime 1m .)
```

`interop/` is a separate module so glamour depends only on the standard
library, `x/crypto` and `x/sys`. It checks:

- `utp-bt` against `utpshape` in both roles, including a lost SYN.
- `salamander-compat` and `gecko-compat` against sing-quic's own conns.
- Full hysteria2 through warren's `hy2.Options.Shaper` for every framing spec.
- Stock Salamander and utpshape servers against glamour clients, and the
  reverse.
- `initial-split` against a stock quic-go server, for QUIC v1 and v2, with
  quic-go's own ClientHello cutting off, on, and under Chrome parroting. An
  independent decryptor checks that no CRYPTO frame on the wire holds the
  whole SNI.
- `initial-decoy`, reserved bits and a lone decoy against a stock quic-go
  server, which rejects each one, and against the same server behind
  glamour's inbound, which normalizes the Initials and completes every
  handshake.
- `initial` PADDING placement and widened CRYPTO varints against a stock
  quic-go server for QUIC v1 and v2, with quic-go's ClientHello scrambling
  on (its default: many CRYPTO frames, no PADDING) and off: every first
  Initial is rewritten and every handshake and echo completes.
- `tls.sni` `none`, `punycode_hex` and `punycode_keyword` against a quic-go
  server with a known certificate: the real name never appears in the first Initial (a control
  dial with the real name shows it there), a correct SPKI pin connects and a
  wrong one fails.
- Preludes against a stock hysteria2 server: junk draws no reply, and the
  quicprelude default draws Version Negotiation, which is the §4.2 finding.
- Rules that inject, duplicate and delay, drop and fire on a timer, against a
  stock quic-go server for QUIC v1 and v2: every handshake and 36 KB echo
  completes.
- `quic.initial` rules' engine forms (a fake ACK, a decoy, the reserved
  bits, and all three among client_only steps) against a stock quic-go
  server, which closes on each, and behind glamour's inbound, whose
  normalizer lets every handshake complete over QUIC v1 and v2.
- `quic.initial` rules that split, reorder, pad and re-encode the first
  Initial, with a datagram rule injecting before it, against a stock quic-go
  server for QUIC v1 and v2: every handshake and echo completes, and an
  independent decryptor finds the first Initial cut into CRYPTO pieces.
- The `glamour vocab` schemas against the JSON Schema 2020-12 metaschema,
  with an independent validator: every spec with rules that compiles is
  valid at its level and above and invalid below, marshalled and as its
  canonical JSON (`FuzzVocabSound`).

`TestThroughput` there prints the §13 table. On an M-series laptop over
loopback, glamour's `utp-bt` matches `utpshape` (≈125 MB/s), and its
Salamander beats sing-quic's (≈121 vs ≈105 MB/s). Encode and decode are
allocation-free for every spec except fragment reassembly and the rewrite
of a client's Initials, which allocates only while handling an Initial.
