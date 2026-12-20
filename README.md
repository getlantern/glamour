# glamour

Declarative traffic shaping, driven by a versioned JSON spec. For QUIC
transports, one engine injects datagrams, adds headers, applies a keystream,
pads or fragments packets and rewrites the client's own Initials, so a QUIC
transport can look like something else on the wire. For a client's own
plaintext DNS, it reshapes each query, and it can send them, learn which
shapes each resolver answers, and measure per country which resolvers and
shapes get honest answers. For TLS over TCP, it cuts the ClientHello into
records and TCP writes.

The design is in [DESIGN.md](DESIGN.md). This module has the engine (design
phases 1–2, and the server peer table and masquerade forwarder from phase 3),
the rule vocabulary CircumVolve evolves specs in (§17), the DNS layer
and the TLS wire layer (§17.6). It depends only on the standard library, `x/crypto` and `x/sys`,
and works on its own: the lantern-box, lantern-cloud and radiance
integrations live in those repos.

## Shaping QUIC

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

If a spec fails to compile, the outbound should be built dead
(`glamour.Dead{Err: err}`) rather than failing sing-box, and it must never
dial unshaped (§5).

### Specs

- **`transport`** (§3.3) carries every hysteria2 and QUIC knob: windows, idle
  timeout, keepalive, initial packet size, Brutal rates, BBR profile, hop
  interval, Chrome parrot, QUIC versions, client source ports and an SNI
  transform. So tuning a track needs no client release.
  `prog.Transport(df)` returns the values to apply over hysteria2's
  `ClientOptions`/`ServiceOptions`.
- **The SNI transform** (`tls.sni`: `punycode_hex`, `punycode_keyword` or
  `none`) is applied with `Transport.ServerName`. Whenever it changes the
  name, `Transport.RequirePin` tells the client to verify the server by a
  pinned certificate and refuse to dial without one.
- **`initial`** (§3.4) rewrites the frames inside the client's own QUIC
  Initials, using the strategies §4.8 collects from CircumVolve.
- **Framing and templates** (§3.2, §17.3) describe headers field by field,
  from kinds such as consts, random runs, timestamps, tags, counters,
  lengths and connection IDs (§17.3 lists them all), and from later levels
  masked consts, `hex`, `choice` fields, varint lengths and lengths of the
  rest.

§4.7 summarises what the GFW and Russia's TSPU measurably do to QUIC, and
which specs and knobs evade each.

### Rules

A `rules` list (§17.2) holds Geneva-style rules, the form CircumVolve emits.
Each rule pairs a trigger with an action tree:

- **The trigger** is a unit, such as `quic.datagram`, with predicates like
  `flow_start`, `nth`, `every_packets` and a percent chance `p`, or a
  `periodic_ms` timer.
- **The action tree** is made of `inject`, `duplicate`, `drop`, `delay` (on
  created units only) and `choose` steps.

The compiler bounds every tree: 16 rules, 32 steps, depth 4, 8 units out and
16 injected (a ClientHello: 8 records from a split, 16 writes from a
segment). Shaping adds at most 200 ms of waits to one write, counting
prelude gaps, its rule's gaps and delays, and a timer tick it may have to
wait out; concurrent writes queue behind each other, and the socket's own
I/O follows the connection's deadlines. A tree applies
whole or not at all, and every datagram it injects or copies counts against
the per-flow budget (a ClientHello's writes have their own cap instead).

A rule on `quic.initial` (predicates `carries: client_hello` and `nth`)
rewrites each client Initial it fires on, in the order its steps say:

- `split` the CRYPTO data into pieces, optionally cutting inside the SNI;
- `reorder` CRYPTO frames, or all frames;
- `insert` PINGs;
- `pad` PADDING between frames;
- `encode` CRYPTO varints wider.

Datagram rules then see the rewritten Initial. Such a spec can't also have an
`initial` section or framing, and a tree that doesn't fit the room QUIC left
goes out as QUIC wrote it. In engine class, `insert` also adds a fake ACK
(`frame: ack`) or a decoy CRYPTO frame past the ClientHello (`frame:
crypto`), and `tamper` sets the header's reserved bits; the server's
normalizer undoes them.

`defs` names step lists for rules to reuse (§17.3). A def declares its
`params`, each with a default distribution, and writes `{"param": "n"}`
wherever a distribution goes. A rule's step `{"use": "name", "with": {"n":
3}}` expands it in place.

- A def can't use another def, and the expansion counts toward the caps: 16
  defs, 8 params each, and the 16 KiB spec size.
- `Compile` expands defs before hashing, so `prog.CanonicalJSON()` holds
  neither `defs` nor `use`, a spec and its expansion share one hash and
  level, and defs need no newer client.
- Send clients `prog.CanonicalJSON()`, never the spec as written: a client
  that predates defs can't parse them.
- A def no rule uses is refused, since its steps would go unchecked.

`glamour vocab [--level N]` (and `glamour.Vocab`) prints the rule grammar at
a client level as a JSON Schema, with each entry's level, units, class and
bound, for CircumVolve to mutate over and lantern-cloud to validate with.

### Capability levels

A client advertises `glamour_v1.N` (`glamour.Capability`, for this build's
`LevelMax`), and lantern-cloud assigns a spec only to clients whose N, as
`glamour.ClientLevel(capabilities)` reads it, is at least `prog.Level()` (§8.4):

| Level | Adds |
|---|---|
| 1 | Everything in §3–§16: framing, preludes, keystreams, padding, fragmentation, `transport`, `initial` |
| 2 | `rules` on `quic.datagram`, including `periodic_ms` timers, and `defs` |
| 3 | `quic.initial` rules |
| 4 | Their engine forms (`insert` ack and crypto, `tamper`), and insert's `before_crypto` and `after_crypto` positions |
| 5 | Decoy offsets below 8192, which need a `key`: such a decoy carries a keyed tag that only a server from this level checks before stripping it (§3.4) |
| 6 | §17.3's template elements: masked `const`, `hex`, `choice`, `random` runs past 8 bytes, a `length` of the `rest`, `varint` lengths |
| 7 | The same in the outermost framing header, which the server parses |
| 8 | `dns.query` rules (below) |
| 9 | `tls.client_hello` rules (below) |
| 10 | The `stream` section: a TCP stream's whole wire image, framed by `WrapStream` (below) |

### Built-in specs

`glamour.Builtin(name)`, with the files in [`specs/`](specs):

| Spec | Class | What it is |
|---|---|---|
| `pre-initial-junk` | client_only | lantern-box `pre_initial_junk` (§4.1) |
| `quicprelude-default` | client_only | outline-sdk quicprelude default (§4.2); compiles with a note, see below |
| `salamander-compat` | stock_compatible | sing-quic Salamander (§4.3) |
| `gecko-compat` | stock_compatible | sing-quic Gecko (§4.4) |
| `utp-bt` | engine | warren utpshape (§4.5) |
| `webrtc-dtls` | engine | STUN preludes + DTLS 1.2 framing (§4.6) |
| `h3-tagged` | engine | short-header QUIC look, tagged, masquerade-eligible (§5.1) |
| `initial-split` | client_only | ClientHello cut into shuffled CRYPTO frames with PINGs, inside the client's own Initial (§3.4) |
| `initial-decoy` | engine | fake ACK and decoy CRYPTO frame ahead of the ClientHello; the server undoes them (§3.4, §4.8) |

## Shaping DNS

A `dns.query` rule (§17.6) reshapes a client's own plaintext DNS queries
through a `DNSShaper`. Its actions are:

- `encode` the question name, as 0x20 case or a pointer chain;
- `insert` a question or an OPT record;
- `tamper` header flags or counts, never the ID;
- `pad` trailing bytes;
- `choose` among step lists.

`DNSResponseMatches` pairs a response with the query as the client built it.

```go
// A country's profile: its resolvers, strategies and poisoned addresses.
p, err := glamour.ParseDNSProfile(profileJSON)
cfg, err := p.ClientConfig() // Accept refuses the profile's reject list
c, err := glamour.NewDNSClient(cfg)
resp, err := c.Exchange(ctx, query) // a stub query, shaped and sent over UDP
```

**`DNSClient`** sends each query over UDP, shaped by one strategy after
another, to the resolvers it's given:

- It keeps the given order, except that a strategy or resolver that failed
  lately without answering goes last for up to 10 minutes, then is tried
  again in its place; one that answered lately keeps its place.
- It never refuses a strategy or marks a resolver down for good, since a
  censor can forge a refusal, an answer or silence.
- It outlasts injection: it keeps listening past an answer `Accept` refuses,
  an error rcode, a truncated answer or an ICMP error.
- A truncated answer comes back as a `*DNSTruncatedError` naming the
  resolver, for the caller to retry over TCP.

**`DNSProfile`** holds one country's resolvers, strategies (specs with
`dns.query` rules, `null` meaning unshaped) and reject list, plus the attempt
timeout they were chosen for. There is no global reject list: every address
range is some public name's honest answer somewhere.

Profiles are measured in-country, not written by hand:

```
# In-country, over Soar's per-country resolver lists; the trusted DoH path
# and the TLS checks go out through --proxy (without it, no TLS checks run,
# so no address can be rejected).
glamour dns probe --resolvers ir.txt,global.txt --names blocked.example,control.example \
    --strategies strategies.json --proxy socks5://out-of-country:1080 --country IR > report.json
glamour dns select report.json > profile.json
```

**`glamour dns probe`** (`ProbeDNS`) sends every name under every strategy
to every resolver; the CLI always adds unshaped as a baseline. It records each response that pairs, and
when it came, and judges it against a trusted DoH path (`DoHResolver`, with
origin ASes from Team Cymru's DNS over the same path). The verdicts are:

- **honest:** the trusted answer's address, one in its /24 (/48), or one
  whose certificate for the name checks out over TLS through the proxy; or,
  for a name without addresses, the trusted answer's rcode;
- **unverified:** in the trusted answer's AS only, or with no AS evidence
  at all (a failed lookup, or none for the trusted answer);
- **poisoned:** an invalid certificate, every address outside those ASes, or
  addresses for a name that has none;
- **empty, error or unjudged**, and a query with no answer is `silent`, one
  an interrupt cut off `skipped`.

An interrupt writes the report so far, marked incomplete.

**`glamour dns select`** (`SelectDNSProfile`) replays each query as a client
would and builds the profile:

- **Resolvers:** those that answered honestly, most names first, up to
  `--max-resolvers` (8). A resolver that gives every strategy tried (two or
  more) a wrong answer for a name lies whatever the shape, so it is left
  out.
- **Strategies:** ranked by the (resolver, name) pairs they answered
  honestly, ties going to fewer errors or truncated answers, unshaped last.
  A strategy whose forgery a client would take at a kept resolver is left
  out.
- **Reject list:** addresses poisoned for two or more names, never in a
  trusted answer, and failing a completed TLS check.
- **Timeout:** `--timeout` is the client's attempt, recorded in the profile.
  It defaults to 2 s, or the probe's `--wait` if shorter, and can't exceed
  the wait.

Select refuses an incomplete report.

## Shaping TLS

A `tls.client_hello` rule (§17.6) cuts the ClientHello a TLS-over-TCP stack
writes first. `prog.WrapStream(conn, env)` wraps the TCP connection under
the stack, whichever it is (crypto/tls, uTLS, twiddle). Its actions are:

- `split` (`field: records`): reframe the ClientHello into 2–8 TLS records;
- `segment`: cut it, after any split, into 2–16 TCP writes, with
  `delay_ms` between them, trying to set `TCP_NODELAY` where the
  connection, or one it wraps by `Upstream()`, offers `SetNoDelay` (at most 200 ms of waits in
  all);
- `choose` between those. A path takes at most one `split` and one
  `segment`.

Both cut into `pieces` pieces, so at `pieces` − 1 points: the named
positions `at` gives, where the ClientHello has them (one without an SNI
has no SNI positions), and random others for the rest. The positions are `tls.sni.middle` (inside the server name),
`tls.sni.start` (before the SNI extension) and `tls.extensions.start`
(before the extensions' length). For example:

```json
{"on": {"unit": "tls.client_hello", "dir": "out"},
 "do": [{"split": {"field": "records", "pieces": 2, "at": ["tls.extensions.start"]}},
        {"segment": {"pieces": 3, "at": ["tls.sni.middle"], "delay_ms": 10}}]}
```

The handshake message itself never changes, so the transcript both sides
hash holds, and the server needs nothing: TLS reassembles a message across
records. The wrapper holds the first flight until it has the whole
ClientHello, and passes everything after it through untouched. A first
flight that isn't a ClientHello, or one past 16 KiB (one record), goes out
as written. The wrapped connection has `CloseWrite` exactly when the one
it wraps does, itself; it sends a first flight still held, as written,
then half-closes, after which a `Write` that starts fails with
`net.ErrClosed`.
Past the write deadline it sends nothing and returns
`os.ErrDeadlineExceeded`, keeping a held flight for a retry. `Close` does
no I/O, so a first flight still held is dropped.
Content edits to the hello (G3c2) come later.

## Framing a stream

A spec's `stream` section (§18, `glamour_v1.10`) describes a TCP stream's
whole wire image, so a cover with no transport of its own to shape, such
as a BIP324 lookalike, can be built from a spec. With one, `prog.WrapStream`
frames everything the client writes, and the spec is `engine` class: the
server must run glamour. It can't also have `rules`, `prelude`, `framing`,
`initial` or `transport`, and it needs a top-level `key`.

- `flights` are each side's opening flights. A side sends its opening bytes
  (a fixed `random` field, its half of the salt), then its garbage: fixed
  fields and at most one `random` field of variable width marked `until:
  "terminator"`, at most 4095 bytes in all. Then its 16-byte `terminator`,
  then `record`s with `empty: true`. The client's first flight carries a
  `tag`, 16–32 bytes of HMAC-SHA256 `over` its opening bytes and `epoch`
  (Unix seconds over `classify.epoch_s`). Each later flight names, in
  `after`, the peer's field it waits for, and the server's first waits for
  the tag.
- `keys` salts HKDF-SHA256 over the spec's key with both sides' opening
  bytes, in the order named, and expands `info` into a length key, an AEAD
  key and a terminator per side. The tag's key is HKDF over the spec's master key,
  unsalted, with `glamour/stream/` + `info` + `/tag/` + `classify.epoch_s`
  in decimal, a namespace no other glamour key's label can share; the
  `epoch_s` binds the tag to the epoch's length, not just its number. This
  changed the wire format: both ends must derive the tag key alike, and a
  peer built before the change can't validate a tag from one built after,
  so update both ends together. `prog.StreamKeyID(env)` returns a
  32-byte, one-way identifier of that key, for telling when two servers
  accept the same openings and must share one replay cache: HKDF over the
  same master key with `glamour/stream/` + `info` + `/key-id`. It is equal
  whenever the master key and `info` are, as for `raw` over SHA-256(K) and
  `sha256-prefix` with no `info` over K, so compare it, not the configured
  secrets. It ignores `epoch_s`, and fails with no `stream` section or no
  key.
- `records`: an enciphered length (2 or 3 bytes, ChaCha20), a header byte
  whose `decoy_bit` marks a decoy the receiver drops, and ChaCha20-Poly1305
  over the header and contents. Each direction's record counter, as a
  12-byte little-endian integer, is the nonce of both ciphers; a direction
  that reaches 2^32 records closes. A side's first record authenticates its
  garbage, tag included.
- `opening`: records of the given content sizes, with random contents,
  that each side sends before any inner bytes; `waits_for` names the side
  whose previous entry must arrive first.
- `classify` holds the server's deadlines and replay cache size, and the
  tag's epoch.

The receiver scans for the peer's terminator and gives up when 4095 bytes
of garbage and 16 more pass without one, as Bitcoin Core does. The first
`Read` or `Write` runs the handshake, sending and receiving at once, and
others wait for it; inner bytes go out only after it, in writes of their
own. As with crypto/tls, the caller bounds the handshake by setting
deadlines on the connection, which the wrapper passes through. A failed
handshake, including one past a deadline, closes the connection and
returns an error wrapping `glamour.ErrStreamHandshake`, and the caller
redials with a fresh opening. `CloseWrite`, where the connection has one,
fails before the handshake.

The server is `prog.NewStreamServer(cfg)`, one shared by all of a
server's listeners, since its replay cache spans connections and
listeners. `srv.Accept(conn)` classifies each
accepted connection (§18.6):

```go
srv, err := prog.NewStreamServer(glamour.StreamServerConfig{
	Env:        glamour.Env{Key: key},
	Masquerade: masq,              // glamour.NewDialMasquerade or NewTransparentMasquerade
	StateDir:   "/var/lib/glamour/stream", // the replay cache, kept across restarts
})
if err != nil {
	// No server: keep the cover up by splicing each connection straight
	// to the masquerade, masq.Splice(conn, nil), and serve nothing until
	// NewStreamServer succeeds.
	return err
}
// per accepted connection:
inner, err := srv.Accept(conn)
if err != nil {
	return // spliced to the masquerade (errors.Is ErrStreamSpliced), or failed; conn is handled
}
inner.SetDeadline(time.Now().Add(glamour.StreamPeerTimeout))
if err := inner.(interface{ Handshake() error }).Handshake(); err != nil {
	return // the handshake failed and closed conn: don't use inner
}
inner.SetDeadline(time.Time{})
// inner's bytes are the inner protocol's
```

`Accept` reads the opening through the tag under `classify.accept_ms` from
the call and `classify.deadline_ms` from the first byte. It serves a
connection whose tag checks out for the server's epoch or the one either
side, and whose fingerprint, a hash of exactly the bytes the tag covers
less the epoch, the replay cache hasn't seen, once the cache has recorded
it (so a reload to a layout covering the same bytes keeps it); the handshake then runs as on the client. Anything else
it hands, with the bytes it read, to the masquerade, and returns once the
splice ends. The cache keeps a bucket per tag epoch, each a file in
`StateDir` named for its epoch and created whole, header and all. Every opening with a valid tag is
recorded there, served or not, before the server answers, each record
checksummed. An epoch whose append fails is never served again until it
retires, across restarts too. After a reboot,
on a first start or a wiped `StateDir`, or with no `StateDir`, no boot ID,
or a file it can't read, the server splices every opening until three
epochs past its start, when no tag it might have accepted before can still
check out. So `StateDir` must be durable, on a volume that outlives the
container, and a new server's first start holds about three epochs. So
does a restart after a crash or kill, or after a run whose state writes
failed, since only `Close` records a clean shutdown, and a start after a
change of `classify.epoch_s`, `classify.replay_per_epoch` or the key; a
change of `replay_per_epoch` alone keeps the latest epoch the server has
shown, and holds three past it. A `StateDir` that fails a test write
holds the same way, but one the server can't record that hold in, as when
read-only, fails `NewStreamServer`. So does a `StateDir` that can't be
listed, or that holds a file under the bucket prefix whose name doesn't
parse, both before any hold is recorded. In each case, hand connections
straight to the masquerade until it is fixed. Two small reserve files in
`StateDir`, one for the boot file and one for appends, let the server
record its state on a full volume, so serving resumes there. While
serving, neither is spent by the other's writes; at the start and in
`Close`, where no append can run, a boot write the boot reserve can't save
may take the append reserve's room too. The boot reserve goes back right after the boot write that
spent it, before any append, and no append runs while it can't. One residual risk remains: if a volume takes no writes at
all, so both the boot write and a bucket's creation fail, and the server
then crashes and restarts with the clock rolled back four or more epochs,
an opening spliced but never recorded can be served on replay. That lets
an active prober tell the server apart, but doesn't endanger clients;
keep `StateDir` on a healthy volume and alert on its write errors. Without a `StateDir` the latest epoch is lost on restart, so a
restart with the clock rolled back can serve an opening again once the
hold ends: in production, always set a durable `StateDir`.
`StreamServerConfig.Logf` says why a start holds. The
server also splices while its clock reads more than an epoch behind the
latest it has shown, which it keeps in `StateDir` too. It locks
`StateDir`, so a second server on it fails to start: one `StreamServer`
serves all of a server's listeners, IPv4 and IPv6 alike, and a reload
closes the old one before making the new.
`DialMasquerade` relays to an upstream chosen by the peer's IPv4 address
or IPv6 /64;
`TransparentMasquerade` (Linux, `CAP_NET_ADMIN`) dials the node from the
peer's own address and port with `IP_TRANSPARENT` and `SO_MARK`, and the
host's routing brings the replies back. Both take a `WrapUpstream` hook,
the supported way for an owner to track the upstreams and close them on
shutdown: glamour calls it on each upstream it dials, before relaying, and
splices through what it returns. Closing that from outside ends a splice
waiting on the upstream; one whose upstream has already ended waits on the
peer, so an owner ending every splice closes the accepted conn too. A
wrapper without `CloseWrite` keeps the upstream's half-close; one with
`CloseWrite` must pass it on. The `bip324-like` builtin (G5c)
comes later.

## CLI

```
go run ./cmd/glamour explain builtin:utp-bt     # properties and compiled ops
go run ./cmd/glamour check my-spec.json         # compile; non-zero exit on error
go run ./cmd/glamour check --max-level 4 --json my-spec.json  # one JSON object per spec: class, level, uses, content hash
go run ./cmd/glamour hash my-spec.json          # the bandit arm ID
go run ./cmd/glamour list                       # built-in specs
go run ./cmd/glamour vocab --level 3            # the rule grammar as a JSON Schema
go run ./cmd/glamour dns probe ... > report.json  # measure in-country
go run ./cmd/glamour dns select report.json       # make a profile
```

## Tests

```
go test ./...                       # unit, property, socket, masquerade, DNS tests
go test -fuzz FuzzCompile -fuzztime 1m .
go test -fuzz FuzzDecode -fuzztime 1m .
(cd interop && go test ./...)       # against warren utpshape, sing-quic, hysteria2, miekg/dns
(cd interop && go test -fuzz FuzzVocabSound -fuzztime 1m .)
(cd interop && go test -tags live -run DNS .)  # real resolvers and DoH; see below
```

`interop/` is a separate module, so glamour itself keeps its short dependency
list. It checks:

- `utp-bt` against `utpshape` in both roles, including a lost SYN.
- `salamander-compat` and `gecko-compat` against sing-quic's own conns.
- Full hysteria2 through warren's `hy2.Options.Shaper` for every framing
  spec.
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
  on (its default: many CRYPTO frames, no PADDING) and off. Every first
  Initial is rewritten, and every handshake and echo completes.
- `tls.sni` `none`, `punycode_hex` and `punycode_keyword` against a quic-go
  server with a known certificate. The real name never appears in the first
  Initial (a control dial with the real name shows it there), a correct SPKI
  pin connects, and a wrong one fails.
- Preludes against a stock hysteria2 server: junk draws no reply, and the
  quicprelude default draws Version Negotiation, which is the §4.2 finding.
- Rules that inject, duplicate and delay, drop and fire on a timer, against
  a stock quic-go server for QUIC v1 and v2. Every handshake and 36 KB echo
  completes.
- `quic.initial` rules' engine forms (a fake ACK, a decoy, the reserved
  bits, and all three among client_only steps) against a stock quic-go
  server, which closes on each, and behind glamour's inbound, whose
  normalizer lets every handshake complete over QUIC v1 and v2.
- `quic.initial` rules that split, reorder, pad and re-encode the first
  Initial, with a datagram rule injecting before it, against a stock quic-go
  server for QUIC v1 and v2. Every handshake and echo completes, and an
  independent decryptor finds the first Initial cut into CRYPTO pieces.
- The `glamour vocab` schemas against the JSON Schema 2020-12 metaschema,
  with an independent validator. Every spec with rules that compiles is
  valid at its level and above and invalid below, marshalled and as its
  canonical JSON (`FuzzVocabSound`).
- Every `dns.query` strategy against a miekg/dns server, which answers or
  refuses each shape as expected.
- Every `tls.client_hello` cut, under crypto/tls and a uTLS Chrome hello,
  against a crypto/tls server: each handshake and request completes, and
  under uTLS no record or write cut in the SNI holds the whole name (the
  root module's tests check that under crypto/tls).

The live DNS tests (`-tags live`) ask real resolvers:
- `GLAMOUR_DNS_RESOLVERS` (default 8.8.8.8 and 1.1.1.1, for tests only:
  assume them blocked in censored countries);
- `GLAMOUR_DNS_NAMES`;
- `GLAMOUR_DOH`, the trusted DoH URL (default Quad9);
- `GLAMOUR_DOH_PROXY`, through which the TLS checks also run.

`TestDNSProbeLive` reads all four, so with them set it runs in-country
unchanged. `TestDNSClientLive` reads only the resolvers, and
`TestDNSStrategiesLive` always asks 8.8.8.8 and 1.1.1.1.

Check the network first: some networks answer every outbound UDP/53 query
themselves (`dig @192.0.2.1 example.com` gets an answer), so these tests
then measure the interceptor, not the resolvers they name.

The live TLS test (`-tags live`) runs every cut, under crypto/tls and uTLS
Chrome, against `GLAMOUR_TLS_HOSTS` (default www.wikipedia.org,
www.cloudflare.com and example.com), with verified certificates.

`TestThroughput` there prints the §13 table. On an M-series laptop over
loopback, glamour's `utp-bt` matches `utpshape` (≈125 MB/s), and its
Salamander beats sing-quic's (≈121 vs ≈105 MB/s). Encode and decode are
allocation-free for every spec except fragment reassembly and the rewrite of
a client's Initials, which allocates only while handling an Initial.

## License

glamour is licensed under the Apache License 2.0; see [LICENSE](LICENSE).
The [`interop`](interop) directory is a separate Go module used only for
tests. It imports other projects' code for them, some of it GPL-licensed
(sing-quic), each under its own terms. The glamour module itself imports
none of it.
