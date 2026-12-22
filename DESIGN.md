# glamour: declarative packet shaping for QUIC transports

Status: the engine is implemented in this module (phases 1–2 and the
phase 3 peer table and masquerade forwarder); see "Implementation notes"
below. Audience: Lantern engineers working on lantern-box, lantern-cloud,
radiance and warren.

## 1. Summary

Lantern has five pieces of code that change what QUIC looks like on the wire.
Each is a separate one-off:

| Mechanism | Where | What it does | Server |
|---|---|---|---|
| `utpshape` | `warren/utpshape/utpshape.go` | 20-byte BitTorrent uTP header, SYN→STATE handshake, AES-CTR payload with a nonce taken from the header | must unwrap |
| `pre_initial_junk` | `lantern-box/protocol/hysteria2x/outbound.go:139` | one random 8–64 byte datagram on each new UDP flow, before the Initial | stock |
| `quicprelude` | `outline-sdk/x/quicprelude` | invalid Initial-shaped datagram before each packet that may carry a ClientHello | stock |
| Salamander | `sing-quic/hysteria2/salamander.go` | 8-byte random salt, BLAKE2b-derived XOR | stock (sing-quic native) |
| Gecko | `sing-quic/hysteria2/gecko.go` | splits long-header packets into 2–8 padded fragments, then Salamander | stock (sing-quic native) |

All five do the same few things. They inject datagrams on a trigger. They
prepend a header built from a few field kinds. They transform the payload with
a keystream. They pad or fragment to a size distribution. A few keep a small
handshake state machine.

**Proposal.** Build one engine, `glamour`, that does all of this, and drive it
from a versioned JSON spec. It is a standalone Go module,
`github.com/getlantern/glamour`, so warren, lantern-box and lantern-cloud can
all import it without warren depending on lantern-box. A spec compiles once
into an immutable `Program`. Running a packet through it walks a fixed list of
ops with no allocation (rewriting a client's Initials, §3.4, is the one
exception, and it runs only on Initials). The engine is a `net.PacketConn`/`net.Conn` wrapper, so
it plugs in where `utpshape` and `junkDialer` plug in today, and it implements
warren's `hy2.Shaper` interface. A track carries its spec as a new flat
`shaping` key in `protocol_opts`. lantern-cloud validates the spec with the
same compiler the clients run, injects it into both the client outbound and the
server inbound, and only assigns the track to clients that advertise a high
enough `glamour_v1.N` capability. A client that cannot compile a spec loses
that track; it never falls back to unshaped hysteria2.

The spec is data, not code. Every spec has bounded overhead, bounded injected
bytes, and bounded server state, and no spec can make the engine itself send
more bytes than it received. All of that is checked when the spec compiles.
That is the main reason to prefer a declarative spec over WASM (WATER) or a
general bytecode VM (§12). Datagrams that fail authentication on a server are
forwarded to a configured masquerade site when there is one, so active probes
see a real server's replies (§5.1).

## Implementation notes

The module follows this document, with these decisions made while building
it:

- **Wire layout.** A `cipher` stage must be the outermost stage, and it
  encrypts every byte after the header of the stage just before it. That
  header stays in cleartext and is the only place `message`, `conn_id`,
  `echo`, `echo_delta` and `tag` fields may appear. This one rule gives
  Salamander, utpshape, Gecko and the DTLS example their real layouts.
- **`tag`** is SipHash-2-4 over the finished wire datagram minus the tag
  bytes (encrypt-then-MAC). Its key, and the `iv.pad: "key"` bytes, come
  from HKDF-SHA256 over the spec's derived key.
- **`fragment`** must be the innermost stage.
- **IV syntax.** `pad` and `block_counter` live inside `iv`, and
  `header_bytes` takes one range or a list of them (§4.6 updated to match).
- **Per-peer state** is capped at 4 counter fields and 4 echoed fields, so
  `peerState` stays a fixed 112 bytes.
- **Padding cap.** A padded datagram never exceeds the largest inner datagram
  sent to that peer plus the overhead, nor 1232 bytes without Don't Fragment
  (§6). This is enforced at run time.
- **AES-CTR** is allocation-free and as fast as `crypto/cipher`'s. When the
  IV ends in a 4-byte block counter, blocks 0–1 are computed directly and a
  reused AES-GCM generates the rest of the keystream (GCM's encryption is CTR
  starting at counter 2).
- **Preludes** run only for `RoleClient`. `RolePeer` takes initiator or
  responder from who writes first, as utpshape does. A simultaneous open
  keeps the lower `conn_id`.
- **Censor measurements** (§4.7) added `transport.quic.versions` and
  `transport.client_ports`, and turned the §4.2 Version Negotiation warning
  into a note.
- **Transport knobs** (§3.3) are validated and returned by
  `Program.Transport`; applying them is the outbound's and inbound's job.
- **Replay protection** for masquerade (§5.1): fresh timestamps and a replay
  cache. Version Negotiation packets never count as the target issuing a
  connection ID, since VN echoes the client's own ID.
- **Initial rewriting** (§3.4) is a top-level `initial` section, not a fifth
  framing stage. Framing stages have exact inverses that the server runs, and
  the `client_only` operations have none. Implemented: `crypto` (pieces,
  `split_sni`, order), `ping`, `header`, `ack` and `decoy`, with the
  `initial-split` and `initial-decoy` built-ins, and the server normalizer in
  `PacketConn`'s unframed read path, plus the `transport.tls.sni` knob.
- **Not here:** the lantern-box inbound and outbound, lantern-cloud and
  radiance changes (§8), the sing-quic VN option, SO_REUSEPORT sharding, the
  quic-go hook (§9.3), and the tshark harness (tshark is not installed on the
  development machine).

## Handoff: starting the glamour work

For an engineer or AI session picking this up cold.

**Decisions already made**

1. The engine is named `glamour` (the spell that makes one thing look like
   another, which is what the engine does to QUIC). Module
   `github.com/getlantern/glamour`, package `glamour`, client capability
   `glamour_v1.N`. It depends only on the standard library, x/crypto and x/sys.
2. Unauthenticated datagrams on `engine`-class servers are forwarded to the
   track's masquerade endpoint when one is configured, with the target's
   replies relayed back; with none configured the server stays silent. Warren
   P2P keeps answering like a real uTP stack (§5.1).
3. A client that cannot compile a track's spec loses the track entirely. The
   outbound is built dead rather than erroring, so sing-box still starts.
   lantern-cloud compiles every spec with the same code before assigning it,
   and only assigns it to clients whose `glamour_v1.N` covers the spec's level
   (§5).
4. The quic-go hook for restoring GSO and batched reads is **still open**:
   upstream to sagernet/quic-go or carry a getlantern fork (§9.3, §15).

**Open questions** (§15): the quic-go hook, whether the masquerade is
indistinguishable, relay latency, target selection and rotation, TCP 443
consistency, the quicprelude VN problem, `ip_ttl` calibration, key handling.

**Read first**

- warren `utpshape/` (the uTP framing, `df_*.go` for Don't-Fragment) and
  `transport/hy2/hy2.go`. Its `Shaper` interface (`Wrap(pc, key)
  net.PacketConn`, `Overhead() int`) and the optional `DontFragmenter` are what
  glamour must implement so warren can adopt it by setting `Options.Shaper`.
- lantern-box `protocol/hysteria2x/` (`outbound.go`, `junkDialer`,
  `junk_test.go`).
- outline-sdk `x/quicprelude` on `origin/main` (`initial.go`,
  `mayCarryClientHello`, `invalidInitial`).
- sing-quic `hysteria2/salamander.go` and `hysteria2/gecko.go`, plus
  `service.go:158-175` (obfs wrapping and the VN/stateless-reset switch).

**Measured facts**

- Loopback hysteria2 throughput, one connection: plain 200 MB/s, uTP-shaped
  124 MB/s, Salamander 109 MB/s (§9.1).
- utpshape costs 243 ns per 1200-byte packet; the rest of the gap is lost
  syscall batching, not shaping.
- The sagernet quic-go fork assumes Don't-Fragment on any wrapped socket that
  doesn't expose `syscall.Conn`, and keeps PMTUD on. A wrapper must set DF on
  the underlying socket, or MTU discovery must be disabled. warren fixed this
  in `transport/hy2` (`DontFragmenter`, §6).

**First steps (phase 1, §16)**

1. Create the module with `Parse` (strict JSON), `Compile`, the built-in caps
   (§5), the canonical-JSON hash and `Level()`.
2. Build the sans-IO `Flow` and the injection family: the prelude triggers and
   the `random`, `hex`, `template` and `quic_invalid_initial` content kinds.
   Add `WrapConn`, and a `Shaper` adapter matching `hy2.Shaper`.
3. Port `pre_initial_junk` (§4.1) and the quicprelude default (§4.2) as specs
   with golden tests against `junk_test.go` and outline-sdk's vectors. Fuzz
   `Parse`/`Compile`, and assert `AllocsPerRun == 0`.
4. Add the `shaping` field to the lantern-box `hysteria2x` outbound, with
   `pre_initial_junk: true` as sugar and the dead-outbound behaviour on compile
   failure (§8.1).

## 2. Model

QUIC hands the engine one datagram at a time. The engine sends zero or more
datagrams on the wire for each one, and on the receive side undoes the
transformation. There are two families:

- **Injection (client-only).** QUIC datagrams go out byte-for-byte unchanged.
  Extra datagrams go out around them: preludes, junk, decoys and keepalives. A
  stock server drops the extras, so these specs work against any hysteria2
  server. This covers `pre_initial_junk` and `quicprelude`.
- **Framing (two-sided).** Each QUIC datagram is rewritten: a header is added,
  the payload is transformed, the datagram is padded or fragmented, and a small
  handshake may run. The far end must run the same spec to undo it. This covers
  `utpshape`, Salamander and Gecko.

That split is a little too coarse. Salamander and Gecko are two-sided, yet a
stock hysteria2 server undoes them, because sing-quic has them built in. The
compiler therefore puts every spec into one of three classes, and the class
decides how lantern-cloud configures the server:

| Class | Server config | Example |
|---|---|---|
| `client_only` | stock `hysteria2` inbound | junk, quicprelude |
| `stock_compatible` | stock `hysteria2` inbound with native `obfs` | Salamander, Gecko |
| `engine` | new `hysteria2x` inbound running the same spec | utpshape, new framings |

A spec can use both families at once. Framing changes the QUIC datagrams, and
injection adds new datagrams around them. In §4.6 the WebRTC example does both.

On the client the engine sits under sing-quic's own obfuscation, because
`dialFunc` (`sing-quic/hysteria2/client.go:257-276`) wraps whatever the dialer
returns. On the server the order is the same, because `Service.Start`
(`service.go:158`) wraps whatever it is given. So the stack on the wire is
QUIC → sing-quic obfs (if any) → glamour → UDP. Preludes therefore go out outside
Salamander, which is what we want.

## 3. Spec format (v1)

A spec is one JSON object. Top-level keys:

```jsonc
{
  "shaping": 1,              // major version; required; a client rejects any other value
  "name": "utp-bt",          // a label for logs and metrics, not an identity
  "key": { "kdf": "hkdf-sha256", "info": "glamour/utp-bt" },  // only for specs with keyed ops
  "outer": "utp",            // quic | dtls | utp | opaque: what the wire claims to be (§5.1)
  "prelude": [ /* injection rules, §3.1 */ ],
  "framing": { "stages": [ /* inner → outer, §3.2 */ ] },
  "initial": { /* optional rewrite of the client's QUIC Initials, §3.4 */ },
  "limits":  { /* optional, may only tighten the built-in caps in §5 */ },
  "transport": { /* optional hysteria2 and QUIC knobs, §3.3 */ },
  "expect":  { "overhead": 20, "class": "engine" }   // optional, checked by the compiler
}
```

A spec is identified by the SHA-256 of its canonical JSON (sorted keys, no
whitespace). The bandit uses that hash as the arm ID (§14).

**Overhead is computed, not declared.** You suggested specs declare their
overhead. If a spec could declare it, the declared number would drift from
what the stages actually add. Instead the compiler computes the worst-case
overhead per datagram from the stages. `expect.overhead` is an optional
assertion that fails compilation if it is wrong. It costs nothing and catches
mistakes in review.

**Two size quantities, kept separate.** *Framing overhead* is the number of
bytes the stages add to every datagram (headers, tags), at most: an outermost
header with a variable tail (§17.3) counts its longest. It is what the MTU
rule in §6 constrains, and what `expect.overhead` and `MaxOverhead` mean.
*Padding expansion* is variable: a padding stage may grow a small datagram up
to its size ceiling (for example a 100-byte datagram padded to 1200). Padding
is bounded by its ceiling, not by the framing overhead, and the ceiling itself
must leave room for the framing overhead within the path budget. So the wire
length of input x is at most max(len(x), padding ceiling) + framing overhead,
and exactly len(x) + framing overhead for a spec with no padding and no
variable tail.

### Distributions

Anywhere a count, size or duration appears, any of these forms is accepted:

```jsonc
7                                         // fixed
{ "uniform": [8, 64] }                    // inclusive integer range
{ "choice": [[100, 3], [1200, 1]] }       // weighted values
{ "normal": { "mean": 900, "sd": 150, "min": 600, "max": 1200 } }  // clamped
"match_next"                              // size only: length of the packet this precedes
```

`"resample"` is a sibling key, either `"per_packet"` (the default) or
`"per_flow"`. With `per_flow`, a value is drawn once when the flow starts and
reused. Real applications are often consistent within a flow, and sampling
afresh every time is itself a pattern a classifier can spot.

### 3.1 Prelude rules (injection)

```jsonc
{
  "when": "flow_start",          // or "client_hello", {"every_packets": D}, {"after_idle_ms": D},
                                 //    {"periodic_ms": D, "while_active_ms": 30000}
  "count": 1,                    // datagrams per trigger, ≤ 16
  "gap_ms": 0,                   // delay between datagrams and before the real packet
  "size": { "uniform": [8, 64] },
  "content": { "random": {} },
  "set": [ { "byte": 0, "or": 128 } ]   // optional bit edits applied after content
}
```

Triggers:

- `flow_start`: before the first datagram on a new socket. sing-quic opens a
  new socket on every port hop, so each hop gets one too (this is how
  `pre_initial_junk` behaves today).
- `client_hello`: before any datagram that `mayCarryClientHello` accepts. That
  is quicprelude's header-only test (`initial.go`), ported as-is: at least 1200
  bytes, a known version, an Initial, and not coalesced with a Handshake
  packet.
- `every_packets`, `after_idle_ms`: the second one re-primes a middlebox that
  has forgotten the flow, for example after a NAT or classifier timeout.
- `periodic_ms`: sent from the engine's shared timer, never from the write
  path. It only runs while the flow has carried traffic within
  `while_active_ms`.

Content kinds:

| Kind | Notes |
|---|---|
| `random` | random bytes of length `size` |
| `hex` | fixed bytes; `size` must be absent or equal to their length |
| `template` | §3.2's fields, of the kinds a template takes: `const`, `random`, `timestamp`, `tag` and `length` of the datagram, and from `glamour_v1.6` masked consts, `hex`, `choice`, random runs up to 255 bytes, lengths of the rest and varint lengths (§17.3); bytes after the fields are random |
| `quic_invalid_initial` | `{version: "reserved_random"\|"draft_random"\|"0x6b3343cf", dcid_len, scid_len}`; port of `invalidInitial` |
| `dns_query` | `{names: [...], qtype}`; natural size, so `size` must be absent |
| `stun_binding_request` | RFC 5389 header, magic cookie, random transaction ID |
| `utp_syn` | 20-byte BEP 29 ST_SYN with random IDs |

`ip_ttl` is planned for v1.1, not v1: a low TTL lets a datagram reach the
censor and die before it reaches the server. It needs a per-write cmsg on Linux.
On Darwin it needs a setsockopt toggle held under the write lock. It also needs
per-path calibration, which we don't have yet (§15).

### 3.2 Framing stages

`framing.stages` is an ordered list from inner (next to QUIC) to outer (the
wire). There are four stage kinds: `header`, `pad`, `fragment`, `cipher`. Each
stage has an exact inverse, and decoding runs the stages in reverse order.

**Header fields.** A field is either `bytes: n` (1–8) or `bits: n`. Bit fields
must pack into whole bytes. Integers are big-endian unless the field sets
`"le": true`.

| `kind` | Encode | Decode |
|---|---|---|
| `const` | `value` | must equal `value`, or the datagram is dropped |
| `message` | value of the message type being sent (see `messages`) | dispatches on the value |
| `random` | per-flow PRNG | ignored |
| `counter` | `start: zero\|random\|n`, `step`, `advance: on_send\|per_message`; per peer | stored as peer state |
| `timestamp` | `unit: us\|ms\|s`, `epoch: engine_start\|unix`, truncated to width | stored |
| `echo` | last value of field `of` received from this peer (uTP `ack`) | stored |
| `echo_delta` | now − last received value of `of` (uTP `timestamp_diff`) | ignored |
| `conn_id` | per-peer ID, rules in `conn_id` | must match peer state once it is established |
| `length` | `of: payload\|padding\|datagram`, `adjust` | bounds-checked; drop on mismatch |
| `fragment_index`, `fragment_count` | set by the enclosing `fragment` stage | used for reassembly |
| `tag` | truncated keyed PRF (SipHash-2-4) over the rest of the datagram | checked before any state is allocated; drop on mismatch |

`tag` is the only field that authenticates anything, so it is what decides
whether a datagram from an unknown sender is served, forwarded to a masquerade
site, or ignored (§5.1). Mimicry and probe resistance pull in opposite
directions here: a real uTP stack answers any SYN, while a tagged spec can
tell a client from a prober.

**`cipher` stage.** It encrypts the bytes after the headers of earlier stages.

```jsonc
{ "cipher": "aes-256-ctr", "iv": { "header_bytes": [[2, 12], [16, 18]], "block_counter": 4 } } // utpshape
{ "cipher": "blake2b256-xor", "salt": "salt" }                      // Salamander: key = BLAKE2b-256(key ‖ salt), repeated
{ "cipher": "chacha20", "nonce": ["seq", "ts"], "nonce_pad": "key" }
```

The compiler requires the IV or nonce to include a `counter`, `timestamp` or
`random` field that changes on every packet and has at least 32 bits of
entropy in total. For a counter-mode cipher the IV must also end in a
dedicated `block_counter` of at least 4 bytes, starting at zero, so the
per-packet fields sit in the nonce rather than in the bits CTR increments.
Without it, two packets with consecutive sequence numbers and the same
timestamp share keystream. A spec that breaks either rule is rejected. The QUIC payload is already
encrypted and authenticated, so keystream reuse wouldn't expose user data. It
would expose the XOR of two QUIC headers, though, and that is a fingerprint.

**`pad` stage.** `{"wire_size": D, "fill": "random", "length_field": "pad_len",
"after": "header"}`. Size targets are always **on-wire** sizes. The compiler
subtracts the overhead of the stages outside this one (Gecko's 512–1200 target
already includes Salamander's 8 bytes; see `randomPadLen`). Padding never
pushes a datagram beyond what the path can carry (§6).

**`fragment` stage.** It splits a datagram that matches `select` into `count`
pieces. Each piece carries the stage's own header, optional padding and a
chunk. Reassembly is bounded by `reassembly.{ttl_ms, max_per_peer,
max_total}` and by the global byte budget.

**`messages` and `handshake`** (only on the outermost `header` stage). These
define the control datagrams and a tiny state machine with no loops. The
`initiator` list says what to send before the first data packet. The
`responder` list maps a received message to at most one reply. That rule is the
basis of the no-amplification guarantee in §5.

### 3.3 Transport knobs

`transport` carries every knob hysteria2 and its QUIC stack expose (sing-quic
`ClientOptions`, `ServiceOptions` and `QUICOptions`). They belong in the spec
for three reasons:

- They become part of the arm hash, so the bandit can mutate them with the
  same JSON-pointer edits it uses for shaping.
- They reach clients through the flat `shaping` key with no client code.
- Anything added after clients ship would need a capability-level bump, and
  so new client code. Level 1 covers all of them.

```jsonc
"transport": {
  "quic": {
    "initial_packet_size": 1220,           // 1200 to 1452 − overhead; warns above 1232 − overhead
    "disable_path_mtu_discovery": false,   // PMTUD still stays off without Don't Fragment (§6)
    "idle_timeout_ms": 30000,              // 4 s to 10 min
    "keep_alive_period_ms": 10000,         // ≥ 1 s (battery), shorter than the idle timeout
    "stream_receive_window": 1048576,      // 16 KiB to 8 MiB
    "connection_receive_window": 2621440,  // 16 KiB to 20 MiB, ≥ the stream window
    "max_concurrent_streams": 64,          // 1 to 1024
    "versions": ["v2", "v1"]               // QUIC versions to offer, preferred first (§4.7)
  },
  "up_mbps": 20, "down_mbps": 100,         // Brutal rates, each direction independent; 0 means BBR
  "bbr_profile": "conservative",           // standard | conservative | aggressive
  "hop_interval_ms": 30000,                // port hopping, fixed or random in [min, max];
  "hop_interval_max_ms": 60000,            //   the ports themselves are deployment config
  "chrome_parrot": true,                   // QUIC transport parameters mimic Chrome's
  "client_ports": [1024, 20000],           // client UDP source-port range (§4.7)
  "server": { "ignore_client_bandwidth": true, "udp_timeout_ms": 60000 }  // inbound only
}
```

Every field is optional. An unset field leaves the deployment's value (the
sing-box JSON in `clientOpts`/`serverOpts`) alone; a set field overrides it,
because the spec is the arm's identity. `Program.Transport(df)` returns the
effective values, with the initial packet size and PMTUD setting always
filled in from §6. The receive-window caps are hysteria2's own defaults,
which an iOS network extension can only just afford (§10); a client may
clamp further.

### 3.4 Initial rewriting

`initial` rewrites the frames inside the client's QUIC Initial packets. Its
operations are the structural tricks CircumVolve found against SNI-based QUIC
censorship (§4.8), written as data, so a new variant is a spec, not a client
release.

Initial packets are encrypted, but with keys anyone can derive from the
packet's own Destination Connection ID (RFC 9001 §5.2, RFC 9369 §3.3.1). The
censor does exactly that to read the SNI, and so can the engine. For each
client Initial it removes header protection, decrypts, rearranges the frames,
and seals the packet again under the same keys and packet number.

**The one hard rule: the ClientHello's bytes never change.** The client's TLS
stack has already hashed them into the handshake transcript, and so will the
server's. An operation may change how CRYPTO frames carry those bytes, add
frames around them, or change header bits. It may never edit, drop or add
ClientHello content. Removing the SNI, punycode SNI, or a Chrome-shaped
fingerprint are TLS settings (`transport.tls`, below) or need photon.

```jsonc
"initial": {
  // client_only: a stock QUIC server accepts these (implemented)
  "crypto": {
    "pieces": { "uniform": [2, 4] },   // at least this many CRYPTO frames (QUIC's own cuts stay), 1–8
    "split_sni": true,                 // one cut falls inside the server_name, when this packet carries it
    "order": "shuffle",                // keep | reverse | shuffle
    "offset_width": { "uniform": [1, 4] },  // bytes per CRYPTO Offset varint, 1–8, rounded up to 1, 2, 4 or 8; never below minimal
    "length_width": 2                       // the same for the Length varint
  },
  "ping": { "uniform": [0, 2] },       // PING frames scattered among the CRYPTO frames, 0–4
  "padding": {                         // PADDING placed among the frames; the rest stays at the end
    "lead": { "uniform": [8, 200] },   // bytes before the first frame, 0–1024
    "between": { "uniform": [0, 40] }  // bytes before each later frame, drawn per gap, 0–1024
  },

  // engine: needs the server-side normalizer below
  "header": { "reserved_bits": 3 },          // the two reserved long-header bits, 1–3
  "ack": {                                   // a leading ACK frame for packets never sent
    "largest": { "uniform": [65536, 16777215] },  // ≥ 65536, < 2^30
    "ranges":  { "uniform": [0, 2] }              // extra ACK ranges, 0–4
  },
  "decoy": [{                                // up to 2 CRYPTO frames, in the Initial carrying the ClientHello's start
    "offset": { "uniform": [8192, 12288] },  // ≥ 8192 (≥ 0 at glamour_v1.5); offset + content ≤ 16383; moved past the ClientHello
    "size": { "uniform": [1, 8] },           // content length, 1–1024
    "fill": "zero",                          // random (default) or zero
    "at": "first"                            // first (default, before the real CRYPTO) or last
  }, {
    "offset": 12288,
    "client_hello": { "sni": "allowed.example" }  // a minimal QUIC TLS 1.3 ClientHello carrying this SNI
  }]
}
```

Every distribution is a §3 distribution, so the bandit can mutate all of it
with JSON-pointer edits.

**Size.** The rewrite first spends the PADDING QUIC put in the packet. When
that isn't enough (a packet QUIC filled with CRYPTO data, as with a large
ML-KEM key share), it may grow the packet. The most a rewrite can add is:
- 5 bytes per extra CRYPTO frame (type, plus 2-byte offset and length
  varints), or 1 plus both widths when `offset_width` or `length_width`
  draws wider, plus what QUIC's own CRYPTO frame header gains over its
  minimal 3 bytes;
- 1 byte per PING;
- 16 bytes for a fake ACK;
- 5 bytes plus the content for each decoy, or 1 plus both widths plus the
  content when the varints are widened.

Up to 32 bytes of that (the *growth*) is reserved. A spec with `padding`
or varint widths reserves the full 32. Placed PADDING spends whatever room
the frames leave, QUIC's PADDING plus the rest of the reserve: draws are
filled earliest frame first, and later gaps are trimmed, down to zero, so
the frames are always exact and the PADDING may be shorter than drawn.
Varint widths count one QUIC CRYPTO frame in the bound, but QUIC may cut
the ClientHello into several (quic-go does by default): widths are applied
earliest frame first while the room lasts, and later frames keep minimal
varints. `QUICHints` subtracts it
from the initial packet size (§6), so a grown Initial still fits 1232 bytes.
A `client_only` spec that may add more doesn't compile. An `engine` spec
compiles with a note: the excess must come from PADDING, and the fallback
below keeps its engine operations when it isn't there. For a `client_only`
spec the limit binds before the per-field ranges do: `pieces` 8 alone needs
35 bytes, so its most is 7 pieces with up to 2 PINGs, or 6 with up to 4.

When the full plan doesn't fit and the spec has `engine` operations, the
rewrite tries again without the extra CRYPTO cuts, PINGs, varint widths
and PADDING placement, keeping the
engine operations. That second shape sends the CRYPTO frames as QUIC cut them
(still reordered), so a `split_sni` cut is lost with it. If it doesn't fit
either, or the spec is `client_only`, the packet goes out as QUIC wrote it. A decoy ClientHello (about
70 bytes plus the SNI) therefore applies only to Initials with PADDING to
spare. `initial-decoy` keeps its worst case at 29 bytes, so it always fits a
packet QUIC sized by the hint.

A stack that ignores the hint, such as quic-go parroting Chrome's fixed
1250-byte Initials, gets no growth past 1232: the rewrite spends only
PADDING there.

**When it leaves a packet alone.** It sends the datagram as QUIC wrote it
when:
- the packet doesn't decrypt with its own connection ID's keys (a later
  Initial, after the server picked a new connection ID);
- it carries a frame other than PADDING, PING, ACK, CRYPTO or
  CONNECTION_CLOSE;
- two CRYPTO frames overlap (a receiver keeps the first copy, so reordering
  them could change the stream);
- the frames, with every drawn PING, don't fit the 32-frame cap;
- the CRYPTO data has too few cut positions for the drawn `pieces`;
- there isn't enough room.

Apart from that engine fallback, which drops the cuts, PINGs, varint widths
and PADDING placement entirely, it never applies a weaker rewrite than was
drawn: fewer pieces or PINGs than drawn would be a different, unplanned
shape. PADDING and varint widths are the exceptions, trimmed to fit as
above, since they only move or widen the frames.

Censors look at the first Initial, and those are the ones that always
qualify. Coalesced packets after the Initial are copied byte for byte.

**Cost and scope.**
- Rewriting runs only on Initials. Every other packet costs one byte test
  and stays allocation-free.
- Like preludes, it runs in the client flow, behind `WrapConn` (lantern-box's
  outbound). `WrapPacketConn` and `Shaper` don't run it, since they never act
  as a client.
- It can't be combined with framing stages, and the compiler says so. The
  framing hides the Initial from the censor anyway, and its overhead would
  come on top of the growth the 1232-byte budget reserves.

**Class.** The compiler derives the class from the operations used, the same
way framing stages do:
- `crypto` and `ping` are `client_only`. A stock QUIC server reassembles
  CRYPTO frames by offset and ignores PING.
- `header`, `ack` and `decoy` are `engine`. Against the sagernet quic-go fork
  that sing-quic runs, each one ends the connection:
  - non-zero reserved bits are a PROTOCOL_VIOLATION (`connection.go:1446`);
  - an ACK before the server has sent anything is "ACK for an unsent packet"
    (`internal/ackhandler/sent_packet_handler.go:464`);
  - decoy bytes sit behind a gap in the CRYPTO stream until the server drops
    its Initial keys. Then `Finish()` finds the queue non-empty
    (`frameSorter.HasMoreData` is just `len(queue) > 0`) and closes with
    PROTOCOL_VIOLATION (`crypto_stream.go:65`).

**The server-side normalizer** undoes the `engine` operations before
quic-go sees them. It runs in `PacketConn.ReadFrom` for every spec whose
client Initials carry engine operations, from `initial` or from
`quic.initial` rules (§17.2), so the phase 3 inbound gets it by wrapping its listener,
and `Stats.InitialsNormalized` counts it. It decrypts each client Initial
and overwrites the decoy and fake-ACK frames with PADDING bytes of the same
length. It clears the reserved bits and seals the packet again. The
length doesn't change, so neither does the Length field nor the 1200-byte
minimum. The normalizer is stateless, because the compiler bounds what the
client may send:
- a fake ACK's largest acknowledged is at least 65536, and no Initial packet
  number space gets that far;
- decoys go only into the Initial that carries the CRYPTO frame at offset 0,
  at or past the end of the ClientHello, at offsets of 8192 or more unless
  the spec is at `glamour_v1.5`, which lowers that floor (§17.5). A
  drawn offset that falls inside a longer ClientHello moves to just past its
  end, and one that lands on an earlier decoy moves past that one, since no
  QUIC stack sends overlapping CRYPTO data. If the decoy then no longer fits
  under the 16 KiB crypto-stream cap, it is left out.

So the server strips client-Initial ACKs at or above 65536. It strips a CRYPTO
frame only from a packet that also carries offset 0, and only when the frame
starts at or past the end of the ClientHello, whose length the 4-byte
handshake header at offset 0 gives, and either starts at 8192 or more or
carries a decoy's tag. A ClientHello's own frames all lie before that end,
so it keeps every frame, in its first packet and in the later ones, which
never carry offset 0. After a HelloRetryRequest the second ClientHello
continues the same stream from the first one's end, and a retransmission
can pack it beside the first one's header: quic-go refills one Initial
from every lost CRYPTO frame. Below 8192 nothing in the bytes tells such
data from a decoy by offset, so a decoy there (`glamour_v1.5`) carries an
8-byte tag, a SipHash under a key derived from the spec's for this alone,
over the connection ID and the decoy's offset and length, in bytes that
are random anyway: the start of random content, or of a decoy
ClientHello's random. The normalizer strips a frame below 8192 only when
its tag verifies, so real data there is kept except by a 2^-63 chance, and
it stays stateless. At 8192 or more it strips untagged, as before, which
would cut a real second ClientHello only if the two ClientHellos together
passed 8 KiB and a retransmission packed them into one Initial, a known
limit. A spec with a low decoy needs a
key, and the decoy random fill of 8 bytes or more or a `client_hello`. A
client puts no decoy into an Initial that already carries data past the
ClientHello. A server from before `glamour_v1.5` doesn't check tags, keeps
a low decoy and closes. A
packet it can't parse, or one whose keys don't match its connection ID (a
later Initial), passes through untouched for quic-go to judge. The client
skips the same packets, so the two sides agree.

`interop/TestInitialDecoyNeedsNormalizer` checks both halves. A stock quic-go
server rejects each operation with exactly the errors above. The same server
behind glamour's inbound completes every handshake.

**TLS knobs.** Two CircumVolve strategies are TLS settings, not packet
rewrites, so they live in `transport`. glamour doesn't run the TLS stack: the
client applies `Transport.ServerName` to the name its track dials, the way it
applies the QUIC knobs.
- `transport.tls.sni` is a transform, not a name, so a spec stays free of
  any track's domain and one arm fits every track:
  - `keep` (the default) sends the track's name;
  - `punycode_hex` sends `xn--` plus the hex of the name's bytes, as the
    paper defines it (`cloudflare.com` becomes
    `xn--636c6f7564666c6172652e636f6d`). A name over 29 bytes doesn't fit
    one 63-byte label, so its hex is split across labels, each with its own
    `xn--`. A name over 117 bytes would come out past the 253-byte DNS
    limit, so it gets no SNI instead, never the real name;
  - `punycode_keyword` keeps the name readable, the shape of CircumVolve's
    evolved SNI: each label but the last becomes `xn--`, the label, `-` and
    four base-36 characters hashed from it (`cloudflare.com` becomes
    `xn--cloudflare-` plus the four, then `.com`). It isn't valid punycode,
    which no endpoint checks. A label already starting `xn--` stays, and a
    trailing dot is dropped. An IP literal, an empty name, a name it would
    leave unchanged or a result past a DNS limit gets no SNI, never the
    real name;
  - `none` sends no server_name extension, the real half of "dual
    ClientHello".
- Anything but `keep` sets `Transport.RequirePin`. The server's certificate
  can't match the name sent, so the client must verify it by a pinned key, as
  warren does, and refuse to dial a track it has no pin for. A spec can't
  carry the pin, since pins belong to servers, not arms; and skipping
  verification instead would let anyone in the path impersonate the server.
- Both are `client_only`: a stock quic-go server answers whatever name
  arrives (`interop/TestTLSSNITransforms`).
- Not implemented: the evolved programs' `xn--<label>-<4 chars>` variant
  (`xn--cloudflare-9z0a.com`), which keeps the keyword and only looks like
  Punycode. The paper's form hides the keyword, which is what a blocklist
  matches.

**Level.** No client ships glamour yet, so all of this is `glamour_v1.1`,
and the first client release that carries glamour carries every operation
here, the `transport.tls` knobs included.

## 4. The five existing mechanisms as specs

### 4.1 `pre_initial_junk`

```json
{
  "shaping": 1, "name": "pre-initial-junk",
  "prelude": [{
    "when": "flow_start", "count": 1,
    "size": { "uniform": [8, 64] },
    "content": { "random": {} },
    "set": [{ "byte": 0, "or": 128 }]
  }]
}
```

The long-header bit together with a length under 1200 is what keeps quic-go
from answering. It drops long-header packets of an unknown version under 1200
bytes before it considers Version Negotiation (comment at
`outbound.go:164-167`).

### 4.2 quicprelude default

```json
{
  "shaping": 1, "name": "quicprelude-default",
  "prelude": [{
    "when": "client_hello", "count": 1,
    "size": "match_next", "size_fallback": 1280,
    "content": { "quic_invalid_initial": { "version": "reserved_random", "dcid_len": 8, "scid_len": 8 } }
  }]
}
```

**Note: a stock hysteria2 server answers this prelude.** The prelude is at
least 1200 bytes and has an unknown version, so a stock hysteria2 inbound
answers it with a Version Negotiation packet (`interop`
`TestPreludesAgainstStockServer` confirms it). This was first written up here
as unsafe, but that overstates it. Any real HTTP/3 server answers an unknown
version the same way, so the reply marks the server as QUIC, which the flow
already is, rather than as hysteria2. And the measurements in §4.7 list this
exact version-negotiation trick as a working circumvention against the GFW.
The compiler therefore reports it as a note (`Program.Notes`), not a warning,
and Strict compilation accepts it. To suppress the reply anyway, there are two
ways:

- Run the server as a glamour inbound (`WrapPacketConn`) with the same spec.
  For a `client_only` spec it passes datagrams through to quic-go, but it
  drops long-header datagrams of any version other than QUIC v1 or v2, so
  quic-go never sends Version Negotiation.
- Get sing-quic to set `DisableVersionNegotiationPackets` for us (§8.2).

Outline's measurements found the technique effective. Note that preludes help
only against censors that inspect a flow's first datagram alone; Russia's TSPU
does not (§4.7).

### 4.3 Salamander-compatible

```json
{
  "shaping": 1, "name": "salamander-compat",
  "key": { "kdf": "raw" },
  "framing": { "stages": [
    { "header": [{ "name": "salt", "bytes": 8, "kind": "random" }] },
    { "cipher": "blake2b256-xor", "salt": "salt" }
  ]},
  "expect": { "overhead": 8, "class": "stock_compatible" }
}
```

The wire format is Salamander's, and `interop/` checks both directions
against `SalamanderPacketConn`. There is one deliberate difference. Salamander passes datagrams
of 8 bytes or fewer up to QUIC untouched (`salamander.go`, `n <= saltLen`),
while glamour drops them. In production, stock-compatible tracks should keep
using sing-quic's native `obfs`, because it already has a vectorised write
path. The spec exists to prove the model can express Salamander, and so
preludes can combine with it.

### 4.4 Gecko-compatible

```json
{
  "shaping": 1, "name": "gecko-compat",
  "key": { "kdf": "raw" },
  "framing": { "stages": [
    { "fragment": {
        "select": { "byte": 0, "mask": 128, "equals": 128 },
        "count": { "uniform": [2, 8] },
        "header": [
          { "name": "flag",    "bytes": 1, "kind": "const", "value": 128 },
          { "name": "msg_id",  "bytes": 1, "kind": "counter", "start": "zero", "advance": "per_message" },
          { "name": "idx",     "bits": 4,  "kind": "fragment_index" },
          { "name": "total",   "bits": 4,  "kind": "fragment_count" },
          { "name": "pad_len", "bytes": 2, "kind": "length", "of": "padding" }
        ],
        "pad": { "wire_size": { "uniform": [512, 1200] }, "fill": "random", "after": "header" },
        "reassembly": { "ttl_ms": 8000, "max_per_peer": 8, "max_total": 4096 }
    }},
    { "header": [{ "name": "salt", "bytes": 8, "kind": "random" }] },
    { "cipher": "blake2b256-xor", "salt": "salt" }
  ]}
}
```

Short-header packets don't match `select` and go through only the Salamander
stages, exactly as in `GeckoPacketConn.WriteTo`. The bandit can now vary
`wire_size` and `count`, which it can't do through sing-quic's two integers.

### 4.5 `utpshape`

```json
{
  "shaping": 1, "name": "utp-bt",
  "key": { "kdf": "sha256-prefix", "info": "warren/utpshape/v1 " },
  "framing": { "stages": [
    { "header": [
        { "name": "type",    "bits": 4,  "kind": "message" },
        { "name": "ver",     "bits": 4,  "kind": "const", "value": 1 },
        { "name": "ext",     "bytes": 1, "kind": "const", "value": 0 },
        { "name": "conn_id", "bytes": 2, "kind": "conn_id" },
        { "name": "ts",      "bytes": 4, "kind": "timestamp", "unit": "us", "epoch": "engine_start" },
        { "name": "ts_diff", "bytes": 4, "kind": "echo_delta", "of": "ts" },
        { "name": "wnd",     "bytes": 4, "kind": "const", "value": 1048576 },
        { "name": "seq",     "bytes": 2, "kind": "counter", "start": "random", "advance": "on_send" },
        { "name": "ack",     "bytes": 2, "kind": "echo", "of": "seq" }
      ],
      "messages": {
        "data":  { "value": 0, "payload": true },
        "state": { "value": 2, "payload": false },
        "syn":   { "value": 4, "payload": false, "conn_id": "recv" }
      },
      "conn_id": { "initiator_recv": "random", "send": "recv+1", "responder_send": "peer_conn_id" },
      "handshake": {
        "initiator": [{ "send": "syn", "before": "first_data" }],
        "responder": [{ "on": "syn", "reply": "state" }],
        "adopt_on": "data"
      },
      "unauthenticated_replies": "mimic"
    },
    { "cipher": "aes-256-ctr", "iv": { "header_bytes": [[2, 12], [16, 18]], "block_counter": 4 } }
  ]},
  "expect": { "overhead": 20, "class": "engine" }
}
```

`interop/` checks that it interoperates with `utpshape.Conn` in both roles,
including after a lost SYN, and `TestUTPHeaderSemantics` checks the fields'
meaning across a conversation. utpshape draws its IDs and clock internally,
so byte-identical vectors aren't possible. `adopt_on: data`
is utpshape's recovery path when a SYN is lost. Under `conn_id`, `adopt_on`
must name the data message: a control message can be lost or never sent,
and a responder that adopts only on one would never deliver the flow.

This spec has no `tag`, so any structurally valid SYN draws a STATE: fine for
warren P2P, where that is the cover. A VPS variant would add a 4-byte `tag` in
place of the constant `wnd` field and set `unauthenticated_replies: "silent"`;
uTP has no masquerade target (§5.1).

### 4.6 New: WebRTC-style cover (both families)

WebRTC carries STUN, DTLS and SRTP on one 5-tuple and tells them apart by the
first byte (RFC 7983). This spec sends a STUN Binding Request first and as a
keepalive, and frames QUIC as DTLS 1.2 `application_data` records:

```json
{
  "shaping": 1, "name": "webrtc-dtls",
  "key": { "kdf": "hkdf-sha256", "info": "glamour/webrtc-dtls" },
  "prelude": [
    { "when": "flow_start", "count": { "uniform": [1, 2] }, "gap_ms": { "uniform": [5, 30] },
      "content": { "stun_binding_request": {} } },
    { "when": { "periodic_ms": { "uniform": [15000, 25000] }, "while_active_ms": 60000 },
      "count": 1, "content": { "stun_binding_request": {} } }
  ],
  "framing": { "stages": [
    { "pad": { "wire_size": { "choice": [[0, 6], [1100, 3], [1200, 1]] }, "fill": "random",
               "length_field": "pad_len", "after": "header" },
      "header": [{ "name": "pad_len", "bytes": 2, "kind": "length", "of": "padding" }] },
    { "header": [
        { "name": "ctype",   "bytes": 1, "kind": "const", "value": 23 },
        { "name": "version", "bytes": 2, "kind": "const", "value": 65277 },
        { "name": "epoch",   "bytes": 2, "kind": "const", "value": 1 },
        { "name": "seq",     "bytes": 6, "kind": "counter", "start": "random", "advance": "on_send" },
        { "name": "len",     "bytes": 2, "kind": "length", "of": "payload" }
    ]},
    { "cipher": "aes-256-ctr", "iv": { "header_bytes": [3, 11], "pad": "key", "block_counter": 4 } }
  ]},
  "expect": { "overhead": 15, "class": "engine" }
}
```

Here `0` in `wire_size` means "don't pad". Known gap: there is no DTLS
handshake, so a classifier that tracks DTLS state would flag `application_data`
records with no handshake before them. A v1.1 `handshake` could replay fixed
ClientHello and ServerHello templates. That is safe only if the responder side
is tag-gated (§5.1), since otherwise the server answers unauthenticated
ClientHellos.

### 4.7 What the censors actually do

Two measurement studies describe the SNI-based QUIC censorship these specs
face:

- **China:** Zohaib, Zao, Sippe, Alaraj, Houmansadr, Durumeric and Wustrow,
  "Exposing and Circumventing SNI-based QUIC Censorship of the Great Firewall
  of China", USENIX Security 2025.
- **Russia:** Heitmann, Niere, Lange and Somorovsky, "On Russia's Early
  Introduction of QUIC SNI Censorship", FOCI 2026. These measurements are from
  March–April 2026.

| | GFW (China) | TSPU (Russia) |
|---|---|---|
| Inspects | only the first datagram of a UDP 5-tuple flow (60 s flow timeout): decrypts the v1 Initial and reads the SNI | v1 Initials anywhere in a flow, decrypting the same way: an Initial after other datagrams is still blocked for most domains (forum reports from 2023 described first-datagram-only inspection, which today's measurements don't show) |
| A datagram before the Initial | exempts the flow | does **not** exempt it for most domains; only 31 domain patterns show this "residual clearance" |
| Versions blocked | QUIC v1 only (matches the plaintext version bytes); **v2 passes** | QUIC v1 only; **v2 passes** |
| Ports | skips flows with source port ≤ destination port | all destination ports |
| Residual block | 180 s on (src IP, dst IP, **dst port**), from a short delay after the Initial | 420 s on the 4-tuple, starting at once; every packet resets the timer |
| Initial split across datagrams or CRYPTO frames | not reassembled (SNI slicing evades it) | not tested directly |
| Blocklist | its own, roughly 60% of the DNS list's size; includes the Hysteria project domain and users' custom Hysteria domains | the same as Russia's TLS blocklist |
| Active probing of QUIC endpoints | none reported | none reported |

What this means for specs and tracks:

- **Framing defeats both.** Every framing spec here (Salamander, Gecko,
  `utp-bt`, `webrtc-dtls`, `h3-tagged`) encrypts or replaces the plaintext
  v1 version field both parsers key on, so neither censor finds a ClientHello
  to read. Prefer framing specs for CN and RU tracks.
- **Preludes are China-only.** `pre-initial-junk` and quicprelude work against
  the GFW because it inspects only a flow's first datagram. They don't evade
  Russia's default behaviour. Seed the bandit's per-country priors with that
  rather than waiting for it to rediscover it.
- **QUIC v2 evades both today.** It is the cheapest single change and needs no
  framing: `transport.quic.versions` (§3.3), with servers accepting v2.
- **Low source ports can evade the GFW.** `transport.client_ports` binds the
  client's source port low; against a server port above it, the GFW skips the
  flow. That holds only when the port reaches the GFW unchanged: the GFW
  compares the source port it observes, and a NAT or carrier-grade NAT in
  between (common on mobile) may rewrite it to any port, possibly one above
  the server's. Without the knob, even an un-NATed iOS client (ephemeral range
  49152–65535) is exempt only against a server on port 65535. A high server
  port helps on its own, since NATs often map into high ranges too, but
  guarantees nothing.
- **Hop destination ports in China.** The GFW's residual block is keyed on the
  destination port, so hopping across server ports escapes it and changing
  only the source port doesn't. In Russia a new 4-tuple suffices.
- **Masquerade is insurance.** Neither censor actively probes QUIC endpoints
  today, so masquerade (§5.1) defends against a future capability, not a
  current one.

### 4.8 CircumVolve: evolved QUIC Initial strategies

Zohaib et al., "CircumVolve: Automated Discovery of Censorship Evasion
Strategies Using Large Language Models", ACM CCS 2026
(gfw.report/publications/ccs26/en, code at
github.com/alizohaib/ccs26-circumvolve) used LLM-guided evolution to build
QUIC Initials that evade SNI blocking. They tested against China, Pakistan and
Kazakhstan, but only the Initial (never a full handshake), and only against
Cloudflare's and Google's servers. The last column below is ours, from reading
the quic-go fork our servers run:

| Strategy | OpenGFW | 🇨🇳 | 🇵🇰 | 🇰🇿 | Cloudflare | Google | Stock sing-quic server | glamour (§3.4) |
|---|---|---|---|---|---|---|---|---|
| Reserved bits set to `11` | ✗ | ✓ | ✗ | ✗ | ✓ | ✓ | ✗ closes | `header`, engine |
| ClientHello split across CRYPTO frames | ✗ | ✓ | ✗ | ✗ | ✓ | ✓ | ✓ | `crypto`, client_only |
| ACK frame before the CRYPTO frame | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ closes | `ack`, engine |
| Decoy CRYPTO frame at a high offset | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ closes | `decoy`, engine |
| Dual ClientHello: real without SNI, SNI in a gapped decoy | ✓ | ✓ | ✗ | ✓ | ✓ | ✓ | ✗ closes | `decoy` with `client_hello` content, plus `transport.tls.sni: none` |
| SNI as fake punycode (`xn--` + hex) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | `transport.tls.sni: punycode_hex` |

Reading the evolved programs (`censorship-scenarios/QUIC-SNI-Blocking/
successful_programs/`) shows what two of the rows really do:
- **Dual ClientHello** puts the second ClientHello at offset
  len(first) + 10. That leaves a gap the server never fills, so the server's
  TLS stack never sees it. It is a decoy that happens to hold an SNI, not a
  second ClientHello.
- **The ACK row's "Google ✗"** matches quic-go's own check: an ACK for a
  packet the server never sent is a protocol violation.
- **The China evaluator** sent the Initial five times and looked for missing
  replies, because the GFW lets the offending packet through and drops later
  ones (§4.7).

What this changes for Lantern:
- **Splitting is already on.** The sagernet quic-go fork cuts the ClientHello
  in the middle of the SNI by default (`crypto_stream.go`), and its Chrome
  parrot applies Chrome's chaos protection instead (§8.1). The `crypto` and
  `ping` operations therefore add little against today's GFW. What they do
  add:
  - independence from the stack: photon, a stack with the cutting disabled,
    or a future quic-go;
  - randomised cut points in place of quic-go's fixed "middle of the SNI",
    which is itself recognisable;
  - a dimension the bandit can tune.
- **The `engine` operations are the new capability.** Only the decoy and ACK
  prefix beat Pakistan and Kazakhstan, which reassemble split ClientHellos.
  Both need the normalizer (§3.4).
- **This complements v2 and framing.** QUIC v2 and the framing specs already
  evade the GFW and the TSPU (§4.7). These strategies keep a genuine v1
  Initial that real servers accept, which helps where blocking keys on fully
  encrypted or unusual traffic. They also keep quic-go's ClientHello
  fingerprint away from the censor's parser.
- **Russia is untested.** The TSPU inspects Initials anywhere in a flow
  (§4.7), and none of these strategies were measured against it.
- **CircumVolve will emit specs.** §17 defines them: Geneva-style rules, a
  trigger and an action tree over a protocol layer's fields, compiled at
  runtime. It maps the evolved programs onto them (QUIC onto this engine;
  TLS, DNS and HTTP onto planned layers), says how the vocabulary grows, and
  sets the evaluator contract.

## 5. Safety

**Built-in caps.** These are compiled in. A spec's `limits` may tighten them
but never loosen them.

| Limit | Value | Why |
|---|---|---|
| Spec JSON size, as written and in canonical form, after defs expand (§17.3) / fields / stages / prelude rules | 16 KiB / 32 / 4 / 8 | keeps the parser and compiler cheap |
| Defs per spec / params per def / name length (§17.3) | 16 / 8 / 32 | keeps expansion small; a def's steps count toward its rule's caps |
| Rules per spec / steps per tree / tree depth / outputs per unit, not counting `inject`, which follows the prelude cap (§17.2) | 16 / 32 / 4 / 8 | keeps compiling and per-packet work bounded |
| Records a `tls.client_hello` `split` makes / TCP writes a `segment` makes / the message shaped (§17.6) | 8 / 16 / 16 KiB | a record split stays a few records; a write cut stays within the blocking cap; any record piece fits one record |
| quic.initial tree: growth / PINGs / fake ACKs / decoys (§17.2) | 32 bytes / 4 / 1 / 2 | the growth QUIC can be asked to leave; the normalizer's stateless bounds (§3.4) |
| `delay` per unit; blocking per write, total: the write's prelude `gap_ms`, its rules' gaps and delays, and any timer tick it waits out (§17.2) | 200 ms; 200 ms | it stalls quic-go's send loop or the TCP stream |
| Prelude datagrams per trigger | 16 | quicprelude `MaxRepeat` |
| Prelude datagrams / bytes per flow, and units any rule creates (§17.2) | 64 / 64 KiB | stops a bad spec from becoming a flood |
| `periodic_ms` minimum | 1000 ms | battery and radio (§10) |
| Framing overhead (header bytes + tags) | 32 for QUIC transports (warren's `hy2` refuses more) | IPv6 minimum MTU (§6) |
| Padding ceiling plus framing overhead | 1232 unless DF-verified PMTUD | IPv6 minimum MTU (§6) |
| Wire datagram | 2048 | matches sing-quic `geckoMaxOnWireSize` |
| Fragments per packet | 8 | Gecko's limit |
| Reassembly bytes | 1 MiB server, 64 KiB client | GOMEMLIMIT |
| Peers per server socket | 4096 (server config may raise this to 65536) | utpshape `maxPeers` |
| Replies | ≤ 1 per received datagram, ≤ its length, 10/s per source IP | no amplification |

**No amplification or reflection.** The only server-originated datagrams the
engine creates are `responder` replies. The compiler checks that each reply is
no larger than the smallest datagram that can trigger it: uTP's STATE (20 B)
answers a SYN (20 B), a ratio of 1.0. At run time a per-source token bucket
bounds the rate. Specs that use `unauthenticated_replies: "mimic"` still
answer anyone, as a real uTP stack would. That makes them a scanning oracle
(any SYN to the port draws a STATE), though not an amplifier. Masquerade
forwarding (§5.1) is the one path where a server relays bytes it did not
create; it has its own budgets, and it adds no amplification beyond what the
target itself would send.

**State only after validation.** A server allocates peer state, a reassembly
slot or a reply only after the datagram passes these checks: `const` fields
match, lengths are in bounds, and the `tag` verifies if the spec has one.
utpshape today creates state for any datagram with the right version nibble
(`peer()` runs before any check). Peer state is a fixed-size struct of 128
bytes or less, so 4096 peers cost about 0.5 MiB. When the table is full, the
least recently used peer is evicted. The table is sharded by peer hash rather
than sitting behind one mutex: utpshape's single `c.mu`
(`utpshape.go:172,224`) is a contention point when one server socket carries
thousands of flows.

**Malformed input is dropped silently.** On a served flow, or on any flow
when no masquerade is configured, the engine logs nothing per packet and never
sends an error to the peer. Only counters change (§14).

**A client that can't compile a track's spec loses that track entirely.** This
holds for every class. There is no fallback to plain hysteria2, because an
unshaped flow is worse than no flow:

- For `engine` specs the connection can't work anyway.
- For `client_only` and `stock_compatible` specs, sending plain hysteria2 where
  the track was meant to evade inspection gets the flow blocked, and may flag
  the server IP for every other user of it.

The scope matters. sing-box fails the whole `box.New` if any outbound
constructor returns an error, which would take down every track, not just the
broken one. So `hysteria2x.NewOutbound` must not return the compile error. It
builds a dead outbound whose `DialContext` and `ListenPacket` always return
that error, and urltest and the selector route around it. The outbound never
dials unshaped.

lantern-cloud keeps broken specs from reaching anyone. It runs
`glamour.Compile` (the same code the clients and VPSes run) when a track or
experiment is created or mutated, and rejects the change on error, so a broken
spec never reaches a VPS. At assignment it gives a track only to clients whose
advertised `glamour_v1.N` is at least `Program.Level()` (§8.4). A client-side
compile failure should therefore only happen through a bug or skew, and the
dead outbound makes it visible in the client's outbound health.

### 5.1 Unauthenticated datagrams and masquerade

An active prober sends datagrams to a server port and watches the reply. A
port that answers nothing is unremarkable but uninformative, a port that
answers a uTP SYN on 443 is odd, and a port that answers exactly like a real
HTTP/3 site is the best cover. So `engine`-class servers pick one of three
behaviours for datagrams that fail authentication:

| Where | Configured | Behaviour |
|---|---|---|
| VPS inbound | `masquerade` endpoint set | forward the flow to the target and relay its replies back |
| VPS inbound | no masquerade | silence (drop); `mimic` only if the inbound opts in |
| warren P2P | always | `mimic`: answer like a real uTP stack, as a BitTorrent peer would |

This is hysteria2's HTTP/3 masquerade and REALITY's forwarding moved down to
the datagram layer: glamour forwards before QUIC sees anything, so the prober
completes a handshake with the real site and gets its certificate.

**Classification.** The server keeps a flow table keyed by the client's
address and port. A new flow is pinned to **serve** only by a fresh tagged
`flow_start` prelude (an opener): its `const` fields, length and `tag` check
out, its timestamp is within the replay window, and its tag hasn't been seen
(see the rules below). Anything else from an unknown address, including a framed
datagram that decodes, pins the flow to **forward**, because it could be a
replay of a packet some client sent. A flow is classified
once. A forwarded flow is never promoted to served when a valid datagram later
arrives on it, and a served flow is never demoted; it is dropped and
re-classified only after its idle timeout. Switching mid-flow would let a
prober learn which datagrams the spec accepts. A legitimate client loses
nothing, because it opens a new source port (sing-quic does on every hop) and
its first datagram classifies correctly. Compiler rules make the decision
sound:

- The spec must carry a `tag` on every datagram. Without one, a prober that
  copies a header verbatim is served, QUIC silently drops the garbage, and
  the difference between "silence" and "real-site reply" becomes an oracle.
- Preludes must be tagged too (`template` content with a `tag` field). A
  random-content prelude can't be told from a probe, and as the first datagram
  it would pin the client's own flow to forward. Specs with untagged preludes
  can't be used with masquerade.
- Every datagram that can open a flow (the outermost header, and each tagged
  prelude) must carry a unix-epoch `timestamp` (s or ms, at least 32 bits).
  Otherwise a prober could capture a client's opening datagram, replay it
  from its own address, be served, and so tell the server from the site it
  imitates. A new flow's first datagram is served only if its timestamp is
  within `replay_window` (default 2 min) of the server's clock and its tag is
  not in a replay cache. The cache keeps two generations of 2 × window and is
  capped (65,536 tags by default). A replayed, stale or over-cap datagram
  pins its flow to forward. The timestamp must take at least a century to
  wrap (seconds with 32 bits, milliseconds with 42), or a captured opener
  would look fresh again once the cache had forgotten it.
- Under masquerade, only a fresh opener opens a flow. A framed datagram or
  a non-opener prelude from an unknown address is forwarded, because it
  could be a replay of a packet some client sent, whose tag was never
  recorded. Every opener's tag is recorded, including extra openers on a
  served flow, so none can be replayed. Non-opener preludes never admit a
  flow, so they need no record and can't crowd openers out of the cache.
  The spec must send an opener at every flow start, and every opener
  template must differ from every non-opener template in some `const` bit,
  so the server can tell them apart.
- A served client evicted from a full peer table, or idle past `PeerIdle`,
  is served again on its next authenticated datagram rather than forwarded.
  Re-admission is by address, which is safe: a prober spoofing that address
  sends any replies to the real client, not to itself.
- Residual risk: an attacker on the path who captures a client's prelude,
  drops it before it reaches the server, and replays it from its own
  address is served, since the server never saw the original. Only binding
  the tag to the sender's address would stop this, and a client behind NAT
  doesn't know its public address (§15 q2). A client whose
  opening prelude is lost is forwarded on that socket, and recovers on its
  next one (sing-quic opens a new socket per port hop).

**Data path.** Each forwarded flow gets its own connected UDP socket to the
target, from an ephemeral port. The kernel demuxes the target's replies per
flow and the target sees what looks like a client behind NAT. The relay writes
replies back through the listening socket to the client's address. A shared
upstream socket demuxed by QUIC connection IDs would save fds, but it ties the
relay to parsing the outer protocol, so v1 uses per-flow sockets and bounds
them:

| Limit | Default | Why |
|---|---|---|
| Forwarded flows per inbound | 1024 | one fd and one reader goroutine each, ~10 MiB total |
| Forwarded flows per source /24 (v4) or /56 (v6) | 8 | one prober can't take the table |
| Idle timeout / hard lifetime | 30 s / 5 min | matches typical HTTP/3 idle timeouts |
| New forwarded flows per source | 2/s, burst 8 | rate-limits scanning |
| Forwarded bytes, all flows | 4 Mbit/s each way (deficit budget, at least 16 KiB/s; replies over 2048 bytes dropped) | masquerade never eats proxy capacity |

The inbound checks at startup that `RLIMIT_NOFILE` covers the cap. A full
table evicts the least recently active forwarded flow, never a served one.
Over a limit, datagrams are dropped, as an overloaded real server would.

**Abuse and safety.** UDP sources can be spoofed, so the relay must not
become a reflector toward a spoofed victim or a flood toward the target:

- **Byte budget before return routability.** Until a flow proves the client
  can receive at its address, the relay sends the client at most k times the
  bytes it has received from it, default k = 3, never more. A QUIC target
  already holds itself to 3× before address validation (RFC 9000 §8.1), but
  that limit counts bytes from the relay's address; the relay enforces it
  again toward the real client so it adds nothing on top. A smaller k is safer
  but truncates the target's first flight and is itself a distinguisher. For
  `quic` outer specs the flow is validated when the client sends a datagram
  whose Destination Connection ID matches a connection ID the target issued in
  a relayed reply. The relay reads that from the version-independent long
  header (RFC 8999), which a spoofer never sees.
- **Rate limits.** The per-source flow and rate limits and the global
  bandwidth cap above apply to both directions.
- **Only the configured target.** The destination comes from inbound config
  and is resolved by the server, never taken from packet contents such as an
  SNI. The inbound refuses targets that resolve to loopback, private,
  link-local or the server's own addresses.

**Choosing a target.** The target must speak the outer protocol the spec puts
on the wire, or the masquerade gives itself away:

- `quic`: a real HTTP/3 site on UDP 443 that accepts QUIC v1. It should be
  operated by someone who tolerates the traffic (a large CDN), and ideally
  hosted near the VPS so the relay hop adds little latency.
- `dtls`: there is no obvious public target in v1 (a TURN-over-DTLS server is
  a candidate for later).
- `utp` and `opaque`: no natural target. A random port 443 host doesn't run a
  uTP stack. These specs use silence on VPSes, or `mimic` if the inbound opts
  in and accepts being a scanning oracle.

The compiler enforces this. `Program.Masquerade()` reports whether masquerade
is allowed: the outer protocol must be `quic`, every datagram and prelude must
be tagged, and the class must be `engine`. lantern-cloud rejects a track that
sets a masquerade endpoint for a spec where it isn't allowed. The compiler
also checks that the declared `outer` matches the outermost header's leading
bits (for `quic`, the long/short header form and fixed bit), so a spec can't
claim QUIC while emitting something else.

The target is deployment config, not part of the spec. Rotating targets
doesn't change the spec hash, and so doesn't create a new bandit arm.

## 6. MTU and overhead accounting

A path at the IPv6 minimum MTU carries 1280 − 40 − 8 = **1232** bytes of UDP
payload. QUIC requires client Initials to be at least **1200** bytes. A framing
spec adds overhead O to every datagram, the Initial included, so it is safe at
the IPv6 minimum only if O ≤ 32. utpshape (20), Salamander (8) and the WebRTC
spec (15) fit, and warren's `hy2.Shaper` adapter refuses anything larger.
Injection adds no overhead to QUIC datagrams. Fragmentation splits the
Initial and so could in principle exceed 32, but `hy2.Shaper` has no way to
declare fragmentation today; supporting it would need that declaration and a
matching exemption in `hy2`'s validation.

`Program.QUICHints()` sets the sing-quic `QUICOptions`:

- `InitialPacketSize` = clamp(1232 − O − G, 1200, 1452 − O − G), where G is
  the most an `initial` rewrite or a `quic.initial` rule (§17.2) can grow an
  Initial (§3.4), and for specs with framing at most the wire cap less O. This generalizes the
  hard-coded 1200 in `transport/hy2/hy2.go`.
- `DisablePathMTUDiscovery` = !DF, or, for specs with framing, the wire cap
  less O can't carry quic-go's 1452-byte probes (a probe would then fail
  fatally, not as loss). Unframed QUIC packets aren't held to the wire cap. When the engine wraps a socket, it sets
  Don't-Fragment on the socket underneath, the way utpshape's `df_*.go` files
  do. On the client the socket comes from sing-box's dialer, so the engine finds
  the `*net.UDPConn` by unwrapping with `N.Upstream`/`common.Cast`.

This matters more than it looks. In the sagernet quic-go fork, a conn without
`syscall.Conn` gets `basicConn{supportsDF: true}` (`sys_conn.go:70-74`): the
fork *assumes* DF is set and keeps PMTUD on. If DF actually failed, oversized
probes would be fragmented, look successful, and push packet sizes up until
the path black-holes them. So the hint must be applied explicitly every time.

With DF set, PMTUD measures the real path including the overhead: a probe of
size S succeeds only if S + O fits. Padding obeys one rule: **a padded datagram
never exceeds the largest inner datagram seen on the flow plus O**. That
largest size tracks quic-go's current PMTU estimate, so padding can't create
datagrams the path hasn't been shown to carry. Small packets can still be
padded up to that size.

## 7. Compilation model

```go
package glamour

func Parse(specJSON []byte) (*Spec, error)                 // strict: unknown fields are errors
func Compile(s *Spec, o CompileOptions) (*Program, error)  // all validation happens here

type Program struct{ /* immutable; safe to share across flows and goroutines */ }

func (p *Program) Class() Class              // ClientOnly | StockCompatible | Engine
func (p *Program) Level() int                // minimum client feature level (§8.4)
func (p *Program) MaxOverhead() int
func (p *Program) Hash() [32]byte
func (p *Program) QUICHints(df bool) QUICHints
func (p *Program) Outer() Outer              // QUIC | DTLS | UTP | Opaque
func (p *Program) Masquerade() bool          // forwarding allowed for this spec (§5.1)

type Role uint8 // RoleClient, RoleServer, RolePeer

type Env struct {
	Key   []byte
	Seed  *[32]byte        // nil means crypto/rand; tests pin it
	Clock func() int64     // monotonic ns; tests pin it
	Role  Role
}

// Adapters. Both are thin layers over the sans-IO Flow below.
func (p *Program) WrapConn(c net.Conn, e Env) (net.Conn, error)                          // client: one peer
func (p *Program) WrapPacketConn(pc net.PacketConn, e Env, l ServerLimits) (net.PacketConn, error) // server or P2P

// ServerLimits carries the peer-table caps plus the unauthenticated policy:
// Masquerade *MasqueradeConfig (target and §5.1 budgets) or Mimic bool.
// WrapPacketConn errors if Masquerade is set and p.Masquerade() is false.

// Flow is the sans-IO core: one per peer, with no goroutines and no I/O.
type Flow interface {
	// Encode appends the wire datagrams for pkt to out, preludes first.
	Encode(out *Batch, pkt []byte, now int64) error
	// Decode undoes the framing of dgram in place. ok=false means drop.
	// reply, if non-nil, is the single permitted response datagram.
	Decode(dgram []byte, now int64) (payload, reply []byte, ok bool)
	// Timers returns the next periodic-injection deadline, or 0.
	NextTimer() int64
}
```

**Ops, not closures, and not a VM.** Each stage compiles to a fixed
`[]op{kind, off, width, bits, arg, ref}` that a `switch` loop walks. Closures
would run just as fast, but they are opaque. An op slice can be printed in
`glamour explain spec.json`, diffed, fuzzed, and analysed statically. That
analysis is what proves the overhead, reply-size and state bounds above. A
general bytecode VM with branches or loops would make those bounds undecidable,
so v1 has none. Every per-packet path is straight-line apart from message
dispatch.

**No allocation on the hot path.** The guarantee is
`testing.AllocsPerRun == 0` for `Encode` and `Decode`, except fragment
reassembly and the rewrite of a client's Initials (§3.4), which derives that
Initial's keys. Concretely:

- Header, padding and cipher are fused into one pass that copies the QUIC
  payload into the outgoing buffer. That copy has to happen anyway, because the
  header can't be prepended in place.
- The engine runs its own CTR mode over a per-flow scratch block.
  utpshape calls `cipher.NewCTR` on every packet (`utpshape.go:131`), which
  allocates. Salamander allocates through `append(password, salt...)` and
  `buf.NewSize`.
- Buffer pools hold 2 KiB entries, matching the wire cap. utpshape's pool
  entries are 64 KiB (`maxDatagram`).

**Randomness.** Each flow gets a ChaCha8 PRNG (as utpshape does) seeded from
`crypto/rand`, or from `Env.Seed` in tests. Tests become byte-exact and
reproducible, and production never makes a `getrandom` call per packet. Values
that both ends must agree on, such as keys and tag keys, come from `Env.Key`
through the spec's `kdf`, never from the PRNG.

## 8. Integration

### 8.1 Client: lantern-box `hysteria2x` outbound

`Hysteria2XOutboundOptions` gains one field:

```go
Shaping *ShapingOptions `json:"shaping,omitempty"` // {"spec": {...}, "key": "<base64>"}
```

`pre_initial_junk: true` becomes sugar for the §4.1 spec, so existing configs
keep working. `NewOutbound` compiles the spec, applies `Program.Transport(df)`
over `ClientOptions` (QUIC options, Brutal rates, BBR profile, hop interval,
Chrome parrot, QUIC versions), binds its UDP source port within
`client_ports` when set, and wraps the dialer the way `junkDialer` does today.
QUIC versions need a small patch below lantern-box: sing-quic's `QUICOptions`
has no version list, so it needs a field passed to quic-go's `Config.Versions`
(quic-go opens with the first entry). Servers need nothing. The sagernet fork's
`SupportedVersions` is `[v1, v2]`, so a stock inbound already accepts v2.

What the stack already does, as of `quic-go v0.61.0-sing-box-mod.7` (Hysteria
2.6–2.13 ships the same):
- **SNI slicing** (`sni.go`) is on by default and evades the GFW on its own
  (§4.7).
- **Chrome Initial parroting** (`ChromeParrot`) includes Chromium's "chaos
  protection" (`packet_packer_chaos.go`): CRYPTO data cut into shuffled frames
  with PING, which also hides quic-go's own Initial fingerprint. sing-quic
  exposes it, and sing-box 1.14 parses `disable_chrome_parrot`, but `hysteria2x`
  drops it today.
- **ECH** is available through sing-box's TLS options.

So the first lantern-box task, before any glamour wiring, is passing through
the hysteria2 options `NewOutbound` drops (`QUICOptions`, `HopIntervalMax`,
`BBRProfile`, `DisableChromeParrot`), all of which sing-box 1.14 already
parses. `DialContext` returns `prog.WrapConn(conn, env)`. Port hopping works
unchanged, because sing-quic calls the dialer once per hop.

### 8.2 Server: new lantern-box `hysteria2x` inbound

The inbound is a copy of sing-box's hysteria2 inbound that calls
`prog.WrapPacketConn(udpConn, …)` before `Service.Start`. That is the same
approach the outbound already takes, so sing-box stays unforked. One sing-quic
gap needs upstreaming. `Service.Start` turns off Version Negotiation and
stateless resets only when *its own* obfs is set (`service.go:172-175`). An
externally wrapped listener still emits them. They come out framed, but they
still answer probes. So we need a small upstream PR adding
`ServiceOptions.ObfsExternal bool`, or a `PacketConnWrapper` hook. Until it
lands, a two-line patch carried in `getlantern/sing-box-minimal`'s dependency
graph covers it.

The inbound's options carry the spec, key and, optionally, the masquerade
target and its budgets (§5.1):

```jsonc
"shaping": {
  "spec": { /* ... */ }, "key": "<base64>",
  "masquerade": {                       // optional; engine class, outer "quic" only
    "server": "h3.example.net:443",     // resolved by the server, re-resolved every 5 min
    "max_flows": 1024, "max_flows_per_source": 8, "idle": "30s", "lifetime": "5m",
    "new_flows_per_source": "2/s", "bandwidth": "4mbps", "amplification": 3
  },
  "unauthenticated": "silent"           // used when masquerade is absent; or "mimic"
}
```

Masquerade lives only in the inbound. Clients never see the target.

The inbound also counts preludes even for `client_only` specs: datagrams that
arrive on a new 4-tuple before the first parseable Initial. With that counter
the server can measure whether preludes survive the path (§14).

### 8.3 lantern-cloud

`protocol_opts` is a flat `map[string]string` that merges onto
`default_protocol_opts`. Nested sing-box knobs live inside the
`serverOpts`/`clientOpts` JSON strings, and the mutation code warns that such
knobs must be **mirrored** in both documents, or every dial fails
(`experiment/mutation.go`, header comment). Shaping has to match on both ends
by definition, so it gets a **single flat key**:

```json
{
  "serverOpts": "{\"inbounds\":[{\"type\":\"hysteria2\", ...}]}",
  "clientOpts": "{\"outbounds\":[{\"type\":\"hysteria2x\", ...}]}",
  "shaping":    "{\"shaping\":1,\"name\":\"h3-tagged\",\"outer\":\"quic\",...}",
  "shaping_masquerade": "{\"server\":\"h3.example.net:443\"}"
}
```

`shaping_masquerade` is optional and server-only: pcfg copies it into the
inbound's `shaping.masquerade` and never into the outbound. Budgets default to
the §5.1 values, and the key may override them only downward.

The changes:

- **Validation** when a track or experiment is created or mutated:
  `glamour.Compile`. lantern-cloud imports the glamour module directly, so it
  runs exactly the compiler the clients and VPSes run. A failure rejects the
  change. If `shaping_masquerade` is set, `Program.Masquerade()` must be true
  and the target must not resolve to a private or loopback address.
- **Assignment:** a track with a `shaping` key goes only to clients whose
  `glamour_v1.N` is at least `Program.Level()` (§8.4). There is no unshaped
  variant to hand anyone else.
- **pcfg injection:**
  - The launch path writes the spec into the first inbound and switches the
    inbound type to `hysteria2x` when `Class()==Engine`.
  - `servingInboundType` (`singbox_tls.go:107`) learns the same rule.
  - The connect path (`pcfg.go:803-812`, alongside `ApplyCredentials` and
    `pinServerCert`) writes the same block into the outbound.
  - A per-route shaping key is generated alongside the other route credentials
    and stored in the launch config, so both ends agree. The key is per route,
    not the fixed experiment constant used for Salamander (`obfsSalamanderPassword`).
- **Ports and names for CN and RU tracks** (§4.7):
  - Put CN server ports at or above 61000, with port-hopping ranges spanning
    several destination ports.
  - Pick SNIs off the QUIC blocklists for tracks whose spec is `client_only`,
    or use certificate pinning with an innocuous SNI as warren does. Framing
    specs hide the SNI, so they need neither.
- **Image gate:** tracks in the `Engine` class require a `docker_image_ref` new
  enough to include the inbound. This is checked the same way
  `RequiresSingboxImage` is.

### 8.4 Versioning and compatibility

Old clients must never receive a `shaping` field. sing-box decodes typed
outbound options with `UnmarshalContextDisallowUnknownFields`
(`sing/common/json/badjson/merge_objects.go:54`), so an unknown key fails
the parse. Gating on `supportedProtocols` isn't enough, because old and new
clients both advertise `hysteria2x`. Instead we use the capability mechanism
that already exists, `cf.Capabilities`. radiance advertises its capabilities
in `config/fetcher.go:95`. `track.go:1316` already gates spark tracks on
`CapabilityTransportModules` the same way.

- The client advertises one monotonic capability, `glamour_v1.N`, where N
  is the highest feature level its glamour build supports. Level 1 is
  §3–§16. Rules (§17) are level 2, and each later vocabulary entry, such as
  `ip_ttl` or a DTLS handshake template, gets the next level when it ships
  (§17.3).
- `Program.Level()` computes the lowest level a spec needs. lantern-cloud
  assigns a track only if the client's N ≥ level. glamour owns the token's
  format: a client advertises `glamour.Capability`, and the server reads N
  with `glamour.ClientLevel`, which compares levels as numbers and counts
  only canonical tokens. Clients that predate the
  capability advertise nothing and are excluded, which is the safe direction.
- A major version change (`"shaping": 2`) means a new capability family.
  Inside a major version, fields are only ever added.

The diagram shows one track's spec moving through this pipeline:

```mermaid
sequenceDiagram
    autonumber
    participant DB as track row<br/>protocol_opts
    participant API as lantern-cloud<br/>pcfg.go
    participant VPS as lantern-box<br/>hysteria2x inbound
    participant R as radiance<br/>fetcher.go
    participant LB as lantern-box<br/>hysteria2x outbound

    Note over DB: shaping = spec JSON, flat key<br/>validated by glamour.Compile at track create
    API->>VPS: launch config, serverOpts inbound<br/>plus shaping block, per-route key<br/>and optional masquerade target
    Note over VPS: compile spec, wrap UDP listener<br/>then hysteria2.Service.Start<br/>untagged flows go to the masquerade target
    R->>API: /config-new with capabilities<br/>glamour_v1.N
    Note over API: track.go filter: spec level ≤ N<br/>else track not assigned
    API-->>R: clientOpts outbound with the same<br/>shaping block and key
    R->>LB: sing-box options
    Note over LB: compile spec, on failure the outbound<br/>is built dead, not the whole box
    LB->>VPS: UDP via glamour conn under sing-quic
```

## 9. Performance

### 9.1 The problem

| Mode (hysteria2, loopback, one connection) | MB/s |
|---|---|
| plain QUIC | 200 |
| uTP-shaped | 124 |
| Salamander | 109 |

Loopback is CPU-bound. Shaping itself costs 243 ns per 1200-byte packet. Most
of the gap comes from syscalls: a wrapped socket loses quic-go's batched reads
(`recvmmsg`) and GSO writes. On phones every mode is limited by the link, not
the CPU, so this matters for **servers**.

### 9.2 A correctness trap first

In the sagernet quic-go fork (v0.61 mod), *every* optimization keys off
`syscall.Conn` alone (`sys_conn.go:38-41`, "a conn only needs to implement
syscall.Conn"). Once it has the fd, `oobConn.WritePacket` writes with
`unix.SendmsgN` directly on the fd (`sys_conn_oob.go:460-515`). Reads go
through `ReadBatch` on the fd too, unless the conn itself implements
`batchConn` (`:247-252`). Here is how that breaks shaping: if a glamour conn
embeds `*net.UDPConn`, `SyscallConn` gets promoted, and quic-go sends
**unshaped packets that bypass the wrapper entirely**. The handshake can even
succeed, so nothing visibly fails. quicprelude's comment warns about the same
thing for older quic-go. So the rule is that glamour conns never expose
`syscall.Conn`, and a test asserts it for every adapter.

### 9.3 Ways to get batching back

1. **Write and read hook in the quic-go fork (recommended for servers).** Add
   an interface that `wrapConn` checks, alongside the existing
   `IOActivityConn` hook. That hook is a precedent: the fork already accepts
   callbacks on the fd path. The new interface would be
   `ShapeSegments(dst, b []byte, seg int, addr) (out []byte, outSeg int)` plus
   an in-place `UnshapeBatch(ms []ipv4.Message)` after `ReadBatch`. Specs with
   a fixed overhead, no padding and no variable header tail (utpshape,
   Salamander) keep GSO, since the
   segment size simply grows by O. Specs with variable size can't use GSO
   (every segment except the last must be the same size), so they fall back to
   `sendmmsg` through the existing `segmentWriter`. This needs either an
   upstream PR to sagernet/quic-go or a getlantern fork with a `replace`.
2. **SO_REUSEPORT sharding (no fork, do first).** The inbound opens N sockets
   with `SO_REUSEPORT` and runs N `hysteria2.Service` instances with the same
   users. The kernel hashes each 4-tuple to one socket. That is *not* stable
   for a QUIC connection whose tuple changes: sing-quic's port hopping keeps
   one QUIC connection across hops (`HopConn` only swaps the underlying UDP
   socket), and NAT rebinding changes the client's tuple too. A changed tuple
   can hash to a Service that doesn't own the connection, which then drops or
   resets it. So sharding needs connection-ID-aware dispatch (route by
   destination connection ID to the owning Service) or shared connection
   ownership, or must be limited to tracks without port hopping, accepting
   that NAT rebinding breaks the connection. It doesn't reduce syscalls, but
   it spreads them across cores, which is what a busy VPS needs.
3. **Cheaper per-packet work.** Fused copy and transform, no allocation, and
   no `crypto/rand` per packet (§7). This mostly helps the Salamander-class
   path.

Rejected: shaping in eBPF/tc on the server. It would be Linux-only and
server-only, and keys would have to cross into the kernel. That is a lot of
complexity for a gap that option 1 closes.

## 10. iOS Network Extension

The extension's limit is about 50 MB before jetsam kills it. radiance sets
`GOMEMLIMIT=40MB`, and sing-box shares that budget. The engine's share is
small and fixed:

- **Memory.** A `Program` is 16 KiB or less. Per-flow state is 128 B or less.
  The buffer pool holds 2 KiB entries. Client reassembly is capped at 64 KiB.
  A client has a handful of flows, so the total is well under 1 MB. The engine
  starts no goroutines per flow. One timer goroutine per engine drives
  periodic injection, and it parks when no flow is active.
- **Radio and battery.** Periodic injection wakes the cellular radio. That is
  why there is a 1 s minimum and why `while_active_ms` (≤ 60 s) is mandatory:
  an idle tunnel goes quiet. The compiler rejects a periodic rule without it.
- **CPU.** AES-CTR runs on ARMv8 AES instructions. BLAKE2b once per packet
  (Salamander-class) is fine at the packet rates a phone sees.
- **Receive windows** stay capped through `QUICOptions` (1 MiB stream,
  2.5 MiB connection), as in `transport/hy2`. glamour doesn't change them.

## 11. Warren reuse (P2P)

warren's punched sockets carry hysteria2. With glamour, the uTP spec (§4.5) is
compiled into warren as the default. glamour ships an adapter implementing
`hy2.Shaper` (and `DontFragmenter`), and warren sets `Options.Shaper` to it
instead of `UTP{}`; nothing else in `transport/hy2` changes. P2P has its own needs:

- **Peers are equal.** `RolePeer` takes initiator or responder from signaling:
  the side that called `Connect` initiates. If both sides send SYN at once
  during punching, the spec needs a tie-break. v1: the lower `conn_id` wins,
  and the other side adopts it, the same path as `adopt_on: data`.
- **There is no stock server.** Every P2P spec is effectively `engine` class.
  Injection specs barely matter, because there's no SNI-inspecting
  middlebox model between peers.
- **Sockets.** Today warren's DHT runs on its own socket (`driver.Node`), and
  each connection gets a fresh data socket (`endpoint.prepare`) that carries
  the punch's KRPC pings and then the shaped hysteria2 traffic. So it's the
  *data* socket that mixes KRPC and uTP-shaped datagrams, as libtorrent's
  shared socket does. Leftover punch-control datagrams (first byte `d`) that
  arrive after handoff must be dropped, as `utpshape` does, not delivered.
  Moving the DHT onto the same socket as the data path would need a real
  demultiplexer and reply path, and isn't planned.
- **Punch probes.** Probes can be the spec's own `syn` message, so the first
  datagrams on a flow already match the cover.
- **Keys and agreement.** The key comes from `hy2.FromSecret`. A signaling
  record lists the spec hashes the peer supports. Peers pick the first one
  they share and fall back to the built-in uTP spec.
- **Replies.** `unauthenticated_replies: "mimic"`, because a BitTorrent peer
  answers SYNs. There is no masquerade target in P2P, and none is needed
  (§5.1).

## 12. Alternatives rejected

- **Keep the one-offs and add knobs.** Every new idea becomes another option
  struct, another server change and another lantern-cloud mirror rule.
  `pre_initial_junk`, quicprelude and Gecko's sizes are already three variants
  of one thing.
- **WATER/WASM stages.** lantern-box already ships WATER, and it is maximally
  flexible. It is the wrong tool on the per-packet QUIC path:
  - every packet crosses into WASM;
  - a wazero runtime per transport costs megabytes inside a 40 MB budget;
  - delivered code can't be checked statically for the amplification and state
    bounds in §5.

  A v2 `wasm` stage could serve as an escape hatch, behind its own capability
  level.
- **A general bytecode VM.** It undoes the static guarantees, as explained in
  §7.
- **Spec inline in `clientOpts` and `serverOpts`.** The two copies drift, and
  the mutation code already documents that failure mode. A single flat key
  with pcfg injection avoids it.
- **Fail open on compile errors.** Unshaped evasion traffic gets blocked and
  can burn a server IP (§5).
- **Delaying real QUIC packets (timing shaping).** It fights BBR and Brutal
  pacing and congestion control. v1 times only the injected datagrams.

## 13. Testing

- **Equivalence:**
  - utpshape spec vs `utpshape.Conn`, Salamander spec vs
    `SalamanderPacketConn`, Gecko spec vs `GeckoPacketConn`: interop in both
    directions against the stock implementations (`interop/`). Byte-identical
    golden vectors are not possible, because the stock implementations draw
    randomness and time internally. `TestUTPHeaderSemantics` checks the uTP
    fields' meaning instead: sequence numbers, acks, connection IDs and
    timestamp differences.
  - junk spec: `TestStockServerNeverAnswersJunk`.
  - quicprelude spec: outline-sdk's `mayCarryClientHello` vectors.
- **Properties** over the spec corpus and over specs generated from the
  grammar:
  - `Decode(Encode(x)) == x`.
  - Wire length ≤ max(len(x), padding ceiling) + `MaxOverhead` (framing
    overhead; see §3), and exactly len(x) + `MaxOverhead` for specs without
    padding or a variable tail (§17.3), whose shorter draws make it less.
  - Replies ≤ 1 per received datagram and no longer than it.
  - `AllocsPerRun == 0`.
- **Fuzzing:** `go test -fuzz` on `Parse` and `Compile` with arbitrary JSON:
  no panics, and every compiled program respects the caps. The same on `Decode`
  with arbitrary datagrams: no panic, no state allocated before validation, and
  memory stays bounded.
- **Classification:** `TestWiresharkSeesUTP` becomes a generic harness. A spec
  may include `"test": {"tshark": {"prefs": ["bt-utp.enable:TRUE"], "expect":
  "BT-uTP"}}`. A negative check runs `-d udp.port==P,quic` and asserts tshark
  does *not* decode QUIC for `engine`-class specs.
- **Throughput:** each corpus spec becomes a row in `transport/hy2`
  `TestThroughput`. CI tracks the table so a regression in any spec shows up.
- **Interop:** lantern-box `test/e2e` `TestHysteria2X` against a stock inbound
  for every `client_only` spec, and against the new inbound for `engine` specs.
- **Memory:** a server soak with 4096 peers checks the heap stays bounded. A
  client heap-delta test runs under `GOMEMLIMIT=40MiB`.

## 14. Bandit and telemetry

**Arms.** A challenger track is one spec. The arm's identity is the spec hash,
which plugs into `VariantHash`. A new mutation target, `TargetFlatKey
"shaping"`, takes values of two kinds:

- whole specs from a curated library;
- JSON-pointer edits inside the spec over small curated domains, such as
  prelude `count ∈ {1,2,3}`, `version ∈ {reserved, draft}` and Gecko
  `wire_size ∈ {[512,1200],[900,1300]}`.

These follow the existing `tlsFragValues` pattern. Continuous parameters would
multiply the number of arms, so there are none. Axes that change an `engine`
spec affect the server and are marked that way, per mutation.go's guidance.
Axes for `client_only` specs are low risk.

**Measure on the server, not the client.** Lantern avoids client-side
telemetry that could identify users. The inbound exports counters through the
existing server OTel pipeline, labelled only by track, spec hash and
server-side GeoIP country and ASN (no IPs are stored):

- `glamour.datagrams{result=ok|malformed|tag_fail|evicted|reassembly_drop}`
- `glamour.preludes_seen`: datagrams that arrive before the first Initial on a
  new 4-tuple. It shows whether preludes survive the path, even for
  `client_only` specs.
- `glamour.funnel{stage=first_datagram|handshake_msg|quic_initial|quic_established|hy2_auth}`
- `glamour.peers_active`, `glamour.replies{dropped_rate_limit}`
- `glamour.masquerade{event=flow_open|evicted|budget_drop|rate_drop|validated}`
  and forwarded bytes each way. A spike in forwarded flows on one track is
  active probing, which is itself a useful blocking signal.

**The funnel is the most useful signal.** The stage where it drops off for a
country tells us where the censor is acting. If SYNs arrive but Initials don't,
the censor is filtering after the handshake. If Initials arrive but the QUIC
handshake never completes, the server's replies are being blocked. The
bandit's reward stays whatever it uses for tracks today. Funnel ratios are
secondary metrics and help with diagnosis.

## 15. Open questions

1. **quic-go hook: upstream or fork?** Restoring GSO and batched reads (§9.3
   option 1) needs a hook in sagernet/quic-go. Do we upstream it or carry a
   getlantern fork with a `replace`?
2. **Is the masquerade indistinguishable?** Measure it: run probes (Initial
   with random SNI, version negotiation, malformed packets, replays of a
   captured client datagram) against a masquerading VPS and against the target
   directly, and compare reply sizes, timing and close behaviour. The byte
   budget and the relay's own drops must not show. Replay protection
   (§5.1) covers captured datagrams the server has already seen, but not
   one an on-path attacker captured and dropped before it arrived.
3. **Relay latency.** The relay adds the VPS→target RTT to every probe's
   handshake. A prober comparing handshake RTT with ICMP or TCP RTT to the VPS
   can see it. How close must targets be (same provider, same region), and is
   the gap measurable in practice?
4. **Target selection and rotation.** Which HTTP/3 sites, chosen how, per
   VPS or per track? The target's certificate won't match the VPS's IP owner or
   reverse DNS (REALITY's known weakness). How often do we rotate, and do we
   need target operators' tolerance or consent for probe traffic from our IPs?
5. **Consistency beyond UDP.** A real HTTP/3 site also serves TCP 443, and
   advertises h3 via Alt-Svc. A VPS that masquerades on UDP but has nothing on
   TCP 443, or that masquerades across a whole port-hopping range, is
   inconsistent. Do we also forward TCP 443, and restrict masquerade to
   non-hopping tracks?
6. **The quicprelude VN reply (§4.2).** Now a note, not a problem: any QUIC
   server answers the same way. Upstreaming
   `ObfsExternal`/`DisableVersionNegotiationPackets` to sing-quic is still
   worth doing for `engine` inbounds, which shouldn't answer anything.
7. **`ip_ttl` injection** needs per-path hop calibration. Who measures it, and
   where is it stored?
8. **Key handling.** Generate a per-route key alongside the route credentials
   (proposed), or derive one from the hysteria2 password? And how are keys
   rotated?
9. **QUIC v2 rollout (§4.7).** It evades both censors' SNI filters today, and
   will stop doing so as soon as either parser learns v2's salt. Should v2
   tracks keep a v1-capable fallback, and how quickly does the bandit notice
   when v2 stops working?
10. **Client source ports.** Neither Hysteria nor sing-quic can pin the
    client's source port today (Hysteria's `sockopts` covers interface, fwmark
    and FD control only). Does binding a low client source port collide with
    anything on Android or iOS (port reuse across hops, VPN-extension
    sockets)? Does it stand out to a censor that sees most QUIC clients on
    ephemeral ports? And how often does a NAT or CGNAT rewrite the port before
    the GFW sees it, which makes the knob a no-op? That's measurable: the server
    can compare the source port it observes with the one the client bound.

11. **Engine Initial specs need the inbound.** The `engine` Initial
    operations (§3.4) beat Pakistan and Kazakhstan, which the `client_only`
    ones don't. Both halves are built, so clients can carry them from the
    first release. Before lantern-cloud can assign `initial-decoy` to a
    track, though, the track's servers must run the phase 3 `hysteria2x`
    inbound wrapped by `WrapPacketConn`. Until then only `initial-split` is
    deployable.
12. **CircumVolve against the TSPU.** None of the §4.8 strategies were
    measured in Russia. The TSPU inspects Initials anywhere in a flow, and
    whether it reassembles split ClientHellos was never tested (§4.7), so
    which of them survive it?

## 16. Phased plan

| Phase | Work | Effort |
|---|---|---|
| 1 | `glamour` module: parser, compiler, op engine, injection family. Port junk and quicprelude as specs with golden tests. `hysteria2x` outbound `shaping` field (`pre_initial_junk` becomes sugar). Initial rewriting (§3.4), including the `transport.tls.sni` knob: done. | 2 wk + 1 wk |
| 2 | Framing family: header fields, ciphers, pad, fragment, handshake. utpshape, Salamander and Gecko specs with golden and interop tests. warren `transport/hy2` switches to glamour. | 3 wk |
| 3 | lantern-box `hysteria2x` inbound with the stateless Initial normalizer (§3.4), sing-quic VN/stateless-reset option, sharded peer table, server counters, SO_REUSEPORT sharding. Masquerade forwarder with flow table, byte budgets and rate limits; probe-comparison harness (§15 q2). | 3 wk |
| 4 | lantern-cloud: `shaping` and `shaping_masquerade` flat keys, compile on create, pcfg injection, per-route key, capability and level gating, image gate. radiance advertises `glamour_v1.N`. | 2 wk |
| 5 | quic-go fd-path hook for batched reads and GSO writes. Benchmarks in CI. | 2–3 wk |
| 6 | Mutation axes over shaping, funnel dashboards, first experiments (junk vs quicprelude vs utp on CN and IR tracks). | 1–2 wk |

Phases 1–2 can ship to clients on their own with `client_only` and
`stock_compatible` specs, before any server work. Phase 3 is what unlocks
`engine` specs on VPS tracks.

## 17. Evolving specs with CircumVolve

CircumVolve (§4.8) will emit glamour specs instead of Python programs. What
it emits is a set of **rules**, in the spirit of Geneva (Bock et al., CCS
2019), alongside framing in the spirit of Proteus (§17.2). Each rule pairs
a trigger, which picks the packets or messages it applies to, with an
action tree, which says how to modify them.
Rules are configuration, not code: lantern-cloud delivers them, and clients
and servers compile them at runtime, so a new strategy is a new spec, never
a release. Three goals follow:
- **Breadth.** Rules compose a small set of actions over every field a
  protocol layer exposes. Evolution gets at least the room its Python had,
  and finds combinations nobody wrote down as a strategy.
- **Extensibility.** New triggers, actions, fields and protocol layers can
  be added later without changing the grammar (§17.3). Each addition ships
  once, in a release. Every strategy built from it afterwards is
  configuration.
- **Real traffic.** A candidate counts only if a real connection works
  through it, not just its first packet (§17.7).

Rules compose, and nothing else runs: there is no VM, no loop and no code in
a spec. The compiler proves every bound in §5 and §7 for any rule set, so
any spec evolution emits is safe to run. Bounds don't make it work, though:
a rule that drops every datagram is within them. Only §17.7's evaluator
decides that a spec is deployable. Whatever rules can't express
goes to the v2 `wasm` stage (§12), behind its own capability level.

### 17.1 What the evolved programs use

All 156 evolved programs in the CircumVolve repository
(`censorship-scenarios/*/successful_programs/`, leaving out three helper
files in the TCP folder) were read, 2026-12-07. Only the QUIC ones apply to
glamour's transport today. The others say what the protocol layers of §17.6
need:

| Scenario | Programs | What they change | Fits a template plus mutations? |
|---|---|---|---|
| QUIC | 6 | Initial frame layout (PADDING placement, ACK, decoy CRYPTO, splits), header bits, varint widths, a few ClientHello edits | Yes |
| TLS (over TCP) | 3 | ClientHello content: SNI with a trailing dot, the handshake split across 2 records, an 8 KB padding extension before the SNI | Yes, but Go's server rejects a trailing dot (§17.6) |
| HTTP | 29 | Request text: Host on a continuation line, absolute-form target with another Host, LF-only line ends, whitespace and case, one h2c request | Yes |
| DNS | 110 | One UDP message: 0x20 case, odd flags and opcodes, extra questions (duplicate, decoy, non-IN class), compression pointers and chains up to 16 deep, counts that disagree with the records, malformed EDNS0, trailing bytes | Yes, with raw bytes at symbolic offsets |
| TCP/IP | 8 | Per-connection packet editing: splits and overlaps, decoy segments with bad checksums, extra SYNs, delays, dropping incoming RST and FIN | No: stateful, reacts to responses, needs root |

Every program builds its own messages, including a fixed fake ClientHello,
and none completes a handshake. Their success labels are noisy: a completely
standard DNS query (`b6d3635e`) is labelled a China success, and an HTTP 400
scores 0.5.

### 17.2 The rule grammar

A spec gains a `rules` list. A rule is a trigger (`on`) and an action tree
(`do`):

```jsonc
"rules": [{
  "on": {
    "unit": "quic.initial",                 // what the rule sees: one unit of a protocol layer
    "dir": "out",                           // out (client to server) or in
    "where": { "carries": "client_hello" }, // predicates on the unit's fields
    "p": 100                                // percent chance it fires on a matching unit, 0–100
  },
  "do": [                                   // steps, applied to the unit in order
    { "split":   { "field": "crypto", "pieces": { "uniform": [2, 4] }, "at": ["tls.sni.middle"] } },
    { "reorder": { "field": "frames", "order": "shuffle" } },
    { "insert":  { "frame": "ping", "count": { "uniform": [0, 2] }, "at": "random" } }
  ]
}]
```

**Units and fields.** A protocol layer (§17.6) defines the units a rule can
see and a typed schema for each: integers and varints, bit fields, byte
strings, and lists of sub-units such as frames, questions or records. QUIC
starts with two units: `quic.datagram`, the bytes QUIC writes, and
`quic.initial`, a client Initial decrypted into its header and frame list
(§3.4). A path names a field (`header.reserved_bits`, `frames`, `crypto`)
or a symbolic position in one (`tls.sni.middle`, `crypto.end`,
`question[1].qname.label[2]`), and a position may add a drawn offset. The
schema also says which fields a rule may write: the CRYPTO bytes of a real
ClientHello never are, because the stack has hashed them (§3.4).

**Triggers.** `unit` and `dir` pick a unit; `where` narrows it with
predicates over its fields (equals, in a range, present, the n-th such unit
in the flow, the flow's phase); `p` is the percent chance the rule fires,
an integer distribution over 0–100, sampled per unit or per flow (§3,
`resample`). On `quic.initial`, `carries: client_hello` means the unit
holds the ClientHello's complete 4-byte header at offset 0, the packet
§3.4's decoys go into. On `quic.datagram`, today's prelude triggers are
predicates: `flow_start`, `every_packets`, `after_idle_ms` (the datagram
that resumes the flow) and `client_hello`, §3.1's header-only test. A
trigger may instead name the timer event `periodic_ms`, with §3.1's
`while_active_ms`, which carries no unit, so its tree can only inject.

**Action trees.** `do` is a list of steps. Most steps change the unit and
pass it on. A branching step turns one unit into several and must end its
list: it carries one step list per output in `branches`, and the last list
also serves any outputs beyond the ones listed. A list that runs out sends
its unit, and `drop` sends nothing. The first actions are:

| Action | What it does | Outputs |
|---|---|---|
| `split` | cuts a field into pieces at drawn or symbolic positions: CRYPTO data into frames, a ClientHello into TLS records | 1 |
| `segment` | cuts the unit itself into several: one TCP write into several writes, one TLS record into two. Not a QUIC packet: each piece would need its own packet number, which needs per-connection translation and a stateful normalizer, a separate decision (§17.4) | several |
| `duplicate` | copies the unit | 2 |
| `insert` | adds a sub-unit built from a template at a position: a PING, fake ACK or decoy CRYPTO frame, a DNS question, an HTTP header | 1 |
| `tamper` | sets, adds to, ORs or corrupts a field | 1 |
| `encode` | picks a field's encoding: varint width, letter case, line ending | 1 |
| `pad` | places padding: PADDING bytes, a padding extension, whitespace | 1 |
| `reorder` | reorders sub-units: keep, reverse, shuffle, or a drawn permutation | 1 |
| `delay` | holds a unit a rule created (a `duplicate`'s copy, or a `segment` piece after the first) or a TCP write piece, for a drawn time within §5's caps. Never a real QUIC packet beyond `inject`'s gap: timing real QUIC packets fights its pacing (§12). A copy counts as the real packet when an earlier output may drop its unit, because then the copy may be the only one sent | 1 |
| `inject` | sends extra units built from a §3.1 content kind before or after the unit, with a prelude's parameters (§3.1, §4.2): `count`, `gap_ms` (which may hold the real unit, within §5's 200 ms), `size` with `match_next` (only before a unit, in a list that can't drop every unit; it matches the unit as rules see it, before framing, as a prelude's does) and `size_fallback`, and `set` | 1, plus up to 16 injected |
| `drop` | sends nothing | 0 |
| `choose` | runs one of several step lists, picked by weight | — |

Every parameter is a §3 distribution, so evolution and the bandit mutate
rules with the same JSON-pointer edits as everything else.

**Semantics.**
1. **Where rules run.** On the client, on outbound units. `dir: in` is
   reserved: inbound QUIC packets past the Initials are encrypted with keys
   glamour lacks, and dropping or delaying them is the root-only behaviour
   §17.6 excludes, so an inbound action needs its own entry saying what it
   can see. Servers run framing and the normalizer, not rules.
2. **Matching.** Units nest: an Initial sits inside a datagram, a
   ClientHello inside a TCP write. Today's pipeline runs first, as it does
   now: the preludes, then the `initial` rewrite. Rules then run on what it
   produced, inner units first, and rules on an outer unit see the inner
   rewrite's result. Rules match only units built from what the
   transport's own stack wrote: on QUIC, the datagrams and Initials QUIC
   wrote; on TLS over TCP, each message the TLS backend builds (a content
   unit, item 5) and each socket write the transport makes (`tcp.write`,
   not built yet: G3c1's `segment` cuts only the ClientHello's writes);
   on DNS, each query the resolver sends. Prelude datagrams and units any
   rule injects, copies or segments are never matched, and don't count
   toward `nth` or `every_packets`: `nth` counts what the stack wrote, per
   unit kind. An inner tree passes exactly one unit outward, the one its
   first output carries: the unit itself, rewritten, or a `segment`'s
   first piece. Its copies, its other pieces and the units it injects are
   created units, so they go out as the inner tree left them and no outer
   rule sees them; if the first output drops its unit, no outer rule
   runs. An outer rule therefore runs at most once per write at its level,
   and the levels' costs add rather than multiply: the write's outputs,
   injected units and blocking are the sum of each level's, §5's caps
   apply to that sum, and the compiler bounds it by the costliest rule at
   each level, summed.
   For each unit the first
   rule in order whose trigger fires runs. A rule whose `p` draws no falls
   through to the next; a rule whose tree doesn't fit doesn't, and the unit
   goes out as the earlier stages left it if item 3's fallback doesn't fit
   either. The compiler notes a
   rule an earlier one shadows. A spec can't have both `initial` and a
   `quic.initial` rule, so an Initial is never rewritten twice. Timer
   events fire every rule that names them.
3. **Whole trees.** All of a tree's draws are made first, in tree order,
   from the flow's PRNG, then the tree applies as drawn or not at all,
   which keeps §3.4's rule against unplanned shapes. Fillers (`pad`,
   `encode`) trim to the room instead. For a tree with `engine` steps that
   doesn't fit, the fallback drops its `client_only` steps (cuts and
   inserts, and `pad` and `encode`, which had already trimmed away) and
   reuses every draw: it replays what the full tree's `engine` steps did,
   frames and positions and tamper values, onto the Initial as QUIC wrote
   it, so they keep the values the full tree chose. A `choose` draws its branch first; each branch's draws follow.
   Today's `initial` keeps its own draw order (§3.4).
4. **Budgets.** Every datagram a rule creates (`inject`, `duplicate`)
   counts against §5's per-flow budget of 64 datagrams and 64 KiB, not
   only preludes, so no rule turns into a flood. The count is of datagrams
   before framing, so a copy that fragmentation splits counts once, while
   the byte budget charges every fragment. A `tls.client_hello`'s
   `segment` adds no bytes, and its 16-write cap bounds it instead.
5. **Content units.** A content unit's content is never rewritten on the
   wire: edits to a `tls.client_hello` go to the backend that builds the
   message, before the stack hashes it (§3.4, §17.6, G3c2). Its wire steps,
   `split` into records and `segment` into TCP writes, leave the message
   as it was hashed, so they run in `prog.WrapStream`, beneath the stack.
   Carriage units (`quic.datagram`, `quic.initial`) are rewritten where
   QUIC writes them, inside the framing stages (§3.2).
6. **Framing.** Framing wraps the units built from what QUIC wrote,
   within the same 1232-byte budget. Injected units bypass it, as prelude
   datagrams do today (§3.1), so a framed server never passes them to
   QUIC. The compiler proves that for every engine framing, since its
   server is glamour's: each prelude and inject must be refused by the
   framing's parse, because the framing carries a tag the datagram doesn't
   share (a template tag at the same offset and width, under the same
   key, would verify), or the datagram is
   shorter than its header, or a bit the content fixes contradicts a const
   bit of the wire header or leaves its message field at a value no
   message has. Otherwise the spec is refused: the compiler can't rule out
   QUIC getting the junk and answering it with Version Negotiation. The
   proof is conservative, so a spec it refuses may in fact be safe. A content kind's
   fixed bits come from its layout (STUN's type and magic cookie, a
   template's const fields, all of hex) and its `set` edits; a bit drawn
   at random or set from the clock, the datagram's size or the key never
   counts. A stock-compatible framing (salamander, gecko) accepts any
   datagram long enough for its header, so its server passes such preludes
   to QUIC whatever the spec does, and the compiler notes it.
   In v1, `quic.initial` rules can't be combined with framing, for
   the reasons `initial` can't (§3.4): framing already hides the Initial
   from the censor, and the server's normalizer runs only on the unframed
   path. Lifting that would also need the compiler to sum a tree's growth
   and the framing overhead against the budget.

**Geneva and Proteus.** glamour needs both kinds of programmability.
Geneva (Bock et al., CCS 2019) makes one-sided changes to a real protocol's
packets, and the peer runs a stock stack; that is what rules are. Proteus
(Wails et al., FOCI 2023) describes a whole protocol that both ends run from
the same specification file: message formats, field semantics such as
length, payload and fixed strings, a sequence of messages by role and
phase, and its crypto. That is what glamour's framing stages (§3.2) already
are: the symmetric layer both ends undo. The two compose: framing wraps
what rules produce. Three things from Proteus shape this design:
- **One format language.** Proteus declares a message as typed fields with
  semantics. Framing's header fields (§3.2) and the field schemas of rule
  units (§17.3) should be one type system, so a field kind added for one is
  usable by the other, and a protocol glamour runs on both ends can be
  declared in a spec, with no code (§17.3).
- **Phases.** Proteus sequences messages by role and phase, handshake then
  data. A trigger's `where` can name the flow's phase as framing defines
  it, so a rule can target the first data message rather than a count.
- **Safety by restriction.** The Proteus paper describes a small Rust-like
  language run in a bounded runtime. The example files in its repository
  today are purely declarative segments (formats, semantics, sequence,
  crypto). glamour starts at the declarative end: configuration with
  compiler-proven bounds, no language.

Proteus's server can hold several specification files at once and keeps the
one that parses a client's first messages, which lets a protocol change
while older clients still connect. glamour gets the same from levels
(§17.3), and an `engine` inbound could select among several specs by their
keyed tag (§3.2) rather than by trial parsing, which needs no compatibility
between them.

**Today's sections stay.** `prelude` (§3.1) and `initial` (§3.4) keep
their own code, so every existing spec keeps sending the same bytes and
keeps its bandit arm (§3's hash). The grammar can express each of them, and
§17.3's shipped defs are where they go, but retiring them into rules changes
the bytes they send. That is a major-version change (`"shaping": 2`, §8.4),
not part of v1. Their operations map onto actions this way:
`crypto.pieces` and `split_sni` become `split`, `order` becomes `reorder`,
`ping`, `ack` and `decoy` become `insert`, `header.reserved_bits` becomes
`tamper`, `padding` becomes `pad`, and the varint widths become
`encode`, and a prelude is a `quic.datagram` rule that injects before the
unit. As a rule, the shipped `initial-decoy` (§4.8) would be:

```jsonc
{ "on": { "unit": "quic.initial", "dir": "out" },
  "do": [
    { "insert": { "frame": "ack", "largest": { "uniform": [65536, 16777215] },
                  "ranges": { "uniform": [0, 2] }, "at": "start" } },
    { "insert": { "frame": "crypto", "offset": { "uniform": [8192, 12288] },
                  "size": { "uniform": [1, 8] }, "fill": "zero", "at": "before_crypto" } }
  ] }
```

The ACK goes first and the decoy just before the real CRYPTO frames, the
order §3.4 sends them in, and a decoy CRYPTO frame goes only into the
Initial holding the ClientHello's complete 4-byte header at offset 0, as
`insert`'s entry requires. G2 implements this form, and a test compares it
with the builtin. The engine forms keep `initial`'s bounds: an ACK's
Largest Acknowledged is 65536 to 2^30−1 with 0–4 extra ranges, at most one
per tree and exact (16 bytes of growth); a decoy's offset is 8192 or more
(0 or more at `glamour_v1.5`, §17.5), placed past the ClientHello's end
and past other decoys, with 1–1024 bytes
of random or zero content or a `client_hello` decoy, at most two per tree.
A decoy is a filler, like `pad`: it spends the Initial's PADDING and is
left out, latest first, when the room is short or the Initial lacks the
header. `insert` adds the positions `before_crypto` and `after_crypto`.
`initial`'s header edit is `{ "tamper": { "field":
"header.reserved_bits", "op": "set", "value": { "uniform": [1, 3] } } }`,
where `op` is `set` (the default), `or` or `xor`, applied in step order.
Any of these makes a spec `engine` class at `glamour_v1.4`; the two
positions alone need that level too but stay `client_only`. `split` never
cuts a decoy. The Pakistan program adds leading PADDING and
puts its decoy at offset 4096. That is a `pad` step plus a lower `offset`
range, which `glamour_v1.5` allows (§17.5). A TLS-over-TCP strategy from
§17.1 needs no new grammar, only the TLS layer. Its wire steps compile
today (`glamour_v1.9`, §17.6's G3c1):

```jsonc
{ "on": { "unit": "tls.client_hello", "dir": "out" },
  "do": [
    { "split": { "field": "records", "pieces": 2, "at": ["tls.sni.middle"] } },
    { "segment": { "pieces": { "uniform": [2, 4] }, "at": ["tls.sni.start"],
                   "delay_ms": { "uniform": [10, 50] } } }
  ] }
```

A content edit such as an 8 KiB padding extension before the SNI comes
with G3c2.

### 17.3 Extending the grammar

The grammar's shape is fixed: a rule is a trigger and an action tree, and
each step is one action. Everything else is vocabulary, kept in registries:
- protocol layers, their units and field schemas;
- shipped defs;
- trigger events and predicates;
- actions;
- templates, the things `insert` and `inject` build;
- symbolic positions.

Adding a new rule, or a new tree over existing vocabulary, is configuration
at any time. Adding vocabulary is code, once, apart from layers declared in
the format language (below). Each registry entry declares, next to its Go
code:
1. its name and parameters, every number a distribution;
2. the units it applies to;
3. its class on each unit: `client_only`, `engine` (with its normalizer
   test, §17.4 item 7) or content;
4. its bound: the worst-case growth, extra units and state it adds. The
   compiler sums growth and blocking along every path of a tree. Outputs
   are counted over the whole tree: a branching step's outputs are the sum
   of its branches' outputs, and a `choose`'s are its largest branch's, so
   four nested `duplicate`s that each copy both branches count 16, and §5's
   cap of 8 outputs per unit applies to that total;
5. how it fits the room: exact or trimmable;
6. the level it was added in.

That makes growth safe:
- **Gating.** `Program.Level()` is the highest level of any entry or
  shipped def a spec uses. lantern-cloud gives a spec only to clients at
  that level, and an `engine` spec only to tracks whose server image
  supports its whole level, since the inbound parses every entry in it
  (§8.3, §8.4). An older build never receives a name it doesn't know.
- **Stable meanings.** Within a major version an entry's or shipped def's
  meaning never changes. Parameters are only added, with defaults that keep
  the old behaviour. A changed meaning is a new name. That keeps §3's arm
  hash, over the spec's canonical JSON, meaning the same bytes across
  client versions. New spec fields (`rules`, `defs`, added parameters) are
  left out of the canonical JSON at their defaults, so adding them changes
  no existing spec's hash.
- **A machine-readable vocabulary.** `glamour vocab --level N` prints every
  entry with its parameters, ranges, classes and bounds as a JSON schema.
  CircumVolve's mutation and crossover work over that schema, so a new
  action becomes searchable as soon as clients at its level exist, with no
  change to CircumVolve. lantern-cloud validates specs against the same
  output. It is JSON Schema draft 2020-12 for a spec's `rules` and `defs`
  (`glamour.Vocab`). Each entry carries an `x-glamour` annotation with its
  kind, level, units, class, fit and bound, and the root lists every entry
  and cap. A range is the one a value can take and still compile: `split`
  takes 1–8 pieces, but the schema says 1–7, since seven extra frame
  headers alone pass the 32-byte growth cap. The schema describes specs as
  glamour writes them (a marshalled `Spec`, or `CanonicalJSON`), which
  leave out fields that are null, zero, false or empty, so a validator checks
  a spec after `Parse` and `json.Marshal`, never the bytes as submitted.
  Its annotations are the keywords `x-glamour` and `x-glamour-range`,
  which a strict validator such as Ajv must be told of. Compile stays the
  judge: a schema can't express a tree's growth or where `delay` may go,
  but every spec Compile accepts at a level is valid under that level's
  schema and invalid under the level below, which a fuzz target checks
  against an independent validator. The schema is written beside the
  compiler rather than generated from it, so tests hold them together:
  every field of every rule type is in the schema and no other, each
  range compiles at its ends and fails past them, and each entry's
  example compiles on exactly the units the entry lists, at its level.
  A def is checked where a rule uses it, so a def no rule uses is
  refused.
- **Declared layers.** A protocol glamour runs on both ends, a framing
  in the §3.2 sense, can be declared in a spec in the format language
  (lengths, counts, typed fields, lists, as Proteus's formats do) and
  needs no code. Both ends parse and build its messages from the same
  declaration, so the receiver is glamour itself, and the compiler accepts
  only actions that keep a message parseable under it, checked by a
  generic round-trip property test rather than per-entry interop. A layer
  whose receiver is someone else's stack (QUIC, TLS, a DNS resolver, an
  HTTP server) stays code, with a registry entry, a class and interop
  tests, and so does binding any layer to a transport.
  The language's field kinds are themselves a registry (`fields.go`): each
  kind (§3.2's table) declares its keys, which it requires, and where it
  may sit (any header, only the outermost, only a fragment header, an
  inject template, and for a template's `length` only `of: datagram` or
  `rest`). The compiler and the vocab's template schema both read it.
  From `glamour_v1.6` a template (and from `glamour_v1.7` the outermost
  framing header, below) also
  takes:
  - a `const` with a `mask`: it fixes only the bits the mask sets, and the
    rest stay random (QUIC's type bits, a reserved version's nibbles);
  - `hex`: fixed bytes, 1–255 of them;
  - `random` runs of up to 255 bytes (a connection ID);
  - a `length` of the `rest` (the bytes after it), and a `length` written
    as a QUIC variable-length integer with `varint`, each on its own;
  - `choice`: one of up to 16 byte strings, drawn per datagram. The
    strings are prefix-free (none begins another), so a datagram reads
    one way, and the server, which checks the prefix, then the tag, then
    the tail, reads the tail with one cursor, in time linear in its
    fields and options. A template without a `size` ends where its tail
    does, so the server takes no longer datagram for it.
  A choice starts the template's variable tail: the fields after it move
  with what it drew, so only `hex`, `choice`, `random` and whole-byte
  `const` may follow, and tags, lengths and timestamps sit before it.
  Without a `size` the datagram ends where the tail does. The built-in
  contents are declared in the same language (`layouts.go`):
  `stun_binding_request` and `utp_syn` once, and `dns_query` and
  `quic_invalid_initial` per rule from its names, qtype, version and
  connection ID lengths. Their builders still write the bytes, so each
  spec keeps sending the same bytes per seed, but the inject check
  (§17.4) proves every content's bits from its layout, with no
  hand-written bit patterns left, and tests parse every builder's output
  under its layout so the two can't drift. A fuzz target does the same for
  any template that compiles. From `glamour_v1.7` the outermost framing
  header takes the same elements and tail, so a declared framing can look
  like a QUIC long header or a DNS message end to end; inner and fragment
  headers keep fixed fields. Everything both ends must agree on sits in
  the header's fixed prefix: the tag, the message and conn_id fields, a
  padding length, and the cipher's IV ranges and nonce fields. The server
  checks the prefix, then the tag if the header has one, then reads the
  tail with one cursor: with a tag, a datagram without the key never
  reaches the tail, and without one the scan is still linear, as a
  choice's options are prefix-free. The cipher and the inner stages start
  where the tail ends. Overhead and the padding cap
  count the longest tail, and a header with handshake replies needs choices
  whose options share a length, so no reply outgrows its trigger (§5). A
  spec's bytes per seed don't change unless its outermost header uses these
  elements.
- **Reuse.** A spec's `defs` name step lists, and `{ "use": "name", "with":
  { ... } }` expands one, with parameters, at compile time. A def declares
  its parameters with defaults, `"params": { "pieces": { "uniform": [2, 4]
  } }`, and its body writes `{ "param": "pieces" }` wherever a distribution
  goes, so a parameter is always a number and `with` may set only declared
  ones. A def can't use another, so there is no recursion, and an expansion
  counts toward the bounds. The compiler expands defs before it hashes:
  the canonical JSON holds neither `defs` nor `use`, a spec and its
  expansion are one arm, and defs need no newer client, provided
  lantern-cloud sends clients that canonical JSON, never the spec as
  written. The compiler holds the canonical JSON to the 16 KiB cap (§5),
  so a client's `Parse` accepts it however much expansion adds. New named strategies ship as defs, so a named strategy
  is a library spec, never a code path; today's builtins (`initial-split`,
  `initial-decoy`, §4) move there in `"shaping": 2` (§17.2). A shipped def
  is a registry entry like any other, with a level. G1 ships none: shipped
  names are permanent, so they wait until CircumVolve shows which
  strategies earn one.
- **Fixed caps.** Rules per spec, steps per tree, tree depth and outputs per
  unit have caps (§5's table), so compile time and per-packet work stay bounded
  however large the vocabulary grows.
- **The same tests for every entry.** A unit test of its bound, a fuzz
  target, and interop against the receiver its class names: stock quic-go
  for `client_only`, the glamour inbound for `engine`.

### 17.4 Principles and limits

A primitive below is any vocabulary entry of §17.3.

1. **Primitives, not strategies.** A new named strategy is a spec built
   from primitives, a shipped def (§17.3), never its own code path.
   `prelude` and `initial` keep theirs until `"shaping": 2` (§17.2).
2. **Carriage apart from content.** Carriage is how bytes travel:
   segmentation, frame layout, PADDING, decoys, injected datagrams, timing of
   injected datagrams. It is glamour's core and doesn't depend on the stack.
   Content is what the peer parses: ClientHello extensions, DNS message
   structure, HTTP text. It belongs to protocol layers (§17.6), whose field
   schemas rules write and which have pluggable backends.
   The split says where a primitive lives, not whether a receiver accepts
   it. Carriage changes still fall into §3.4's classes: some a stock
   receiver accepts (`client_only`), and some it closes on (fake ACKs,
   decoy CRYPTO, reserved bits: `engine`, needing the normalizer). Content
   changes need a receiver that parses them. We own our servers, so both
   are testable, but each primitive must state its class.
3. **Every choice is a distribution** (§3), including structural ones:
   whether a frame is present, its position, its encoding width.
4. **Raw bytes at symbolic offsets.** A spec may place bytes at "label 2 of
   the qname" or "after the question", and may set length and count fields
   independently of what follows them, as the DNS programs do. Typed fields
   cover the common case; raw bytes cover the rest.
5. **One vocabulary across protocols.** Every scenario uses decoys (QUIC
   CRYPTO frames, DNS questions, HTTP headers, TCP segments) and splits.
   The actions of §17.2 are shared by every layer, so CircumVolve's search
   space stays consistent across protocols.
6. **The compiler keeps the bounds.** Growth, amplification and state stay
   provable. A primitive that can't be bounded statically doesn't go in.
7. **A generic normalizer.** The server's normalizer (§3.4) applies this
   rule from the packet's bytes alone, with no per-spec configuration, to
   every Initial of a spec with engine operations, from `initial` or from
   rules (G2). The rule: keep the CRYPTO frames
   that build the real stream from offset 0 and every frame a QUIC stack
   sends itself (a real ACK of the server's Initial has Largest
   Acknowledged below 65536), turn only engine-built frames into PADDING,
   and clear the reserved bits. A decoy is a CRYPTO frame at or past the
   ClientHello's end in the packet carrying its header, at 8192 or more
   or, since `glamour_v1.5`, carrying a decoy's keyed tag (§3.4, §17.5).
   A real Initial stays
   unchanged. Whether a new primitive needs normalizer code depends on
   its class:
   - a `client_only` primitive needs none. The quic-go our servers run
     (§3.4) accepts what it inserts, so the normalizer leaves it alone,
     as it does PADDING placement, wider varints and PING;
   - an `engine` primitive needs none when every frame it inserts passes
     one of the normalizer's tests and every header edit it makes is one
     the normalizer already undoes. A new frame form, a new header edit
     or a lower decoy floor needs normalizer code.

   Either way the primitive needs its own level (§8.4), because clients
   and lantern-cloud parse specs strictly and an older build rejects a
   field it doesn't know. lantern-cloud assigns a spec only to clients that
   advertise the level. An `engine` primitive is also compiled by the
   `hysteria2x` inbound (§8.2), so its spec also goes only to tracks whose
   server image supports the level, extending §8.3's image gate. A
   `client_only` spec runs against a stock inbound, which never sees it.

   The normalizer decides from the packet's bytes alone, so it stays
   stateless only under these limits:
   - decoy CRYPTO frames go only into a packet carrying the ClientHello's
     complete 4-byte header at offset 0, as `helloEnd` requires today, so
     the packet itself says where the real stream ends. Once real CRYPTO
     can be split across packets, that header must stay whole in the decoy
     packet. A primitive that puts decoys elsewhere needs per-connection
     reassembly state, bounded under §5, and is a separate decision;
   - every other frame form an `engine` primitive inserts has a layout the
     normalizer can parse, so it can find where the frame ends and turn it
     into PADDING, and a byte-level test that tells it from anything a
     QUIC stack sends: a field value, as Largest Acknowledged ≥ 65536
     is for fake ACKs, or the decoded frame type, for a type RFC 9000
     §12.4 doesn't permit in an Initial. The compiler proves every value
     the spec can draw passes the test, as §3.4's bound on `ack.largest`
     does. An `engine` insertion from a template is limited to such
     forms. A form with no such test goes in only as `client_only`, and
     only if our servers' quic-go accepts it. A transport CONNECTION_CLOSE
     (0x1c) doesn't go in at all: it is permitted in an Initial, its error
     code and reason are free, so no field tells it from a real one, and a
     receiver closes on it;
   - overlapping CRYPTO data must be byte-identical. With conflicting
     copies, nothing in one packet says which is real, and a receiver keeps
     whichever arrives first;
   - an `engine` header edit must be one the normalizer can undo from the
     bytes alone, because it knows the original value, as with the
     reserved bits, which a real Initial always sends as zero. Other header
     edits are allowed only as `client_only`, if our servers' quic-go
     accepts them; the rest can't be made at all.

### 17.5 QUIC Initial gaps

Mapping the 6 QUIC programs onto §3.4. C1a (PR #9) implements the
PADDING and varint-width rows in `initial`; as rules they will be `pad`
and `encode` (§17.2). It implements the punycode row as the transport knob
`transport.tls.sni: punycode_keyword`:

| Gap | Programs | Class | Change |
|---|---|---|---|
| PADDING placement: leading, between frames, trailing | 5 of 6 | client_only | `pad` on the Initial's frames |
| Decoy offset below 8192 (4096; ClientHello end + 10) | Pakistan, dual ClientHello | engine | done (G2b): a decoy may sit anywhere at or past the ClientHello's end, for `insert`'s and `initial`'s decoys. Below 8192 it carries a keyed tag (§3.4), because a retransmission after a HelloRetryRequest can put the second ClientHello beside the first one's header, so an offset alone can't tell a decoy from real data. `interop/TestLowDecoysAcrossHelloRetryRequest` forces a HelloRetryRequest on every handshake and shows each completes behind the inbound; unit tests check that a packet holding both ClientHellos is kept. An offset below 8192 makes a spec `glamour_v1.5`, for tracks whose servers check tags. "ClientHello end + 10" places the decoy at the end itself, since offsets are absolute |
| Non-minimal varints in frame and header fields | reserved bits | client_only | `encode` on the varint fields that allow it: CRYPTO offset and length, token length, ACK fields. Frame types stay minimal, because RFC 9000 §12.4 requires the shortest encoding and a stock peer may reject a wider one. `encode` is a filler (§17.2 item 3), as `initial`'s widths are: a spec using it reserves the full 32 bytes, and widths that don't fit the room are dropped, latest frame first |
| Keyword-keeping fake punycode SNI (`xn--cloudflare-9z0a.com`) | punycode | client_only | `transport.tls.sni: punycode_keyword` |
| ClientHello edits: an unknown extension holding a decoy name, extension order, non-minimal transport parameters | punycode, reserved bits | content | the TLS layer (§17.6) |

### 17.6 Protocol layers

Each layer registers its units, field schemas and templates (§17.3). Where
the stack builds the content, a pluggable backend applies the rules.

- **TLS.** A description of the ClientHello: extension list and order,
  padding extension, unknown extensions with arbitrary content, SNI
  encoding. A backend (uTLS, or photon owning QUIC and TLS together) builds
  it. The §3.4 transcript rule then holds by construction, because the
  stack hashes what it built. Two limits:
  - the server must accept what the backend builds. Go's `crypto/tls`
    rejects an SNI ending in a dot (`handshake_messages.go`), so a trailing
    dot needs a patched server parser;
  - splitting the handshake across TLS records applies only to TLS over
    TCP. TLS over QUIC carries the handshake in CRYPTO frames, where
    `crypto.pieces` already cuts it.
  - **G3c1, the wire layer, comes first:** a `tls.client_hello` unit (dir
    out, `p`) on a stream wrapper, `prog.WrapStream`, around any
    TLS-over-TCP connection, beneath whatever stack builds the hello:
    sing-box's uTLS, samizdat, twiddle or `crypto/tls`. The wrapper holds
    the first flight until it has the whole ClientHello message (from one
    TLS handshake record or several, at most 16 KiB), lets every later byte
    through untouched, and passes a first flight that isn't a ClientHello
    through unshaped. Its steps never change the handshake message, so the
    transcript both sides hash is the same: `split` (`field: records`)
    reframes the message into `pieces` TLS records, 2 to 8, cut at points
    that include, where the hello has them (random others fill in), named
    positions (`tls.sni.middle`, inside the server name;
    `tls.sni.start`, before the SNI extension; `tls.extensions.start`,
    before the extensions' length, where CircumVolve's record split cuts),
    each record keeping the original record version; `segment` then cuts the
    resulting bytes into `pieces` TCP writes, 2 to 16, at points that
    include the same named positions, with `TCP_NODELAY` set where the
    connection allows (best effort) and a `delay_ms` between
    writes, the waits within the 200 ms shaping may hold a write (the
    socket's own I/O follows the connection's deadlines). TLS servers reassemble a
    handshake message across records, and the kernel segments. A path of
    the tree takes at most one `split` and one `segment`, so neither undoes
    the other. The wrapper draws everything before it writes: each rule's
    `p` until one fires, that rule's choices and piece counts in tree
    order, then the record cuts, the write cuts and the gaps. The unit
    is client_only, needs nothing of the server, and is `glamour_v1.9`. It
    unifies what samizdat's fragmenter and sing-box's `tls.fragment` and
    `record_fragment` each do their own way.
  - **G3c2, content edits** (an SNI trailing dot, a padding extension before
    the SNI, extension order, unknown extensions), start not from a uTLS
    preset but from a hello harvested from a real browser, as twiddle does
    (`getlantern/twiddle`): a synthesised hello goes stale as browsers
    change, a harvested one can't. Where the stack has no transcript
    (twiddle), glamour edits the harvested hello's bytes; a stack with one
    must build the edited hello itself, before hashing it.
- **DNS.** The `dns.query` unit (`glamour_v1.8`): a client's own plaintext
  DNS query, reshaped before it leaves, so it slips past an on-path
  injector while the resolver it is sent to still answers. Lantern's own
  lookups are DoH, where shaping is invisible to a censor, so its consumer
  is a shaped plain-UDP resolver in lantern-box's `dnspool` (G3b2), the
  setting CircumVolve's 110 China programs evolved in. Every change is
  `client_only`, and a query that isn't a stub's (one question, at most an
  OPT record, no compression) or would pass 512 bytes goes unshaped. Its
  actions, on the verbs quic.initial uses:
  - `encode` `question.name`: `case: random` draws each letter's case
    (0x20); `chain: n` (1–16) writes the name as n compression pointers in
    a row ending at its labels, after the records, and `via: answer`
    starts the chain from a synthetic A record's name, as the evolved
    pointer-chain programs do;
  - `insert` a `question` (the name again as a pointer or spelled out, or
    another name, any type and class, 1–4) or an `opt` record (UDP size,
    version, DO, options of random content);
  - `tamper` `header.flags` or a count, set after the records are counted
    so it may disagree with them, never the ID;
  - `pad` `trail`: random bytes after the message.
  A shaper is one flow, so a distribution drawn `per_flow`, `p` included,
  keeps its value for the shaper's life. `DNSShaper.Shape` reshapes a
  query; `DNSResponseMatches` pairs a response
  with the query as the client built it, by ID and its question in any
  case, following at most 32 pointers. A refusal such as FORMERR still
  pairs, so a caller reads the rcode. Asked live (`interop`, `-tags live`),
  8.8.8.8 and 1.1.1.1 answer 0x20 case, pointer chains (direct and via an
  answer), EDNS0, odd flags and trailing bytes, and refuse with FORMERR
  every query of more than one question and any count that disagrees:
  almost half the evolved programs (51 of 110 add a question), whose China
  successes don't carry over to these resolvers. Those two are test
  resolvers: in a censored country they must be assumed blocked, so G3b2
  sends to resolvers chosen per locale, ones the censor leaves reachable,
  and keeps a strategy only where it resolves through them.
  `DNSClient` (G3b2) does that, standalone, with nothing outside glamour:
  given resolvers and a list of strategies (specs with dns.query rules, a
  nil one meaning unshaped), `Exchange` shapes a stub query, sends it over
  UDP and returns the first answer that pairs with it and that the caller's
  `Accept` takes, its test for a poisoned answer, with the caller's ID; on
  the wire each query has a fresh random ID (sing-box's own lookups use 0).
  It learns from answers only. On each resolver the strategies keep the
  caller's order, less those tried in the last 10 minutes that haven't
  answered in them, which go last (an attempt counts as tried once it has
  failed, so one in flight demotes nothing for a concurrent exchange);
  resolvers are ranked the same way. So one loss on a cold start sends a
  preferred strategy behind the next for at most 10 minutes, after which it
  is probed again, and a strategy that answered lately keeps its place
  through a loss. It never refuses a strategy or marks a resolver down: a
  refusal, a rejected answer or silence can each be forged on path, or faked
  by loss, so none of them can keep it from what works for longer than that.
  Every strategy stays in play, within a budget: an error rcode passes to
  the next strategy, at most twice per resolver (more while a strategy that
  answered there lately is still to come), and an error to the unshaped
  query or to a strategy that answered there lately is the name's, ending
  that resolver; two attempts in a row that get only silence or answers
  `Accept` refuses pass to the next resolver, unless a strategy that
  answered there lately is still to come, and the client works through the
  resolvers again from where each stopped, so every strategy is reached
  unless the caller's deadline comes first. With every resolver silent that
  costs each strategy on each resolver its timeout, so callers bound an
  exchange with their context's deadline. An attempt keeps listening after
  an answer `Accept` refuses, and after the first error rcode (an extended
  one in OPT included, such as BADVERS) for two of the resolver's round
  trips and 300 ms (500 ms before it has one), since an injector can forge
  either ahead of the real answer, and later ones don't extend it; a timer
  enforces these on a conn without deadlines. A truncated answer, which
  `Accept` can't judge and an injector can forge to push the lookup to TCP,
  is held the same way: an untruncated answer `Accept` takes in the grace
  wins. One from a strategy that answered there lately returns with
  `ErrDNSTruncated`, wrapped with the resolver to retry over TCP; any other
  counts as a failed try while the remaining strategies go first, and
  returns only if none answers. Nothing is learned from one. A caller's
  deadline or cancel ends the exchange with its error. Each resolver has its
  own shapers, as a shaper is one flow. `Reset` forgets what was learned on
  a network change, an exchange in flight across it recording nothing. The
  resolvers are the caller's: lantern-box's `dnspool` wraps a client with
  its locale's list, and `interop`'s live test takes them from
  `GLAMOUR_DNS_RESOLVERS`, so it runs in-country unchanged, as does its
  probe test, with `GLAMOUR_DNS_NAMES`, `GLAMOUR_DOH` and
  `GLAMOUR_DOH_PROXY`. G3b3 supplies those lists. A `DNSProfile` is the data
  for one country: resolvers, strategies (specs, null meaning unshaped) and
  addresses to reject. `ClientConfig` compiles it into a `DNSClientConfig`
  whose `Accept` refuses an answer carrying an address in the reject list,
  so the client keeps listening for the real one. There is no global list:
  every range an injector answers with is some public name's answer
  somewhere (loopback for localtest.me and blocklists, 0.0.0.0 and private
  ranges for nip.io, multicast for IANA's MCAST.NET), so even Iran's
  10.10.34.0/24 is in Iran's measured list, and no entry may span more than
  a /8 of IPv4 or a /32 of IPv6. An injector that forges NXDOMAIN or an
  empty answer isn't caught this way: an answer without addresses passes.
  Profiles are measured, not written by hand: `glamour dns probe`, run
  in-country, sends every test name under every strategy, and unshaped, to
  every candidate resolver (Soar's per-country lists, passed in as data),
  and records every response that pairs, not only the first, and when it
  came, for the whole wait (ended early only by an answer wholly of the
  trusted answer's own addresses, as the GFW's injection pool holds real
  platforms' addresses), judging them after. Each is judged against a
  trusted path, DoH through a proxy out of the country (HTTPS only, no
  redirect followed, a truncated, failed or undecodable answer no evidence).
  An answer is honest if an address is the trusted answer's, or in its /24
  (/48), or serves the name: a TLS handshake for it, run through the same
  proxy so the censor can't make a real server look dead, presents a valid
  certificate. Each address is checked once a probe for each name; the CLI
  runs no check without `--proxy`, and `DNSTLSCheck` with no transport
  follows the environment's proxy, which may be none; it gives no answer
  through an HTTPS proxy (whose own certificate it would check against the
  name) or a transport that skips verification. It is poisoned if that
  handshake completes with a certificate that isn't, or every address lies
  outside the trusted answer's ASes (from Team Cymru's DNS over the same
  path); one in those ASes but otherwise unconfirmed is only unverified, as
  forgeries come from big platforms' and CDNs' ASes too. A TLS check that
  doesn't complete, or an AS lookup that fails, is no evidence either way. A
  probe cut short returns its report marked incomplete. `glamour dns select`
  turns a complete report into a profile. It counts an answer as a client
  would get it, replaying each query's responses in order: an answer
  carrying a rejected address is refused and listened past; an error rcode
  (truncated or not), or a truncated answer, which the client holds, starts
  the client's grace; and the first other answer, honest or not, is the one
  taken. The grace turns on the client's smoothed round trip, so select uses
  its bounds, never under 300 ms nor past the attempt (2 s or the probe's
  wait if shorter, or the timeout select is given, no longer than that wait;
  the profile records it for the client): an honest answer after the grace
  starts counts only within 300 ms, where the client surely listens, a
  truncated answer outranks an error only if it came before the error or
  within those 300 ms of the grace's start, and a wrong one counts as taken
  anywhere in the attempt, timed, as the client's attempt is, from before
  the dial. So select neither credits what a client might not reach nor
  misses a forgery it might take. The profile holds the resolvers that
  answered honestly so, and the strategies that did, ranked by the
  (resolver, name) pairs they answered honestly, ties going to the one with
  fewer pairs where an error or truncated answer may end the lookup instead
  (an approximation: a client gives up at a resolver on one error from a
  strategy recent there, so an erroring strategy ranked first can cost
  lookups a later one would answer), unshaped last if it answered anywhere.
  A resolver that gave every strategy a wrong answer (poisoned, or a forged
  NXDOMAIN or empty answer) for a name lies about it whatever the shape, so
  it is left out and its lies count against no strategy. A strategy whose
  wrong answer a client would take at any other resolver kept is left out,
  as taking one ends a lookup wrongly, its drops worked out afresh until the
  resolvers kept settle; leaving out a good strategy over a misjudged answer
  is the safe way to fail, as the client has the others. Beyond that the
  order isn't tuned to the client's give-up rules: it learns at runtime
  which strategies answer where, keeping those first. The reject list holds
  the addresses all three kinds of evidence hold against: poisoned for two
  or more names, never in any trusted answer, and a completed TLS check
  showing no valid certificate for any of those names. One differing answer
  isn't enough, as CDNs and in-ISP caches answer in-country with addresses
  in other ASes, and an address on the list is refused for every name. G3b4
  delivers it: lantern-cloud's per-country DNS section carries the profile,
  and a lantern-box DNS server type wraps a `DNSClient` as a `dnspool`
  member.
- **HTTP.** A request template with mutations: line endings, whitespace,
  header case, order and folding, the request target's form, decoy headers.
  It needs an HTTP/1.1 transport to apply to, which glamour doesn't shape
  today.
- **TCP.** Only what an unprivileged client can do: chunking a write
  into separate writes, with `TCP_NODELAY`, and delays between them. That
  is best effort: the kernel may still coalesce writes into one segment
  under buffering or flow and congestion control, so segment boundaries
  aren't guaranteed. Overlapping segments would need a userspace TCP stack. Bad
  checksums, raw injection and dropping incoming RSTs need root, which
  Lantern's clients don't have, so they stay out of scope.

### 17.7 Evaluator contract

CircumVolve's evaluator must judge a candidate the way a user would. This
contract is for transport specs. A DNS spec is judged by whether the
correct answer arrives, through the same compile-first and repeat rules.
1. **Compile first.** The candidate must compile with glamour
   (`cmd/glamour`, or the library). An invalid spec is rejected before any
   network test, and a compile note counts against it.
2. **The real stack on both ends.** The client is the glamour-wrapped
   transport a Lantern client runs, and the server is a glamour inbound
   (§8.2), so engine specs get their normalizer. G4b's loopback and
   in-country stages are an exception, recorded in §19.10: they run G4a's
   `glamour-loop`, and the check on this stack waits for G4b2. G4b2's
   server starts as a stock hysteria2 inbound (§19.4), so until the
   normalizer joins with §16 phase 3 the check covers only `client_only`
   and `stock_compatible` specs.
3. **A full handshake.** A blocked or failed handshake scores zero.
4. **A data transfer.** After the handshake, the connection carries a
   random 50–100 KB, checked byte for byte. This catches:
   - censors that let the first packet through and drop later ones, as the
     GFW does (§4.7);
   - censors that throttle or freeze a connection after its first few tens
     of KB;
   - specs that break the stack after the handshake.

   Volume alone isn't enough, because the GFW's block starts a short delay
   after the Initial (§4.7), and a fast transfer can finish first. The
   connection must therefore also complete a final exchange after the
   measured block-onset interval, and the result records the elapsed time.
   A stall or a mismatch scores zero.
5. **Repeats.** Each candidate runs several times, because single runs are
   noisy (§17.1). A fresh source port isn't enough: a detected candidate
   leaves a residual block (§4.7: the GFW's 180 s on the server port, the
   TSPU's 420 s on the 4-tuple, refreshed by every packet). Each run uses a
   server port or address that no earlier run touched within the window,
   including earlier runs of the same candidate, or waits it out, and the
   result records which.

### 17.8 Roadmap

| Phase | Work |
|---|---|
| G1 | The grammar core on QUIC: `rules`, triggers on `quic.datagram`, `quic.initial` and flow events, the `client_only` actions (`split`, `reorder`, `insert` PING, `pad`, `encode`, `inject`, `delay` on created units, `drop`, `duplicate`, `choose`), `defs`, the caps, and `glamour vocab`. `prelude` and `initial` stay as they are, and a test checks that each builtin can be written as rules |
| G2 | `engine` actions on QUIC: the generic normalizer (§17.4 item 7), then `insert` fake ACK and decoy CRYPTO, `tamper` on the header, and the lower decoy floor with a HelloRetryRequest test |
| G3 | One format language for framing fields and layer schemas, with declared layers (§17.3). Then the coded layers: DNS, TLS on its first backend, TCP write segmentation and HTTP. G3a: the field-kind registry behind headers, templates and the vocab, and declared layouts for the built-in contents. G3a2: template elements (masked consts, `hex`, `choice`, long random runs, lengths of the rest, varint lengths) and a variable tail, with every built-in content declared as a layout (`glamour_v1.6`). G3a3: the outermost framing header takes them too, parsed by the server (`glamour_v1.7`). G3b1: the `dns.query` unit and its actions (`glamour_v1.8`); G3b2: `DNSClient`, a standalone shaped UDP resolver client that learns per resolver which strategies it answers; lantern-box's `dnspool` wraps it (glamour stays usable without lantern-box); G3b3: `DNSProfile`, a country's resolvers, strategies and rejected addresses, measured in-country by `glamour dns probe` and `select`; G3b4: lantern-cloud delivers profiles in its per-country DNS section, and lantern-box wraps the client as a `dnspool` member. G3c1: the `tls.client_hello` unit's wire layer, on `prog.WrapStream`: records split and TCP writes segmented, at named positions, with delays (`glamour_v1.9`); G3c2: content edits to a harvested hello. Rules that target a declared layer's fields wait: such a layer is glamour's own, so it evolves by changing its declaration |
| G4 | CircumVolve emits rule specs from `glamour vocab`; the evaluator harness of §17.7. Designed in §19: G4a, the fork emitting specs and a loopback search; G4a2, the censor ladder; G4b, the in-country stage behind the ladder's gate, first with `glamour-loop` at China vantage points; G4b2, the `glamour-eval` harness on `hysteria2x`; G4c, Russia and DNS; G4d, the path from a result to a track |
| G5 | Stream framing and stream masquerade (§18): a spec describes a TCP stream's whole wire image (opening flights, record framing, decoys) and the server splices unauthenticated connections to a real service. Its forcing function is a BIP324 lookalike. G5a: the stream section and its client codec on `prog.WrapStream`; G5b: the server codec, classification and the pluggable masquerade with its `dial` and `transparent` splices, and lantern-box's `glamour` inbound; G5c: the `bip324-like` builtin, checked against Bitcoin Core's own sizes and timing |

C1a (PR #9) ships in `initial`, which stays. G1 and G3's DNS layer don't
depend on the lantern-box integration (§16 phases 1, 3 and 4). Nothing
evolved reaches users before those ship.

## 18. Stream framing and masquerade

### 18.1 Why

Everything above shapes a transport that already exists: glamour adds to,
cuts or reframes what QUIC, a DNS stub or a TLS stack writes, and that
transport still carries the session. Some covers can't be built that way.
The clearest is Bitcoin's v2 P2P transport (BIP324): every byte on its wire
is pseudorandom by design, so there is nothing to add to or cut. The whole
stream has to be framed. spark ships real BIP324 as a signed WASM engine
(spark `docs/bitcoin-transport-design.md`, ADR 0012 and 0013). This section
gives lantern-box the same cover as a glamour spec instead, with no client
release once the stream layer ships.

glamour doesn't need real BIP324 to look like it. To anyone without the
keys, a BIP324 session is a set of sizes and a timing, and every byte is
uniform. So glamour reproduces those sizes and that timing with keys derived
from the spec's pre-shared key, and leaves security to the protocol inside,
as Salamander-style framing does on QUIC (§3.2). That protocol must
encrypt and authenticate on its own (§18.7): the cover's keys come from the
spec's key and public bytes, so anyone holding the spec key can strip the
cover. Probe resistance comes from
being real where it counts: a server that can't authenticate a connection
splices it to a real `bitcoind`, as §5.1 forwards QUIC.

This is also where glamour stops. A real handshake (an ECDH with a peer
that doesn't share the key, a state machine that branches on what the peer
says) belongs in an engine such as spark's WASM transports, not in a spec.
glamour describes wire images: fixed flights, framing, sizes and timing.

### 18.2 What is real and what is a lookalike

| | Real BIP324 (spark) | glamour lookalike |
|---|---|---|
| Keys | secp256k1 ECDH on ElligatorSwift keys, then HKDF | HKDF over the spec's key and both sides' 64 random opening bytes |
| Forward secrecy at the cover layer | yes | no: only a forward-secret inner protocol provides it |
| Opening bytes | ElligatorSwift public key, uniform | 64 random bytes, uniform |
| Server | spark-wasm-server, splicing to `bitcoind` | lantern-box's `glamour` inbound, splicing to `bitcoind` |
| Interoperable with the other | no | no |

Neither side can tell from the wire which one it's looking at. What the
lookalike gives up is "it *is* BIP324" against someone who holds the
spec's key, and forward secrecy at the cover layer. A holder of the spec
key sees the inner protocol's bytes, so they must be ciphertext, and
recorded sessions stay safe after a key leaks only if the inner protocol
is forward-secret, as TLS 1.3 is and Shadowsocks isn't.

### 18.3 The wire image

The handshake's sizes and order follow spark's byte-exact `bip324-core`
(`lib.rs`, `handshake.rs`, `session.rs`) and Bitcoin Core (`src/net.cpp`):

1. **Client opening flight**: 64 uniform bytes, then garbage of G bytes in
   one write. Core draws G uniform over [0, 4095]; the lookalike draws it
   uniform over [t, 4095], where t is the side-door tag's length (item 7),
   so it lacks only [0, t). The client then waits for the server: a real
   initiator can't send anything more until it has the responder's key.
2. **Server flight**: 64 uniform bytes, G' bytes of garbage (uniform over
   [0, 4095]), a 16-byte terminator, then the version record (item 4).
   Core's responder sends its key and garbage as soon as the bytes received
   stop matching the v1 `version` prefix, often after the first byte, and
   its terminator and version record once it has the full 64-byte key
   (`net.cpp`, `ProcessReceivedMaybeV1Bytes` and `ProcessReceivedKeyBytes`).
   A client's coalesced opening brings both moments together; §18.6 covers
   a prober that splits them.
3. **Client's second flight**, once it has the server's 64 bytes: its
   16-byte terminator and its version record.
4. **Records**: a 3-byte length, encrypted with a keystream, then an AEAD
   over a 1-byte header and the contents, with a 16-byte tag. A record of n
   content bytes is 3 + 1 + n + 16 bytes on the wire. The version record
   has no contents, so it is 20 bytes. Bit 7 of the header marks a decoy,
   which the receiver drops after authenticating it.
5. **The P2P opening.** After the handshake, Core's first records aren't
   the tunnel's. The initiator sends its P2P `version` message. The
   responder answers with its own `version`, then `wtxidrelay`,
   `sendaddrv2` and `verack`, and the initiator answers the responder's
   `version` with the same three (`net_processing.cpp`, the `version`
   handler). None of these four has a BIP324 short ID (`net.cpp`,
   `V2_MESSAGE_IDS`), so each record's contents start with the 13-byte long
   encoding: a zero byte and the 12-byte command. `version` is about 115
   content bytes, and each of the other three is 13 (33 on the wire). These
   sizes are part of the opening a censor classifies. So the stream holds
   the inner protocol's first bytes until a scripted P2P opening of those
   record sizes has run (§18.4, `opening`). The inner bytes can follow the
   initiator's last three records in the same write, so it costs one round
   trip. G5c measures the exact sizes against Core.
6. **Steady state**: the inner protocol's bytes become record contents.
   Decoys come from the spec's shaping rules (§18.5). Core never sends a
   decoy, so the builtin sends none in the handshake or the P2P opening.
7. **Side-door tag**: the first t bytes of the client's garbage are a keyed
   tag over its 64 opening bytes and a 10-minute epoch. t is 16 or 32;
   spark's egress uses a 32-byte HMAC-SHA256, with no epoch. Everything else
   in the garbage is random.

The terminators are each 16 bytes of the session key's expansion, as
BIP324 derives them from its ECDH secret. A receiver finds the peer's
terminator by scanning the garbage after the peer's opening bytes, and
drops the connection when 4095 bytes of garbage and 16 more pass with no
terminator, as Core does (`net.cpp`). The
first record each side sends authenticates its own garbage as associated
data, as BIP324's version packet does.

**Keys and nonces.** HKDF-SHA256, with the spec's key as input keying
material, the client's and server's 64 opening bytes (in that order) as
salt, and the spec's `info`, expands into six independent outputs, as
BIP324 derives its own: per direction, a 32-byte length-cipher key and a
32-byte AEAD key, plus the two 16-byte terminators. No key is used for
more than one purpose or direction. The six are told apart by their HKDF
info, `info` followed by `/client/length`, `/client/aead`,
`/client/terminator` and the same three for `/server/`, each an Expand of
the one Extract. The tag's HMAC key is separate and doesn't depend on the
connection, since the tag must check out before the peer's opening is read:
HKDF-SHA256 with the spec's master key as input keying material, no salt,
and `glamour/stream/`, then `info`, then `/tag/`, then `classify.epoch_s`
in decimal as its info, 32 bytes. The tag authenticates only the epoch's
number, and epoch N under another `epoch_s` is another time: without
`epoch_s` in the key, an opening served in epoch N at 600 s would check
out again in epoch N at 601 s, after a reload had cleared its bucket. The
`glamour/stream/` prefix keeps it apart from the keys glamour derives from
the same master key under fixed labels (`glamour/tag`, `glamour/decoy-tag`,
`glamour/iv-pad`): without it, `info` of `glamour` would give the SipHash
tag key's label. An owner running several servers needs to know when two
accept the same openings, so that they share one replay cache: comparing
configured secrets misses aliases, as `raw` over SHA-256(K) and
`sha256-prefix` with empty `info` over K derive one master key.
`Program.StreamKeyID(env)` gives a 32-byte identifier instead, HKDF-SHA256
over the same master key, unsalted, with `glamour/stream/`, then `info`,
then `/key-id` as its info. It is equal for any two configurations whose
tag key is, one-way, and apart from every key glamour derives (its label
ends in a letter, the tag key's in a digit). It leaves out `epoch_s`, so
configurations that differ only there count as one; it errors with no
stream section or no key. Each direction keeps one record
counter, starting at zero. The AEAD (ChaCha20-Poly1305) takes as nonce
the counter as a 12-byte little-endian integer. The length cipher
(ChaCha20) uses the same counter as nonce, with its own key, and encrypts
the 3 length bytes with the start of that record's keystream. So no key
and nonce pair ever repeats. A direction that reaches 2^32 records closes
the connection. BIP324 re-keys every 224 records for forward secrecy,
which the lookalike doesn't have, and that isn't visible on the wire. Both
ciphers are in `x/crypto`, which glamour already depends on for ChaCha20.

### 18.4 The spec

A new top-level section, `stream`, describes the whole stream. It is
declarative, with no loops, and with at most one reply per thing received,
as `messages` and `handshake` are on QUIC (§3.2):

```jsonc
"stream": {
  "flights": [
    { "by": "client", "fields": [
        { "name": "r_c", "bytes": 64, "kind": "random" },
        { "name": "tag", "bytes": 32, "kind": "tag", "prf": "hmac-sha256", "over": ["r_c", "epoch"] },
        { "name": "garbage", "kind": "random", "bytes": { "uniform": [0, 4063] }, "until": "terminator" } ] },
    { "by": "server", "after": "tag", "fields": [
        { "name": "r_s", "bytes": 64, "kind": "random" },
        { "name": "garbage", "kind": "random", "bytes": { "uniform": [0, 4095] }, "until": "terminator" },
        { "kind": "terminator" }, { "kind": "record", "empty": true } ] },
    { "by": "client", "after": "r_s", "fields": [
        { "kind": "terminator" }, { "kind": "record", "empty": true } ] }
  ],
  "opening": [
    { "by": "client", "records": [115] },
    { "by": "server", "waits_for": "client", "records": [115, 13, 13, 13] },
    { "by": "client", "waits_for": "server", "records": [13, 13, 13] }
  ],
  "keys": { "kdf": "hkdf-sha256", "salt": ["r_c", "r_s"], "info": "glamour/bip324-like" },
  "records": {
    "length": { "bytes": 3, "le": true, "cipher": "chacha20" },
    "header": { "bytes": 1, "decoy_bit": 7 },
    "aead": "chacha20-poly1305",
    "max_contents": 16384
  },
  "classify": { "accept_ms": 300, "deadline_ms": 50, "epoch_s": 600, "replay_per_epoch": 65536 }
}
```

`opening` sizes are record content sizes (the wire adds 20 to each), and
placeholders for G5c's measurement. Flights reuse
the field registry the framing headers and templates already share
(§17.3): `random`, `tag`, lengths and constants. `tag` gains a `prf`
choice, since its SipHash-2-4 yields at most 8 bytes and a side-door tag
wants 16 or 32: `hmac-sha256`, truncated to the width, and an `over` list
naming what it covers. `over` takes fields and one derived input, `epoch`:
floor(unix time / `classify.epoch_s`) as an 8-byte big-endian integer,
which client and server compute alike. `stream` adds:

- `after`: the field of the peer's flight this flight waits for. A server
  flight waits for the field that classifies the connection, the tag;
- `until`: a variable-length field the receiver delimits by finding the
  same side's terminator, later in the same flight or in a later one,
  scanning at most 4095 + 16 bytes;
- `terminator`: 16 bytes of the key expansion;
- `record`: a record in the `records` framing, here the empty version
  record;
- `opening`: record sizes each side sends before any inner bytes, with
  random contents. `waits_for` names the side whose previous `opening`
  entry must arrive first; it names a side, where a flight's `after` names
  a field;
- `keys`: the session keys, derived from the spec's key with the named
  fields as salt, so each connection gets fresh keys from both sides'
  random bytes;
- `classify`: the server's deadlines, the epoch length, and the replay
  cache's size per epoch (§18.6).

The compiler checks what makes the image sound:

- every field is delimited: a fixed width, a length field, or an `until`
  naming a terminator its own side sends later in the same flight or a
  later one;
- the client's first flight has a tag at a fixed offset, before any
  variable-length field, and the server's first flight waits for it, so the
  server classifies a connection from the opening alone (§18.6);
- `keys` salts with a random field from each side;
- garbage plus tag stays within 4095 bytes.

The `bip324-like` builtin is that spec with a 32-byte tag and G5c's
measured opening. Other look-random covers, such as obfs4-like or
Shadowsocks-like, are other specs in the same section.

A spec with `stream` is `engine` class: the server must run glamour. It
can't also have `tls.client_hello` rules, since there is no TLS on the wire
to shape. It needs a new level, `glamour_v1.10`.

### 18.5 Shaping

A stream's flow shape is the cover's weak point (spark's doc, §6: a proxy
pulls megabytes downstream, while a node gossips in small bidirectional
messages and bursts when a block arrives). The rule grammar gets a
`stream.record` unit so specs can shape it with what §17.2 already has:

- `pad` adds a decoy record after a record, sized to bring the pair to a
  size distribution. A record's contents are only ever the inner
  protocol's bytes, so the receiver never has to tell padding from data:
  BIP324 pads the same way, with decoys;
- `inject` adds decoy records, with the header's decoy bit set, on a timer
  or after a record;
- `delay` paces records, within §5's blocking caps;
- `choose` varies the shape.

A decoy only changes sizes and timing: Core sends none, so a decoy is a
size a node never produces, and the builtin keeps them out of the handshake
and the P2P opening. The default budget is low, as spark's §6.1 argues:
most deployed censors classify from the opening, and flow-shape classifiers
are a second layer. Specs can raise it per region where telemetry shows
such a classifier. The caps of §5 bound decoys per flow, bytes per flow and
blocking per write.

### 18.6 Server: classify, then serve or splice

lantern-box gains a `glamour` inbound. It listens on the cover's port
(8333 for the Bitcoin cover), and hands each connection it serves to the
proxy inbound named in sing-box's inbound `detour`. That inbound must
accept injected TCP connections, as vless, trojan and Shadowsocks do
(sing-box's `route/route.go:72`; its shadowtls inbound uses the same
pattern). sing-box marks the inbound `detour` deprecated in favour of rule
actions (`adapter/inbound.go`), though it works in the pinned version, so
G5b may inject into the proxy inbound directly instead. In glamour, it is
`prog.NewStreamServer(cfg)`, made once per server and shared by all of
its listeners, since the replay cache spans connections and listeners
(below), and `srv.Accept(conn)` per connection, which
returns the served stream, or splices and returns `ErrStreamSpliced`:

1. **Read the opening** up to the tag (64 + t bytes), under two deadlines:
   `accept_ms` (a few hundred milliseconds) from the accept, and
   `deadline_ms` (a few tens) from the first byte. A real BIP324 initiator
   that sends fewer than t bytes of garbage then waits for the responder,
   so a read with no deadline would deadlock, and a connection that sends
   nothing at all goes to `bitcoind` too, which then times it out as it
   would. Clients write the opening as one segment as soon as they
   connect, so both deadlines can be short.
2. **Classify**:
   - **Serve** when the tag checks out for the current epoch or the one
     before or after, and the bytes it covers aren't in the replay cache.
     The cache is a bucket per epoch, keyed by the epoch the tag checked out
     under, not the epoch it arrived in, and each bucket is dropped whole
     once its epoch can no longer be accepted, so an opening is remembered
     for as long as its tag is valid. A full bucket fails closed: the connection is
     spliced. The buckets survive a restart: each is appended to a file,
     with the host's boot ID, before the server answers the opening that
     adds to it, and the server loads the files that are still within the
     window when it starts. A process restart keeps everything written,
     since the writes are in the page cache. A host reboot can lose the
     last ones, so when the stored boot ID isn't the current one, or the
     files can't be read, the server splices every opening until no tag it
     might have accepted before the restart can still check out. A tag is
     accepted in its own epoch and the ones either side, so after a reboot
     in epoch E, a tag for E + 1 stays valid through E + 2, and serving
     resumes at the start of E + 3. An opening captured before the restart
     can't be served again either way. Only key holders produce valid tags, so filling a bucket is a
     load question; `replay_per_epoch` is sized from the server's connection
     rate. The server then answers per §18.3, and the inner stream goes to
     the detour.
   - **Splice** on anything else: a bad tag, a short read, or a replay. The
     server hands the connection, with the bytes it has read, to the
     masquerade (§18.6.1), which relays it both ways to a real node with no
     interpretation.

   A connection is classified once and never switches, as §5.1's flows
   aren't.

   G5b1 settles what this leaves open. A bucket entry, the opening's
   replay fingerprint, is the first 16 bytes of SHA-256 over exactly the
   bytes the tag authenticates, less the epoch: the fields its `over`
   names, in order. Layouts that cover the same bytes share it, as
   r_c[64] and r_c[32] with pad[32] do, so a reload between them can't
   serve a captured opening again, and a layout that covers other bytes
   changes the tag anyway. A bucket is a file per epoch,
   named for the units ID (below) and the epoch, its first line the units
   ID, the capacity and the boot ID. A new bucket appears whole or not at
   all: its first line goes into a temporary file, which is synced, renamed
   into place, and the directory synced. Every opening whose tag checks out is
   recorded when its bucket has room, during the hold too, so one spliced
   then can't be served when replayed after it. A separate boot file holds
   the boot ID of the run that wrote the buckets, the epoch serving resumes
   at, so a process restart during the hold keeps it, and a high-water
   epoch, below. It is written and synced before any bucket is removed, so
   a start that dies between the two still holds. A state directory with
   no boot file holds as a reboot does: it may be a first start, or a
   wiped one whose openings from the last epochs could otherwise be
   replayed. So the directory must be durable, and a new server's first
   start holds until E + 3. With no state directory, or no boot ID on the
   platform, every start holds so. With no state directory, the high-water
   epoch (below) is lost on a restart too, so a restart with the clock
   rolled back can serve an opening served before it, once the hold ends:
   that is inherent without a disk, so production always sets a durable
   state directory.

   A bucket record is the 16-byte entry and its CRC-32C, so a torn or
   misaligned record fails the load, which then holds as for any bucket it
   can't read. A failed append, whole or partway, poisons its epoch: the
   connection is spliced, the bucket isn't written again, and no opening
   whose tag checked out under that epoch is served until it retires,
   since the file may lack an opening or hold a torn record. The poisoned
   epochs are kept in the boot file, written and synced like the
   high-water epoch, so a restart keeps them, and their buckets aren't
   read at load. When that write fails too, the boot file still says the
   run is `running` (below), so the next start holds, from the high-water
   epoch it keeps. And a start first probes
   that the directory takes a write (create, write, sync, remove). One
   that fails is untrusted, but that alone is a serving hold, not a
   startup error: if the start can still write and sync the boot file
   recording the hold, `NewStreamServer` returns a server that splices
   until it ends. If that write fails too, as in a read-only directory,
   `NewStreamServer` returns an error and no server, since it can't make
   the hold survive a restart. The caller then has no `Accept`: it keeps
   the cover up by handing each connection straight to the masquerade
   (`Splice` with no prefix) while it repairs the directory or retries
   `NewStreamServer`, and serves nothing meanwhile.

   The boot file also records what its epochs and entries mean, in two
   parts. The units ID, a hash of `classify.epoch_s` and an HMAC under
   the tag key, never the key, numbers the epochs and keys the tags:
   state under another units ID means nothing in the new epochs, so the
   start drops all of it and holds until E + 3 in the new units, rewriting
   the boot file before it drops the old buckets, and says so through the
   server's `Logf`. The capacity, `classify.replay_per_epoch`, decides
   only what a bucket holds: a bigger one would give a full bucket room
   for an opening it spliced. A start that finds only the capacity changed
   keeps the stored high-water epoch and poisons, since the epochs still
   mean what they did, treats the buckets' contents as untrusted, and
   holds until three past the latest of the high-water epoch and the
   buckets' epochs. Otherwise a clock rolled back across a capacity change
   would lose the high-water epoch and serve again an opening served
   before the rollback. And it
   records the run's state: `running`, synced at the start before anything
   is served, and `clean`, written by `Close` only when every state write
   of the run landed. A start that finds `running` holds until E + 3, as
   after a reboot: that covers a crash, a kill, and a directory that went
   read-only, which can leave the buckets short of a spliced opening with
   no way to record it. So a restart after a crash or kill holds about
   three epochs, and a graceful one doesn't.

   Buckets go by a high-water epoch, the latest the clock has shown, kept
   in the boot file as it moves, not by the clock: a clock that steps
   ahead, then back, would otherwise have dropped buckets whose tags check
   out again. The boot file can lag the run, if writing it failed while
   appends didn't, or be lost, so an untrusted start holds from the latest
   epoch the stored high-water epoch, a surviving bucket or a poison
   names, before it removes anything. A bucket's name carries its units
   ID, so its epoch reads right with no header and no boot file, and a
   temporary file a failed creation left counts too: its name records the
   epoch the run reached, though the poison may not have been written.
   The scan checks every bucket's own units ID, even when the boot file's
   matches: a boot file vouches only
   for its own epochs, and a start that changed `epoch_s` and died before
   removing the old buckets leaves buckets in the old units beside a boot
   file in the new. A bucket under another units ID or none counts for
   nothing, since read in the new units its epoch could hold the server
   for centuries (epoch 3,000,000 at 600 s read at 3,600 s), and is
   removed with the rest. A file under the bucket prefix whose name
   doesn't parse, or a directory that can't be listed, fails the start:
   the epoch either may record can't be trusted, nor ignored. A bucket goes only once the boot file holding the epoch that
   retires it is durable, the directory synced after the rename (except on
   Windows, which can't sync a directory). Until then the server splices,
   retrying the write at most every 5 seconds. On a full volume that rule
   alone would never let serving resume, since only retiring buckets makes
   room and they wait on the boot file, so the server keeps two 64 KiB
   reserve files in the state directory, made at start, one per kind of
   write. When a boot write fails, it deletes the boot reserve, syncs the
   directory and tries once more. When an append fails, it cuts the bucket
   back to its length, deletes the append reserve and tries once more
   before it poisons the epoch. Neither path ever deletes the other's
   reserve, so an append never takes the boot write's room: appends that
   fill a volume poison their epochs, but the poisons, and the high-water
   epoch that retires the buckets, still land. A boot write replaces the
   boot file by rename, freeing the old copy, so it costs next to
   nothing: the boot reserve it spent goes back at once, in the same
   critical section, before any append, not only once buckets retire, or
   a rollover on a full volume would let appends take its room until no
   boot write could land again. While it can't come back, as when
   something outside took the room, no append runs: the opening is
   spliced and its epoch poisoned, so an append is never what takes the
   boot reserve's room. The append reserve goes back once an append lands
   or buckets retire, after the opening's append, so restoring it never
   takes that append's room. One that can't be put back stays absent, tried again at
   most every 5 seconds. At the start and in `Close`, where no append can
   run, a boot write that the boot reserve can't save, being gone or too
   small, may take the append reserve's room too, or a volume left full
   with only the append reserve would fail every restart; while serving,
   a boot write never does.

   One residual risk is accepted. If the boot write and the bucket's
   creation both fail, on a volume that takes no writes, then the server
   crashes, then it restarts with the clock rolled back four epochs or
   more, an opening that was spliced but never recorded can be served
   when replayed. That is a distinguisher for an active prober, not a
   risk to clients, and it needs three faults at once, the first of them
   made rare by the boot reserve. Operators keep the state directory on a
   healthy volume and alert on its write errors. A tag for an epoch below high-water - 1 is never served, and
   while the clock reads below high-water - 1, nothing is. A clock set far
   ahead by mistake thus splices everything until real time catches up,
   which fails closed.

   The server locks its state directory, and a second server on it fails
   to start: two caches over one key would each serve an opening the
   other has served. One server serves all of a host's listeners, IPv4 and
   IPv6 alike.
3. **On the serve path, mirror a node's failures.** A peer that sends
   garbage with no terminator within 4095 + 16 bytes is dropped, as Core drops
   it, and so is a handshake not finished within Core's 60-second connect
   timeout (`-peertimeout`). Only a replay that slips past the cache and the
   epoch can reach this path, and it can't produce a valid record without
   the key. The 60 seconds are the caller's deadline (`StreamPeerTimeout`),
   as §18.7 has it for the client: the codec keeps no timer, and the only
   deadlines it sets are the spec's classify deadlines.

As in spark's design (§5.2 there), the path a prober can reach is real
software, `bitcoind` itself, and the path that is a reimplementation can't
be reached without the key. One holding a leaked spec key can reach the
serve path; per-route keys (§8.3) contain the damage.

**Being the node, not relaying to one.** A splice to a node elsewhere, made
as an ordinary connection, shows a prober that it reached a relay:

- a node's `version` message reports the peer's address when it is
  routable (Core's `PushNodeVersion`), so a node reached that way reports
  the glamour server's address, or none over loopback, where a real node
  reports the prober's;
- every reply carries the extra hop's round trip;
- the server's address never shows up in `addr` gossip or node crawlers,
  and a bare `:8333` that isn't a known node is itself a signal (spark's
  §6 item 4).

A transparent splice, in which the node sees the prober's own address,
removes the first, and a node close by removes the second. §18.6.1 lets
the deployment choose how far to go.

**What still differs: the classify window.** Core answers a key as soon as
the first bytes rule out v1; the glamour server answers only once it has
the tag, or the deadline has passed. A prober that sends between 1 and
63 + t bytes and waits sees the deadline, then a node's answer, where a
node answers within a round trip. A short deadline and a local `bitcoind`
keep that small, and a 16-byte tag narrows the window to 1 to 79 bytes. It
remains a tell for a prober that sends a partial opening, and G5c measures
it.

#### 18.6.1 The masquerade is pluggable

glamour classifies; the deployment decides where an unauthenticated
connection goes. `prog.NewStreamServer` takes a masquerade, which
`Accept` calls in the caller's goroutine, returning when the splice ends.
The prefix is what classification read, at most the opening through the
tag; the rest stays in the socket for the relay:

```go
// A StreamMasquerade takes over a connection the server won't serve,
// whose first bytes, already read, are prefix.
type StreamMasquerade interface {
	Splice(conn net.Conn, prefix []byte) error
}
```

glamour ships two, and lantern-box's `glamour` inbound picks one from its
configuration, which clients never see (as on QUIC, §8.2):

- **`dial`**: an ordinary connection to an upstream from a list, chosen
  per peer by the peer's source address, as spark's egress does (spark
  `upstream.rs`), so a prober sees one node's user agent and height across
  connections. The choice is an HMAC of the IPv4 address or the IPv6 /64,
  not the port, under a seed the configuration can pin so that it survives
  restarts: a host is commonly given a /64, and a prober rotating through
  it would otherwise see several nodes behind one server. It runs
  anywhere, unprivileged, and has all three tells above.
- **`transparent`** (Linux only): a connection from the prober's own
  address, so the node sees, answers and bans the real peer. glamour binds
  with `IP_TRANSPARENT` and sets the socket's mark (`SO_MARK`); the
  routing that brings the node's replies back is the host's, set up by
  the deployment, not glamour. It needs `CAP_NET_ADMIN`. It dials in the
  prober's family, an IPv4-mapped address as IPv4, and takes a nonzero
  mark and one upstream, the server's own node-side address.

Both take a `WrapUpstream func(net.Conn) net.Conn` hook, the supported way
for the owner to track the upstreams and close them, as lantern-box does
on Close: a splice half-closed toward a silent upstream otherwise waits on
it forever. glamour calls it on each upstream it dials, once the dial
succeeds and before relaying, and splices through what it returns, which
it still closes when the splice ends. Closing the wrapped upstream ends a
splice waiting on it; once the upstream has ended, the relay waits on the
peer's connection, so an owner that ends every splice on Close closes the
accepted connection as well, as lantern-box does. The relay passes an end of stream on
as a half-close, so a wrapper without `CloseWrite` keeps the upstream's,
and one with `CloseWrite` must pass it on. The dial masquerade's `Dial`
override stays for tests.

Those two cover the deployments this cover needs, with no change to
glamour or to a spec:

| Deployment | Masquerade | Fits | Tells left |
|---|---|---|---|
| A node on the server | `transparent`, to a node in a local namespace | a long-lived server | the classify window |
| A node per region, shared by servers that come and go | `transparent`, routed to the node over a tunnel (WireGuard or GRE) that doesn't rewrite source addresses | ephemeral servers on cheap-egress hosts, with one node synced once | the classify window, the hop to the node, small within a region, and, for every server beyond the first a node fronts, its absence from gossip |
| A public or remote node, or a pool of them | `dial` | tests, and passive DPI only | all three above |

For the local node, the routing is:

- `bitcoind` listens on 8333 in its own network namespace, reached over a
  veth pair, and advertises the server's address and port with
  `externalip=S:8333`, while the inbound owns 8333 on the host. The
  namespace's default route goes via the host end of the veth, and the
  host SNATs `bitcoind`'s own outbound connections (its peers, and the
  initial block download) to S;
- the inbound dials it from the prober's own address, IP and port both,
  binding with Linux `IP_TRANSPARENT`, and sets the socket's mark
  explicitly (`SO_MARK`), as go-mmproxy does. The port matters: Core's
  `version` message reports the address and port it sees the peer at
  (`addr_recv`), so an upstream connection from another port would tell
  the prober it was relayed. The binding doesn't collide with the inbound's
  accepted socket, since the two 4-tuples differ in their destination. mangle OUTPUT saves that mark on the connection
  (`CONNMARK --save-mark`), and mangle PREROUTING restores it on packets
  arriving from the veth (`CONNMARK --restore-mark`);
- an `ip rule` matching both the mark and the host end of the veth as the
  input interface sends those replies to a table holding
  `local 0.0.0.0/0 dev lo`, so they reach the inbound's socket instead of
  leaving by the default route.

The rule needs both conditions. On the mark alone, it would catch the
inbound's own outgoing SYN, which carries the mark too, and deliver it
locally instead of to the namespace. On the interface alone, it would
also deliver `bitcoind`'s own outbound connections locally, which carry no
mark, and the node would stop peering.

For a regional node, the same rules apply with the tunnel in place of the
veth: the server routes the marked connection to the node over the
tunnel, and the node's host routes the replies, addressed to the prober,
back through it rather than out to the internet. Each server that fronts
the node splices to a node-side address of its own: the node listens on
one tunnel address per server (`-bind` on each), with return routing to
match. A prober can open connections to two servers from the same address
and port, and splices to one shared node address would then be the same
4-tuple at the node, which can't hold both.

Gossip is the regional node's limit. Core takes `-externalip` more than
once, but they are candidates: it announces the one that scores best
(`GetLocal`, which doesn't rotate ties), so other addresses of the same
family never enter gossip. A node therefore stands in for one server
fully; a second server it fronts serves the cover but never appears among
reachable nodes, which a prober that checks a crawl can see. Give each
server its own node where that matters, and count it among the regional
row's tells (§18.6.1) where it doesn't. In
every mode the node
itself (Core 27.0 or later, so v2 is on by default; pruned is enough) is
deployment, not glamour: its sync, its image, and where it runs.

**Choosing hosts.** Where a cover runs matters as much as its wire image.
A Bitcoin cover blends in only on networks where nodes are common: in a
December 2026 crawl of reachable nodes, Hetzner, OVH, Contabo and
DigitalOcean host the most, and Gcore and Zenlayer host none. Those
providers are also among the cheapest for egress, which a proxy's traffic
needs. So lantern-cloud assigns a cover spec only to tracks on providers
and regions that suit it, as it assigns any spec by level (§8.4). That is
track configuration, not glamour.

### 18.7 The client side

A client whose clock is more than one epoch off gets a tag the server
rejects, so it is spliced to `bitcoind`, and the flight it gets back
carries no terminator it can find. The same happens to a client whose
opening segment is lost and retransmitted past `accept_ms`. It gives up
once it has scanned 4095 + 16 bytes or the deadline its caller set on the
connection passes, redials with a fresh opening, and reports the failure
in telemetry, where a run of them points at clock skew or interception.
The codec keeps no timer of its own: as with crypto/tls, the caller bounds
the handshake with the connection's deadlines.

`prog.WrapStream` already sits under the TLS stack in lantern-box's
`glamour` detour outbound. With a `stream` section, it frames the whole
stream rather than cutting the first flight. On the client, the cover
goes under an inner protocol that encrypts and authenticates on its own,
since the cover's keys protect nothing from a holder of the spec key:
vless or trojan *with* TLS (or REALITY), or Shadowsocks 2022. vless and
trojan without TLS carry their payload in the clear and must not be used.
Only TLS 1.3 among these is forward-secret; Shadowsocks derives its keys
from the long-term key, so recordings of it are readable once that key
leaks. The detour chain is the same as for G3c1. With TLS inside, the
ClientHello is hidden by the cover, so `tls.client_hello` rules don't
apply.

### 18.8 Open questions

- Interoperating with spark's egress: a lookalike can't complete real
  BIP324 with spark-wasm-server. A variant with real ElligatorSwift and
  ECDH would need secp256k1 in glamour (a C dependency, or a pure-Go
  implementation) and a handshake that branches on the peer's key, beyond
  what a spec describes. Leave real BIP324 to spark unless the fleets
  merge.
- The P2P opening's record sizes, and whether the flights' timing matches
  Core closely enough, are measurements against Core, in G5c.
- The nodes are deployment work in lantern-cloud and the server image,
  whichever row of §18.6.1's table a region uses: syncing a pruned node
  once and starting others from its image, and, for a regional node, the
  tunnel and routing to it. The `transparent` splice needs `CAP_NET_ADMIN`
  (for `IP_TRANSPARENT` and `SO_MARK`) and the host's routing and iptables
  rules, which a containerized lantern-box inbound gets only with host
  networking or a privileged sidecar that sets them up. Where it can't,
  `dial` is the only option, with its stated tells.

## 19. The CircumVolve evaluator (G4)

### 19.1 Goal and scope

G4 connects CircumVolve (Zohaib et al., CCS 2026, §4.8) to glamour, so
that it searches for specs, not programs, against live censors. Every
strategy it reports must be one we can deploy as a track: it compiles,
completes a real handshake through the real stack, and carries data past the
point where the censor acts (§17.7).

The first scope is the one glamour covers best:
- **Protocols:** QUIC on `hysteria2x` tracks, with everything §3 and §17.2
  give it (rules, engine actions, framing, transport knobs). DNS follows,
  scored by whether the right answer arrives. TLS over TCP waits for G3c2:
  G3c1's record and write cuts are too narrow a space to search on their own.
- **Censors:** China and Russia first, where §4.7's measurements say per-flow
  QUIC inspection is what blocks us. Iran comes later and with low
  expectations: during its shutdowns it throttles UDP and whitelists
  protocols, and no shaping gets past a whitelist.

G4 doesn't address IP and domain enumeration, active probing or
classifiers over a whole session's shape. A spec that evades per-flow DPI
still runs to a server the censor can find by other means. G5 (§18), and
the bandit's rotation, address those.

### 19.2 What changes in CircumVolve

CircumVolve is OpenEvolve: a MAP-Elites archive over islands, with an LLM
proposing diffs to the code between `EVOLVE-BLOCK` markers, and an
evaluator returning metrics and artifacts. Its QUIC scenario evolves a
Python program that prints one Initial as hex. The evaluator sends it with
`nc` and scores the server's replies: once, against an in-path censor, and
five times against an on-path one such as China's, scoring the replies that
arrived (§4.8). Our fork (`getlantern/circumvolve`) keeps the loop and
replaces the rest:

- **The candidate is a spec.** The evolved file is a glamour spec in JSON,
  pretty-printed one element per line so OpenEvolve's line diffs apply,
  with its `rules` between the markers. The markers are comment lines,
  which JSON doesn't allow, so the evaluator strips them before compiling.
  A diff to a spec is small and readable, which suits OpenEvolve's diff
  mode. The markers are only a convention to the model: OpenEvolve applies
  a diff anywhere in the file. So each scenario has a fixed base, every
  section of the spec but `rules` (its `transport`, `framing` and the
  rest), and the compile stage refuses a candidate whose sections outside
  `rules` differ from the base's, before anything runs.
- **The prompt is generated.** It carries `glamour vocab --level N`, the
  JSON Schema of the units, actions, positions and bounds the target
  clients' rules can use, in place of the hand-written fuzzing hints. It
  also carries the censor model for the scenario's country (§4.7's table),
  and the seeds' results. The schema comes from the build, so the
  vocabulary grows without prompt edits. It is a guide, not a filter:
  `vocab.go` says Compile is the final judge, and the compile stage
  (§19.3) is what rejects a spec. The vocab covers `rules` and `defs` only,
  so the first scenarios evolve rules alone. Searching `framing` and
  `transport` waits for the vocab to describe them.
- **Seeds.** The builtins' rules (`glamour list`), each of §4.8's
  strategies written as rules where rules alone express it (G2's `insert`
  and `tamper` actions do, for the decoy, the fake ACK, the reserved bits
  and the CRYPTO split), and an empty spec as the unshaped baseline. The
  baseline is unshaped only on the harness's stack (§19.4), which turns off
  the cutting quic-go does by default. A strategy or builtin that needs
  more than rules gets a scenario of its own, whose base carries what it
  needs, so it is never seeded in a form that misrepresents it: the dual
  ClientHello needs `transport.tls.sni: none` beside its decoy, the fake
  punycode needs `transport.tls.sni: punycode_hex` (the paper's form) or
  `punycode_keyword` (the evolved one) and no rules, and a
  framing builtin needs its `framing`. A scenario's base is fixed for its
  whole search, so its results are comparable.
- **Feature dimensions.** MAP-Elites keeps diversity on two axes: the
  success rate, and the mechanism family, which is the set of vocab entries
  the spec uses. The family axis keeps it from converging on one trick in
  many spellings. OpenEvolve's dimensions are scalar metrics it scales
  into bins against the range seen so far, so a new family can move the
  existing ones between bins. The fork therefore maps each spec's set to a
  category, the index of its most specific entry class from a table the
  fork keeps, and bins that dimension by the category itself, with fixed
  bounds from the table's size, never by the observed range. Listing the
  entries a spec uses needs a new `Program` method (G4a).

### 19.3 The evaluation of one candidate

```mermaid
sequenceDiagram
    autonumber
    participant CV as CircumVolve<br/>evaluator.py
    participant GC as glamour check
    participant LB as loopback<br/>docker
    participant LD as censor ladder<br/>docker
    participant CO as coordinator
    participant AG as in-country agent<br/>glamour-loop, then glamour-eval
    participant SV as test server<br/>outside the country

    CV->>GC: stage 1, compile the spec
    GC-->>CV: class, level, overhead or the compile error
    Note over CV: canonical hash, reused within the run and day
    CV->>LB: stage 2, a full transfer with no censor
    LB-->>CV: works through the harness stack?<br/>normalizer from §16 phase 3
    CV->>LD: stage 3, every enabled rung
    LD-->>CV: per-rung verdicts, the gate's decision
    CV->>CO: stage 4, a gate pass or a sampled failure
    Note over CO: §19.10
    CO->>AG: run k times, each on a fresh server port
    AG->>SV: handshake, 50 to 100 KB, then a late exchange
    SV-->>AG: bytes echoed, checked byte for byte
    AG-->>CO: per run, the stage reached and the timings
    CO-->>CV: success rate, artifacts, or void if a control failed
```

The stages run inside one evaluation call, cheapest first. OpenEvolve's own
cascade isn't used: it gates each stage on the score, and when a later stage
times out it keeps the earlier stage's score as the program's fitness, so a
spec that passed loopback could rank as an elite without an in-country run.
Here a candidate's fitness is zero unless stage 4 scored it, and the
evaluation's timeout covers stage 4's runs, confirmation included. G4a's
Docker-only search (§19.8) has no stage 4: it scores in docker instead,
against OpenGFW in G4a and against a ladder of censors from G4a2 (§19.9), as a separate, offline fitness in a separate archive, and
nothing from that archive is deployed or seeds a live search without being
scored live.
1. **Compile.** `glamour check --max-level N` on the spec: it fails if the
   spec doesn't compile, or if its level is above the scenario's, since
   the target clients couldn't run it (§8.4; the flag is new, G4a). A
   compile error is returned as the candidate's artifact, so the model sees
   why, and scores zero. A compile note counts against the score (§17.7
   item 1). The canonical hash of the spec, without its `name`, names the
   candidate. A result is reused only within the same run, vantage point
   and day: censorship changes by the hour, so an older score says little.
2. **Loopback.** A client and a server in docker with no censor: the full
   handshake and transfer through the same client and server the
   in-country stage uses, so a spec that passes here can run there. That
   is G4a's `glamour-loop` through G4b, as G4a's search already runs it,
   and `glamour-eval` on `hysteria2x` from G4b2 (§19.10), first against a
   stock hysteria2 inbound and with the normalizer once §16 phase 3 adds
   it (§19.4). It rejects the many specs that compile but break
   the connection, as engine operations can (§3.4), without spending an
   in-country run.
3. **The ladder.** Every enabled rung of §19.9, in docker. In a live
   search it gates the next stage (§19.10): a spec goes in country only if
   it passes its country's rung, apart from a sample of the specs it
   stops.
4. **In country.** The
   agent at the scenario's vantage point runs the spec k times (§19.4). Specs that reach a success rate of at least one half
   are run k more times, and at a second vantage point in the same
   country, before the archive counts them as elites. If the controls void
   the batch (§19.4), the evaluation waits and runs it again, a bounded
   number of times; one still void at the end scores zero and says so in
   its artifact.

### 19.4 The harness

The harness lives in lantern-box as `cmd/glamour-eval`. §17.7 requires
the stack a Lantern client runs, which is lantern-box's, and glamour stays
free of lantern-box (§17.4). It has two roles:

- **`glamour-eval server`**, outside the country. It runs the `hysteria2x`
  inbound with glamour and its normalizer on a pool of ports (until §16
  phase 3, a stock inbound: see below), and an echo
  service behind it, and logs when each run's datagrams arrive. Its
  certificate is self-signed for a domain the country's censor blocks, and
  the client pins it (`pinServerCert`, §8.3) and sends that domain as its
  SNI, so the unshaped connection is blocked. No CA issues a certificate
  for a domain we don't own, and the pin makes one unnecessary.
- **`glamour-eval client`**, on the in-country VPS. It takes a job (a spec
  and a list of server ports), and for each run it dials through the
  `hysteria2x` outbound with the spec, sends 50 to 100 random KB, reads
  them back, waits past the country's block onset, and makes one last
  exchange. It reports the stage each run reached (dial, handshake,
  transfer, late exchange), the bytes moved and the timings. With a flag,
  it also captures the run's first packets for the artifact.
- **The client's stack is plain.** The quic-go fork under `hysteria2x`
  cuts the ClientHello in the middle of the SNI by default, and that alone
  evades the GFW (§8.1, §4.8). With it on, the unshaped control would pass
  in China, and every search would measure glamour on top of an evasion
  already present. The harness's client therefore turns SNI cutting off,
  with quic-go's process-wide switch in the harness's own process (below);
  Chrome parroting is already off in `hysteria2x`. A per-connection option
  waits for the move to photon. A spec that wins is checked again on the production stack
  at confirmation, since that is what users run. Under G4b, whose
  confirmation runs still use `glamour-loop` (§19.10), that check moves to
  G4b2, and no G4b elite becomes a track (G4d) without it.

The coordinator runs beside CircumVolve and drives the agents over SSH, as
CircumVolve's remote mode does today. It owns three things:

- **Ports.** A detected run leaves a residual block (§4.7): 180 s on the
  server port in China, and 420 s on the 4-tuple in Russia, refreshed by
  every packet. The coordinator keeps a cooldown table per vantage point,
  server address and port, and gives each run a port no run touched within
  the window. Russia's block is per 4-tuple, so a new source port suffices
  there. China's is per destination port, so the pool sets throughput:
  with 200 server ports, one run every second or so. The pool sits below
  the client's source ports (below 32768, Linux's ephemeral range starting
  there): the GFW skips flows whose source port is at or below the
  destination port (§4.7), so a pool above them, as §8.3 recommends for
  production, would exempt every run and void every batch.
- **Controls.** Censorship changes by the hour, and a run means nothing
  without them. Every batch runs two controls with its candidates:
  - the empty spec, which must fail, proving the censor is active on this
    path now;
  - a known-good spec, a framing builtin, which must pass, proving the
    path and server work. QUIC v2 would serve too once the sing-quic
    `Versions` patch (§8.1) lands.

  If either control goes the wrong way, the batch is void: its candidates
  get no score, and are queued again, rather than scored on noise. So is a
  batch any of whose servers fails to start, or exits before its runs end.
  Each spec has its own server, so the controls passing says nothing about
  a candidate's, and runs against a dead server time out as a block does.
- **Onset.** §17.7 asks for a final exchange after the measured block
  onset. The coordinator measures it from the failing control, whose
  client keeps a timestamped trace of every datagram it sends, each
  numbered in its payload, while the server logs each arrival. A control
  whose handshake stalls stops sending on its own, so after the Initial it
  sends probe datagrams on a fixed schedule, every 250 ms for 10 s, so a
  drop is seen, not inferred from silence. The onset is when sustained loss
  begins: the first sent datagram from which none of the rest arrived, not
  the first one lost, since an isolated UDP loss before the block is common.
  A control with no such point sets no onset. The late exchange is made at
  the largest onset among the vantage point's recent controls plus a
  margin, never before, so a fast candidate can't finish before the block
  would start. In Russia the block starts at once (§4.7), so the onset is
  about zero there and the margin alone sets the wait.

The score is the success rate over the runs, with a byte mismatch counting
as a failure. A small penalty for overhead breaks ties toward cheaper specs.
It is measured, not computed: the loopback stage counts the bytes the spec
puts on the wire for its fixed transfer against the unshaped baseline's, so
injected, duplicated and padded traffic counts. `MaxOverhead` covers only
framing headers and tails, and would score every rule spec alike.

**The first `glamour-eval`.** Two parts of the harness above wait on work
that isn't done, and the first `glamour-eval` (G4b2) stands in for them:

- **A stock server.** Until the `hysteria2x` inbound has the Initial
  normalizer (§16 phase 3, §3.4), `glamour-eval server` runs a stock
  hysteria2 inbound, configured for its spec's class as in §2's table. A
  `client_only` spec, the empty control included, gets a plain inbound with
  no obfs, and a `stock_compatible` one an inbound with the native obfs it
  matches. Each spec in a batch, controls included, runs against its own
  server process on its own ports, so the empty control never meets an
  inbound that expects obfs, where it would fail with no censor on the
  path.
  A stock server closes the connection on the Initials an `engine` spec's
  Initial operations produce (§3.4), and it can't undo custom framing,
  such as `utpshape`'s, at all. So only `client_only` and
  `stock_compatible` specs are searched in country, the classes the
  `hysteria2x` outbound accepts against a stock inbound, and the
  production-stack check covers server-dependent specs only once the
  normalizer joins.
  The known-good control's framing builtin must then be a
  `stock_compatible` one, such as `salamander-compat`. The server keeps a
  place for the normalizer between its socket and the inbound, and refuses
  `engine` specs until it is filled.
- **SNI cutting off by environment.** Rather than through an option in
  lantern-box's QUIC options, the client turns quic-go's ClientHello
  scrambling off with quic-go's process-wide environment variable,
  `QUIC_GO_DISABLE_CLIENTHELLO_SCRAMBLING`, set as the process starts. A
  process-wide switch would be wrong in a Lantern client, whose other QUIC
  connections should keep the cut, but `glamour-eval` is a dedicated
  process that runs only the harness's connections, so it is acceptable
  there. It is the harness's one QUIC-stack knob, behind one function.
- **Then photon.** The QUIC stack under `hysteria2x` is expected to move
  from quic-go to photon, Lantern's own QUIC implementation, which will
  carry such knobs per connection, as options rather than the process's
  environment. The harness's switch moves to that option then.

### 19.5 Vantage points and validation

Datacenter VPSes are where the search runs, not where it ends. A
datacenter's path to the border isn't a home's or a phone's. Russia's TSPU
behaves differently per ISP (Xue and Ensafi, IMC 2024), and China varies by
province (the Fujian reports).

| Tier | Where | What it proves |
|---|---|---|
| Search | One in-country VPS per country, plus a second for confirmation (§19.3); how each is sourced is in §19.10 | The spec evades the censor on a datacenter path |
| Validation | Residential proxies (oxylabs, packetstream) for TCP specs. A proxy ends the TCP connection and writes the stream again in its own segments, so only a spec's record splits survive it, not its TCP write cuts. Most residential proxies can't carry UDP, so QUIC specs skip this tier | The spec's record-level shaping evades it on consumer paths |
| Canary | A track lantern-cloud assigns to a small share of clients that advertise the spec's level (§8.4), measured by the bandit | It works for users, across their ISPs |

A spec reaches users only through the canary tier, and through the review
of §19.6.

### 19.6 From a result to a track

The run ends with the elites, each with its evidence: the runs, vantage
points, dates, controls and timings. Before one becomes a track:
- **Review.** A person reads the spec. A search optimizes for evasion
  today, and can do it with a fixed, unusual pattern a censor can match
  tomorrow. A rule that always produces the same bytes is turned into a
  distribution (§17.4 item 3) and evaluated again.
- **Track.** lantern-cloud creates the track with the spec, gated on the
  client's level and on the server image (§8.3, §17.4 item 7), and seeds the
  bandit's per-country prior with the result.
- **Regression.** The coordinator runs every deployed spec again weekly,
  with the controls, and reports the ones that stopped passing before the
  bandit sees users fail.

### 19.7 Safety and cost

- **Traffic.** Every connection goes to our own test servers. The blocked
  domain appears only in the ClientHello, as the trigger; no blocked
  content is fetched. Test servers are on addresses and providers apart
  from production, so a server the censor learns about costs nothing.
- **VPSes in the censored countries** carry account and legal exposure.
  They're rented from providers that accept them, under the company's
  accounts, and used only by the agent.
- **Cost.** About two to three VPSes per country and two to three test
  servers, roughly $20 to $50 a month each. The paper puts its model calls at
  about $10 per 100 iterations with GPT-5.1 (per the circumvention
  corpus's notes on it). Our runs are slower than
  its single Initial, because each needs a handshake, a transfer and the
  onset wait, about 15 to 30 seconds, so a 300-iteration search with k = 3
  and parallel runs takes hours, not minutes. Provisioning waits for
  approval of the cost.

### 19.8 Phasing

| Phase | Work |
|---|---|
| G4a | The fork emits specs: the spec-as-candidate scenario, the generated prompt from `glamour vocab`, the compile stage and the loopback stage. In glamour, `glamour check --max-level` and a `Program` method listing the vocab entries a spec uses. A search runs end to end against OpenGFW in docker, with no VPS |
| G4a2 | The censor ladder (§19.9): CensorLab as the docker censor, with scripts for the measured GFW and TSPU and for stronger hypothetical censors, and OpenGFW kept as one rung |
| G4b | The in-country stage behind the ladder's gate (§19.10), first with G4a's `glamour-loop` as the in-country client: the gate, the sample of gate failures, the coordinator with ports, controls and onset, and China vantage points provisioned per run through Alibaba Cloud |
| G4b2 | `glamour-eval` client and server in lantern-box: the client on the `hysteria2x` outbound with glamour, SNI cutting off through quic-go's process-wide switch and Chrome parroting already off; the server a stock hysteria2 inbound, so only `client_only` and `stock_compatible` specs, until the normalizer joins with §16 phase 3 (§19.4). It replaces `glamour-loop` in the in-country stage and unblocks `next-shape` (§19.9) |
| G4c | Russia, starting on a standing machine and then at a second ISP, then the confirmation vantage points; the DNS scenario on `DNSClient` (§17.7: scored by the right answer) |
| G4d | The path to a track: the evidence export, review, canary tracks through lantern-cloud, and the weekly regression |
| Later | Iran, once a vantage point is sourced and `next-sni` is enabled, since an Iran scenario gates on it (§19.10); TLS over TCP once G3c2 opens ClientHello content, and G5's stream framing as a search space once it ships |

### 19.9 The censor ladder (G4a2)

G4a scored candidates offline against OpenGFW, one fixed analyzer that we
didn't write and can't extend. An offline search is only as good as its
censors, and two limits followed from having one:

- **It can't model a particular country.** OpenGFW's QUIC analyzer is
  neither the GFW nor the TSPU. It differs from both on the table in §4.7,
  so a spec could beat it for a reason neither real censor shares, or lose
  to it for one neither has.
- **It can't be made harder.** The evasions in §4.7 each defeat a censor
  measured today: framing and QUIC v2 defeat both, while low source ports
  and splitting the Initial defeat the GFW (splitting is untested on the
  TSPU). A search scored only against them mostly rediscovers those, and
  the goal is strategies that survive the next censor, not the last one.

[CensorLab](https://github.com/SPIN-UMass/censorlab) (Sheffey and
Houmansadr, the lab behind CircumVolve) fixes both. A censor in it is a
short per-connection Python script, or CensorLang, its small DSL that is
type- and bounds-checked when it loads. Its `quic` module decrypts an
Initial and returns its SNI and ALPN. Its actions include dropping,
delaying and injecting forged UDP responses, and a script can call an
ONNX classifier. Its NFQ
mode intercepts packets through a netfilter queue as OpenGFW does, so it
takes OpenGFW's place in G4a's middlebox container, and the check that
waits for filtering to start carries over.

A feasibility run (CensorLab at `cdeb63f`, G4a's harness unchanged apart
from the middlebox's start command) confirmed the parts this depends on:

- **Forwarded traffic.** CensorLab's default rule, in the raw table's
  PREROUTING chain, sees the client-to-server traffic the middlebox
  forwards, and it binds its queues before adding the rule. G4a's
  readiness check accepts any NFQUEUE rule, but CensorLab can come up with
  its IPv4 inbound rule missing (only the IPv6 one installed) and still
  install an IPv4 OUTPUT rule, so for CensorLab the check looks for the
  IPv4 NFQUEUE rule in the chain it was told to use.
- **Controls.** With a script that drops Initials carrying the blocked
  SNI, the empty spec was blocked and the framing builtin passed on every
  rules-only seed.
- **Glamour's Initials.** Padded, split, PING-inserted and decoy Initials
  all parse; `parse_initial` decrypts v1 and v2.
- **State across flows.** `host.state` persists per IP across flows, and
  `packet.timestamp` gives a clock, enough for `gfw-2025`'s residual block
  on the destination port from any source port.
- **Cost.** A transfer takes about 4 ms through CensorLab against 2 ms
  through OpenGFW, negligible beside the 5 s control timeouts. The image
  is the large part: the repository's Dockerfile bundles Zeek, Suricata
  and Snort and failed to build in 12 GB of free Docker disk, so the
  scenario builds the flake's slim image (`nix build .#docker-live`,
  about 2 GB, 8 minutes cold) instead. It ran on arm64; amd64 is still to
  be built.

CensorLab is GPL-3.0. It runs as its own container that the harness
doesn't link against, as OpenGFW (MPL-2.0) does now.

**The ladder.** Each candidate runs against every rung the run enables,
each rung its own middlebox run. A run fixes its rungs when it starts and
records them in its snapshot, and its archive is never mixed with one
scored on other rungs: `next-shape` joins only runs started once it
exists, so G4a2's runs score four rungs and later ones five, each set
compared only with itself.

| Rung | Censor | Models |
|---|---|---|
| `gfw-2025` | CensorLab script | the GFW in §4.7: inspects only the first datagram of a 5-tuple flow unseen for 60 s, and only when the source port is above the destination port; decrypts a v1 Initial (v2 passes) and reads the SNI from that datagram alone, never across datagrams; on a match, lets the Initial through and, after the short delay §4.7 records, drops client-to-server packets on (src IP, dst IP, dst port) for 180 s |
| `tspu-2026` | CensorLab script | the TSPU in §4.7: inspects v1 Initials (v2 passes) anywhere in a flow, on all ports; on a match, drops the 4-tuple for 420 s, refreshed by each packet. CensorLab's TSPU-style IPv4 fragment buffering is left off, and no rung models IP fragments (see below) |
| `next-sni` | CensorLab script | a stronger SNI censor nobody has deployed: reassembles CRYPTO frames across datagrams (CensorLab's `quic.new_reassembler()`) and within one, decrypts v1 and v2, ignores ports, and inspects every Initial in the flow's first N datagrams |
| `next-shape` | CensorLab script with an ONNX classifier | a censor that blocks on the shape of a flow's first datagrams (sizes, timing, entropy), not on any parsed field, trained on the unshaped traffic of the harness it scores against background QUIC. G4a's harness sends its own echo protocol (ALPN `glamour-loop`), not Hysteria2, so this rung waits for a harness that runs `hysteria2x` (§19.4, G4b2); trained on the echo protocol, it would score differences users never send |
| `opengfw` | OpenGFW, pinned | real censor code that we didn't write, as a check on our own scripts |

The scripts live beside the scenario, pinned by hash in the run's snapshot
with CensorLab's image ID, as OpenGFW's rules are now. Each one cites the
row of §4.7 or the hypothesis it encodes, so a rung that disagrees with a
newer measurement can be found and changed.

**No IP fragments.** A candidate can still put IP fragments on the wire.
Glamour sets Don't Fragment only on framing specs, and only when it can
reach the UDP socket; G4a's harness hands it a counting wrapper that hides
the socket. So an unframed spec can inject a datagram up to the
2,048-byte wire cap, which a 1,500-byte path fragments. No rung models
what a censor does with fragments, and the middlebox's connection tracking
reassembles them before CensorLab's queue sees them, so the ladder would
score Linux's reassembly rather than any censor. The network keeps a
1,500-byte MTU, as real paths do, and a candidate that sends a datagram
larger than the path allows fails every rung: no deployment can count on
fragments getting through. The check belongs in the harness's
counting wrapper, which every write passes through, periodic and injected
ones included, and it has two requirements:

- **It sees every attempted datagram.** The MTU check uses the largest
  datagram the client tried to send, including writes the kernel
  fragments or refuses, kept apart from the bytes the socket accepted,
  which the controls use to tell whether traffic left the client.
- **Its final counts are complete.** They include every write admitted
  before the connection shut down, timer writes still in progress
  included, and nothing after, so a verdict doesn't depend on how the
  timers are scheduled. Teardown must not wait behind a write blocked on a
  full socket, since closing the socket is what releases it.

How the wrapper meets them, and the tests that pin them, belong to G4a2's
code. The wrapper keeps hiding the socket from glamour: with it, glamour
would set Don't Fragment and also consume the port-unreachable errors
that the controls rely on (below).

Two places where CensorLab's parser, not the script, would decide a
verdict, and each rung must decide instead:

- **What the parser sees through.** `parse_initial` always reassembles
  CRYPTO frames within one datagram and exposes no frame details, so it
  finds the SNI behind three §4.8 strategies that pass the real GFW: a
  ClientHello split across CRYPTO frames in one datagram, an ACK frame
  before the CRYPTO frame, and a decoy CRYPTO frame at a high offset.
  `gfw-2025` therefore blocks all three where the GFW doesn't: it is
  stricter than the GFW there, never looser. Its results label a block of
  these three as an approximation, not a measured verdict, so a candidate
  failing only through them isn't read as failing the GFW. Matching the
  GFW needs a CensorLab option to parse frames one at a time, which we can
  contribute upstream.
- **Initials the parser refuses.** `parse_initial` raises on an Initial it
  finds malformed, such as one with the reserved header bits set. In the
  feasibility run that alone let a reserved-bits seed through, one that
  OpenGFW blocked. A rung must say what such a datagram gets. The measured
  rungs follow the measurements in §4.7 and §4.8: reserved bits set to
  `11` evade the GFW there, so `gfw-2025` passes them, as CensorLab's
  refusal happens to. Where nothing was measured, as for every §4.8
  strategy against the TSPU, the script passes the datagram and marks the
  verdict as assumed in its source and in the rung's results, so an
  unmeasured verdict is never read as a measured one. `next-sni` drops any
  v1 or v2 Initial it can't parse, since a strict censor can afford to.
  The pinned reassembler can't report that for every Initial: it skips a
  parse error in a later Initial coalesced into the same datagram and
  reports the datagram as parsed, with nothing to say it didn't look. So
  `next-sni` needs CensorLab to report each Initial's outcome, the same
  kind of upstream change as parsing frames one at a time, and the rung
  isn't enabled until that change is in the pinned CensorLab. Contributing
  it is part of G4a2.

The censors disagree on more than parse failures. With the same simple
SNI script, CensorLab blocked three seeds that OpenGFW let through (an
Initial decoy, an ACK before the CRYPTO frame, a decoy at a high offset),
and let through the reserved-bits seed OpenGFW blocked. Disagreement is
what the ladder is for, but it means G4a's docker test, which expects seed
08 to pass, must expect a verdict per rung.

**Controls, per rung.** G4a's positive control was a framing builtin, a
spec known to evade. On a hypothetical rung no spec is known to evade, so
the controls change to test the path and the censor separately:

- the empty spec with the blocked SNI must be blocked, proving the censor
  works;
- the empty spec with an SNI not on the list must pass, proving the path
  and server work.

`next-shape` blocks on shape, not the SNI, so for it the pair differs:
unshaped traffic of the harness must be blocked, and background QUIC of
the kind it was trained to allow must pass. Either control going the wrong
way voids that rung's batch, as in §19.4. Every run, control or candidate,
uses a fresh server port, since `gfw-2025` blocks a destination port for
180 s and a control's block would otherwise fail the next run. The ports
come from one pool for controls and candidates alike, below the client's
source ports, as §19.4's allocator does: `gfw-2025` skips flows whose
source port is at or below the destination port, so a port above them
would exempt a run from inspection, voiding the rung through its blocked
control or giving a candidate a pass it didn't earn. G4a's fixed port
4433 sits below Linux's ephemeral range, but a fresh port per run needs
the same rule.

**Onset.** `gfw-2025`'s block starts after the triggering Initial, as the
GFW's does, so a short transfer could finish first. The offline harness
therefore adds §19.4's late exchange, made after the rung's configured
delay plus a margin, and a run passes only if that exchange works too. A
blocked control is a run that sent its Initial toward the censor and then
didn't complete its late exchange, at whatever stage it stopped, and
whose flow the rung's own log shows it blocking: CensorLab's scripts log
each verdict with the flow it applies to, as OpenGFW logs its rule
matches. Missing traffic alone could have another cause on that port, and
the passing control runs on a different one, so without the censor's own
record the pair could validate a rung that never acted. A run
that failed before sending anything, such as a client that couldn't start,
says nothing about the censor and voids the batch, as G4a's control check
does now. So does a failure a censor's drop can't cause, such as a UDP
port-unreachable from the server or a harness error: the rungs drop
packets, so their block shows up as a timeout, and G4a's check already
refuses a connection refusal. How far a
blocked control gets depends on the rung: under `tspu-2026` and OpenGFW
the block is immediate, so it fails during the handshake, with no reply
at all, and never reaches the late exchange; under `gfw-2025` it can get
its first replies before the block starts. Either counts as blocked, as
long as the rung's log records the block.

**The score.** A candidate's offline fitness is the mean of its success
rates over the rungs, so beating a hypothetical rung counts as much as
beating a measured one. A candidate is scored only once every rung has a
valid batch: a voided rung's batch runs again a bounded number of times,
and a candidate with any rung still void at the end gets no score and
isn't cached. Dropping the rung would score candidates over different
rungs, and scoring it zero would charge the candidate for a failed
control. A candidate passes a rung when at least half of its runs on that rung
succeed, the same one-half bar §19.3 uses for in-country elites, applied
here to each rung's batch on its own. The archive gets a feature for the
highest rung passed by its position in the ladder (`gfw-2025`,
`tspu-2026`, `next-sni`, `next-shape`), whether or not the rungs below it
were passed, with a value of its own for passing none, so a spec that
beats only `next-sni` is kept in its own cell rather than crowded out by
the many that beat the first two. OpenGFW counts toward the mean
but not toward that feature, since it models no country.

**Voids and deadlines.** G4a does only half of the void rule today: it
leaves a void uncached but returns a zero, which OpenEvolve still adds to
the database, where it can take an empty cell and be chosen as a parent.
G4a2 marks a void result so that the fork keeps it out of the database.
OpenEvolve's own deadline can end an evaluation first: four rungs, each
with its controls, its runs and their retries, take far longer than one
batch. So the evaluation's timeout is set from the enabled rungs, the
runs per batch, the trial time and the retries, with a margin, and a
result OpenEvolve marks as timed out is kept out of the database the same
way. That timeout can't stop the work: OpenEvolve gives up waiting, but
the synchronous evaluation keeps its worker and containers, and could
still write its cache entry afterwards, which a later evaluation would
return as a score. Two changes close
that. The scenario enforces its own deadline, shorter than OpenEvolve's:
when it passes, it stops its containers and returns a void, so the work
ends close to when OpenEvolve stops waiting. And the evaluation no longer
writes the cache at all: the fork writes the entry after it accepts a
result that didn't time out, from the result it received. A timed-out
evaluation's worker may still finish, but nothing it does reaches the
cache, however long its writes take.

**What it doesn't change.** It remains an offline fitness in its own
archive (§19.3). Beating `next-sni` says a spec survives a censor we
imagined, which is what makes it worth an in-country run (§19.10); it
doesn't put it in front of users.

### 19.10 From the ladder to the country (G4b)

The search ends in the country. The ladder is cheap, and a VPS run is not:
it costs a fresh server port, minutes of onset wait, and a vantage point
that a censor may learn and that may cost money to replace. So the stages
of §19.3 run cheapest first, and each gates the next:

1. compile;
2. loopback;
3. the ladder, every enabled rung;
4. in country, at the scenario's vantage point, then at a second one to
   confirm.

**The gate.** A live search sends a spec in country only if it passes the
rung that models the scenario's country: `gfw-2025` for China, `tspu-2026`
for Russia. A stronger rung can't stand in for it, since none is stronger
in every respect: `next-sni` inspects only a flow's first N datagrams,
while `tspu-2026` inspects Initials anywhere in it, so a long enough
prelude fails `tspu-2026` and passes `next-sni`. Stronger rungs still
count toward the ladder's score and archive feature (§19.9). Two kinds of
verdict on the country's rung are treated differently:

- **Approximations.** A `gfw-2025` block labelled an approximation (§19.9)
  may be one where our model is stricter than the GFW, but G4a2 labels
  from the spec's vocabulary, not from what happened to the blocked flow,
  so the label alone can't let a spec through: a spec would only need an
  unused `split` to buy an in-country run. These specs go to the sample
  below at a higher share, half by default, until the label comes from
  the blocked flow itself (the frame-level parse §19.9 plans upstream).
- **Voids.** A spec whose ladder evaluation is void has no verdict, so it
  is evaluated again, as §19.9 does, not stopped.

Iran has no measured rung yet. An Iran scenario gates on `next-sni`, the
strongest SNI rung, once it is enabled; until then Iran scenarios wait,
which fits Iran coming later (§19.8).

**The sample.** A gate that only ever sends ladder passes in country would
never learn where the ladder is wrong. So a fixed share of the specs the
gate stops, 10% by default, goes in country anyway, chosen at random from
a seed recorded in the run. Sampled specs are scored like any other. The
run records every disagreement between the country's rung and the
censor, with both verdicts and the spec, for someone to fix the rung's
script, in both directions: a spec that fails the rung and passes in
country shows the rung is too strict, and one that passes the rung and
fails in country shows it is too loose, which is the case that wastes VPS
runs. A spec the gate stops and the sample skips scores zero in the live
archive, as §19.3 scores every spec the in-country stage (stage 4) didn't
run, and its artifact names the rung that stopped it, so the model sees
why.

**The client.** G4b starts with G4a's `glamour-loop` as the client of
both its loopback and in-country stages, against a test server outside
the country in the latter, rather than waiting for `glamour-eval` on
lantern-box's `hysteria2x`, which needs glamour in `hysteria2x` first
(G4b2). Loopback has to move with it: a loopback on `hysteria2x` would
both need that integration and vouch for a stack the in-country stage
doesn't run. `glamour-loop` makes a real QUIC v1 handshake
carrying the blocked SNI, which is what the measured censors act on, so it
tests what the gate decided. It can't test a censor that judges the shape
of Hysteria2 traffic, since its echo protocol isn't Hysteria2, and its
client stack isn't the one users run. G4b's elites are therefore
evidence about the censor, not about the production stack: the
production-stack check §19.4 and §17.7 require waits for G4b2, when
`glamour-eval` replaces `glamour-loop`, and no G4b elite becomes a track
(G4d) before it passes that check. G4b2's server starts as a stock
hysteria2 inbound, so its check covers `client_only` and
`stock_compatible` specs; server-dependent specs wait for the normalizer
(§16 phase 3, §19.4). The
in-country stage builds on G4a2's harness changes, the late exchange and
the oversized-datagram check, but G4b still has to add what a real censor
needs and a docker rung doesn't: §19.4's datagram traces, probes and
server arrival log to measure the onset, rather than a rung's fixed
onset, and a cooldown table per vantage point and server port, rather
than G4a2's pool per evaluation. Its controls
are §19.4's, since a real censor keeps no log we can read: the empty spec
must fail and a framing builtin must pass.

**Vantage points.**

| Country | Source | Notes |
|---|---|---|
| China | Alibaba Cloud instances, provisioned through its API for each run and released after it | A fresh instance brings a fresh IP, which a censor hasn't seen probing or flagged, and a region can be chosen per run. Each run's cost is approved before it starts |
| Russia | A standing machine we already have | One ISP at first; a second at another ISP before results count as confirmed (§19.5, G4c) |
| Iran | Not sourced yet | Iran comes later (§19.8) |

**Budget.** The gate cuts how much in-country work a run asks for, but it
can't bound it: a gate can pass nearly everything, and even with no
passes the sample grows with the iterations. So each run starts with an
approved limit on its live work, in in-country runs and in VPS-hours, and
the coordinator checks it before dispatching any batch, counting the
batch's controls, retries and confirmation runs, not only its candidates.
A batch that would cross the limit isn't dispatched: its spec is void,
not zero, since it never ran, and stays out of the archive (§19.9), and
the run reports that it reached its limit. Raising the limit is a new
approval, not a setting the run changes itself.

A check before dispatch bounds runs but not VPS-hours, since an
instance costs while it exists, not only while it runs a batch: through
model calls, ladder retries and offline work between live batches. So
VPS-hours are counted as instance lifetimes, confirmation instances
included, from provisioning to release, and the coordinator enforces them
on its own clock rather than at dispatch:

- an instance idle for longer than a set time, 10 minutes by default, is
  released, and provisioned again when a batch next needs one, which also
  brings a fresh IP;
- when the lifetimes, with the time the live instances would take to
  release, reach the limit, every instance is released at once, whether a
  batch is waiting or not, and no more are provisioned;
- the run has a teardown deadline, after which every instance it
  provisioned is released, whether the run is still going, has failed or
  was stopped. A sweep by tag catches instances a crashed coordinator left
  behind.

The standing Russia machine isn't provisioned or released, so its runs
count against the run limit only. The run also reports how
many specs passed the gate and how many the sample sent, so a gate that
lets nearly everything through, which would mean the ladder isn't
discriminating, is visible early.

### 19.11 Open questions

- **Which model.** CircumVolve used GPT-5.1. The prompt is generated from
  the schema, so the fork can run any model OpenEvolve supports. We should
  compare two models on the same seeds before committing to one.
- **Where the coordinator runs.** On a host outside the censored
  countries, with the agents' SSH keys. It may outgrow CircumVolve's
  per-candidate SSH and need a small job service on each agent.
- **The blocked SNI.** The trigger has to be on the censor's list for the
  protocol tested (the GFW's QUIC list is about 60% of its DNS list,
  §4.7), and stay on it. The coordinator's failing control catches a domain
  that drops off.
