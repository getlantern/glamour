# glamour

Declarative packet shaping for QUIC transports: one engine, driven by a
versioned JSON spec, that injects datagrams, adds headers, applies a
keystream, and pads or fragments packets, so a QUIC transport can look like
something else on the wire.

Status: design only, nothing built yet. See [DESIGN.md](DESIGN.md). Its
"Handoff: starting the glamour work" section lists the decisions already
made and where to start.

The design was written alongside [warren](https://github.com/getlantern/warren),
whose `utpshape` and `transport/hy2` packages are the first consumers.
