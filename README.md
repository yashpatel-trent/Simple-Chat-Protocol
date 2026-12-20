# Simple Chat Protocol (SCP) – Chat Server and Client in C

A command-line chat program written in C with TCP sockets. One server hosts up to 5 users, and each user runs the client.
I designed my own application protocol for it (SCP) and wrote an RFC for it ([RFC_SCP_v3_YashPatel 1.pdf](RFC_SCP_v3_YashPatel%201.pdf)).

Made for COIS 4310H Computer Networks at Trent University (Fall 2026).

## Features

- **Global and private messages**: `all:hello` or `bob:hello`
- **Who is online**: `who:`
- **Sign off**: `bye`
- Server tells everyone when someone joins or leaves
- Uses `select()` so the server can handle many clients at once
- **Error detection**: every packet has a 16-bit Internet checksum (same as UDP/TCP)
- **NAK and resend**: if the server finds a bad checksum, it sends a NAK and the client resends the packet (like RDT 2.0)
  - The client breaks about 1 in 10 checksums on purpose to test this
- **Message scrambling (ROT cipher)**: clients scramble messages before sending, so the server only sees scrambled text
  - The shift number is kept in `secret.txt` and is never sent over the network

## Example

```
yash types:    bob:Hello there!
server sees:   yash->bob: Uryyb gurer!
bob sees:      [private] yash: Hello there!
```

## Files

| File | What it does |
|------|--------------|
| `server.c` | The chat server |
| `client.c` | The chat client |
| `protocol.h` | Shared packet struct, verbs, limits and the checksum function |
| `secret.txt` | Shared ROT shift (a number from 1 to 25) |
| [`RFC_SCP_v3_YashPatel 1.pdf`](RFC_SCP_v3_YashPatel%201.pdf) | The protocol document (packet format, verbs, checksum, cipher) |

## How to build and run (Linux)

```bash
gcc -Wall -o server server.c
gcc -Wall -o client client.c

./server            # in one terminal
./client yash       # in another terminal
./client bob        # in a third terminal
```

The server listens on port 50718. The client connects to 127.0.0.1, so run everything on the same machine.
Every client needs the same `secret.txt` in its folder.

## What I learned

- TCP socket programming in C (`socket`, `bind`, `listen`, `accept`, `select`, `send`, `recv`)
- Designing a fixed-size packet format and writing an RFC-style spec
- How the Internet checksum works and how ACK/NAK resending works
- Basic symmetric encryption and its limits (ROT is not secure, it is only a proof of concept)

## Author

Yash Patel
