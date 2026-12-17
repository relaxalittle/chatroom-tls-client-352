# TLS Chatroom Client (`tls_client`)

An encrypted terminal/CLI chatroom client written in Rust for CMPT 352. It connects over TLS to `tls_server` (default `127.0.0.1:3500`), verifies the server using `cert.pem`, and translates friendly user commands into the CRLF-terminated UTF-8 Chatroom Protocol.

## Prerequisites

- [Rust](https://www.rust-lang.org/tools/install) (`edition = "2024"`, Rust 1.85+)
- A running TLS chatroom server (`tls_server`) listening on port `3500`
- A copy of the server's `cert.pem` file (copied into this directory or passed as the second argument / `TLS_CERT_PATH`)

## Build, Run, and Test

```powershell
# Connect to default server (127.0.0.1:3500) using ./cert.pem
cargo run

# Connect to a remote server IP/hostname using a specific cert.pem path
cargo run -- 146.86.117.11:3500 cert.pem

# Run unit and TLS integration tests
cargo test
```

## User Commands

### Before Joining
- `<username>` — Join with a `1–16` character alphanumeric username (`a-z`, `A-Z`, `0-9`).
- `/help` — Display command help.
- `/exit` or `/quit` — Disconnect and exit.

### Inside the Chatroom
- `<message>` — Broadcast a public message to everyone in the room.
- `/dm <user> <message>` — Send a private message to `<user>` (aliases: `/pm`, `/msg`, `/w`).
- `/pub <message>` (or `/say <message>`) — Send a public message (useful if the text starts with `/`).
- `//<text>` — Escape syntax to send a public message starting with `/`.
- `/help` — Display command help.
- `/exit` or `/quit` — Leave the chatroom cleanly and close the TLS connection.
