# Poly1305 RFC 8439

A small Rust implementation of the Poly1305 one-time authenticator specified in
[RFC 8439, section 2.5](https://www.rfc-tools.org/rfc/rfc8439.txt).

The project implements key clamping, 16-byte block processing, streaming
updates, tag generation, constant-time 16-byte tag comparison, and
best-effort volatile zeroization of internal secret fields.

## Features

- RFC 8439 key setup and Poly1305 arithmetic
- One-shot `Poly1305::mac` API
- Streaming `new` / `update` / `finalize` API
- Constant-time 16-byte comparison helper
- Volatile zeroization for key, accumulator, and buffer data
- Official RFC 8439 section 2.5.2 test-vector verification

## Requirements

- Rust and Cargo
- Rust edition 2024 support

## Build and run

From the project directory:

```powershell
cargo build
cargo run
```

The example calculates both one-shot and streaming tags for the message
`Cryptographic Forum Research Group` and prints the one-shot tag.

Expected RFC 8439 tag:

```text
a8 06 1d c1 30 51 36 c6 c2 2b 8b af 0c 01 27 a9
```

## Usage

Poly1305 is a keyed authenticator, not a general-purpose encryption function.
Use a unique key for every message. Do not reuse an RFC 8439 Poly1305 one-time
key.

### One-shot

```rust
let key = [0u8; 32];
let message = b"example message";

let tag = Poly1305::mac(&key, message);
```

### Streaming

```rust
let key = [0u8; 32];
let mut poly1305 = Poly1305::new(&key);

poly1305.update(b"part one ");
poly1305.update(b"part two");

let tag = poly1305.finalize();
```

Tag comparison:

```rust
let matches = constant_time_eq_16(&computed_tag, &expected_tag);
```

## Security note

This repository is an educational implementation and has not been audited.
For production cryptography, use a maintained cryptography library rather than
a standalone implementation.
