# Userspace TCP/IP Learning Project

> **Educational use only:** This project is for learning how network packets and data transfer work. It is not a replacement for TCP, IP, TLS, or any other standard protocol. Do not use it for real services or sensitive data.

## About

This Rust program sends a sample message between two computers. It builds IPv4 packets and a small TCP-like header in the program, then sends them through raw sockets.

The project uses IPv4 protocol number `253` for this custom traffic. The TCP-like header is part of this project. It is not a real TCP header, and normal TCP programs cannot use it.

## What it demonstrates

- Building and reading IPv4 packet headers.
- Building and reading a simple TCP-like header.
- Starting a transfer with a handshake.
- Splitting data into numbered chunks and sending acknowledgements.
- Sending chunks in a small window and trying again after a timeout.
- Making a shared key with X25519.
- Encrypting and checking packet data with ChaCha20-Poly1305.

## Design and data flow

The sender and receiver each have transfer states. These states describe what each side is doing, such as waiting for the handshake, sending data, or finishing the transfer.

1. The sender splits the message into chunks. In the current example, each chunk is up to 512 bytes.
2. The sender sends a `SYN` packet. It includes the number of chunks, the message size, and the sender's X25519 public key.
3. The receiver creates its own temporary key. It replies with a `SYN+ACK` packet and its public key. Both sides use these keys to make the same shared key.
4. The sender encrypts each TCP-like header and data chunk. It puts the encrypted bytes inside an IPv4 packet.
5. The receiver checks and decrypts each packet, then saves each chunk by its number. It sends an acknowledgement for each chunk.
6. The sender tries again if a chunk is not acknowledged before the timeout. When all chunks arrive, the receiver sends `FIN+ACK`.

The receiver accepts a window of 8 chunks. The sender waits 200 milliseconds before trying a packet again and allows up to 5 tries. These values are set in the source code.

## Project files

- `src/main.rs` opens the raw socket and runs the sender or receiver.
- `src/ipv4.rs` builds, reads, and encrypts the IPv4 packet data.
- `src/tcp.rs` holds the custom TCP-like header, handshake, transfer states, acknowledgements, and retry rules.
- `Cargo.toml` lists the Rust dependencies.

## Requirements

- Rust and Cargo.
- Two computers that can reach each other over IPv4.
- Permission to open raw sockets. This often means running with administrator or root permission.
- A firewall rule that allows the custom IPv4 protocol number `253` between the computers.

On Windows, receiving these packets also uses a Winsock option. Your system and network settings must allow it.

## Run the example

Start the receiver first. Replace the example addresses with the IPv4 addresses of your computers.

On the receiver computer:

```sh
cargo run -- receiver 192.168.1.20 192.168.1.10
```

On the sender computer:

```sh
cargo run -- sender 192.168.1.10 192.168.1.20
```

The first address is the local computer's address. The second address is the other computer's address. The program uses port `9000` on the receiver and port `50000` on the sender. The sender sends a sample message that is set in `src/main.rs`.

Run the example only on a network you control or have permission to use. Raw sockets can send and receive low-level network packets.

## Limits and security

This is a small learning example, not a complete network protocol. It does not implement the full TCP or IP standards. It does not include features such as full connection handling, congestion control, or support for different IP versions.

The public keys in the handshake are not signed or checked against an identity. The encryption code has not been reviewed for real-world use. Do not rely on this project to protect private or important data. Use standard, tested network protocols and libraries for real applications.

## License

This project is released under the MIT License. See `LICENSE` for details.
