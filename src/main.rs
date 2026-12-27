mod ipv4;
mod tcp;

use ipv4::IpV4;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::env;
use std::io;
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::thread;
use std::time::Duration;
use tcp::{ReceiverState, SenderState, TcpHeader, TransferReceiver, TransferSender};

const CUSTOM_PROTOCOL: i32 = 253;

fn parse_ipv4(ip_str: &str) -> [u8; 4] {
    ip_str
        .parse::<Ipv4Addr>()
        .expect("Invalid IPv4 address format (expected e.g. 192.168.1.50)")
        .octets()
}

fn open_raw_socket(local_ip: [u8; 4]) -> io::Result<Socket> {
    let socket = Socket::new(
        Domain::IPV4,
        Type::RAW,
        Some(Protocol::from(CUSTOM_PROTOCOL)),
    )?;

    // Tell the OS kernel we provide our own 20-byte IPv4 header
    socket.set_header_included_v4(true)?;
    socket.set_nonblocking(true)?;

    // Binding to the specific local NIC IP is required on Windows Winsock
    let bind_addr = SocketAddrV4::new(Ipv4Addr::from(local_ip), 0);
    socket.bind(&SockAddr::from(bind_addr))?;

    // Windows Winsock requires SIO_RCVALL to deliver incoming custom-protocol IPv4 packets
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{RCVALL_ON, SIO_RCVALL, WSAIoctl};

        let mut option_value: u32 = RCVALL_ON as u32;
        let mut bytes_returned: u32 = 0;
        let res = unsafe {
            WSAIoctl(
                socket.as_raw_socket() as usize,
                SIO_RCVALL,
                &mut option_value as *mut _ as *mut _,
                std::mem::size_of::<u32>() as u32,
                std::ptr::null_mut(),
                0,
                &mut bytes_returned,
                std::ptr::null_mut(),
                None,
            )
        };
        if res != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    Ok(socket)
}

/// Sends a TcpHeader over IPv4:
/// - If `shared_key` is `Some(key)`, encrypts the TCP header + payload with ChaCha20-Poly1305.
/// - If `shared_key` is `None`, sends unencrypted (used only for SYN / SYN+ACK public key exchange).
fn send_tcp_packet(
    socket: &Socket,
    local_ip: [u8; 4],
    remote_ip: [u8; 4],
    ip_id: &mut u16,
    tcp: &mut TcpHeader,
    shared_key: Option<[u8; 32]>,
) -> io::Result<()> {
    tcp.update_checksum();
    let tcp_bytes = tcp.serialize();

    let ip_pkt = match shared_key {
        Some(key) => IpV4::new(local_ip, remote_ip, *ip_id, tcp_bytes, key)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Payload encryption failed"))?,
        None => IpV4::new_unencrypted(local_ip, remote_ip, *ip_id, tcp_bytes),
    };
    *ip_id = ip_id.wrapping_add(1);

    let raw_bytes = ip_pkt.serialize();
    let dest_addr = SocketAddrV4::new(Ipv4Addr::from(remote_ip), 0);
    socket.send_to(&raw_bytes, &SockAddr::from(dest_addr))?;
    Ok(())
}

/// Receives and validates an IPv4 packet from our peer:
/// - If `shared_key` is `Some(key)`, decrypts & verifies the Poly1305 tag before deserializing TCP.
/// - If `shared_key` is `None`, verifies IPv4 header checksum and reads plaintext handshake TCP.
fn try_recv_tcp_packet(
    socket: &Socket,
    expected_remote_ip: [u8; 4],
    shared_key: Option<[u8; 32]>,
) -> io::Result<Option<TcpHeader>> {
    let mut buf = [MaybeUninit::uninit(); 2048];

    let n = match socket.recv(&mut buf) {
        Ok(n) => n,
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
        Err(e) => return Err(e),
    };

    // Convert initialized slice &[MaybeUninit<u8>] -> &[u8]
    let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n) };

    // Debug
    if bytes.len() >= 20 && bytes[9] == 253 {
        let ip_pkt = IpV4::deserialize(bytes);
        println!(
            "RECV proto=253 len={} src={:?} cksum_ok={} tcp_len={}",
            bytes.len(),
            ip_pkt.source_ip,
            ip_pkt.is_valid_checksum(),
            ip_pkt.payload.len()
        );
    }

    // Filter: must contain 20B IPv4 header + protocol 253 + come from our peer IP
    if bytes.len() < 20 || bytes[9] != CUSTOM_PROTOCOL as u8 {
        return Ok(None);
    }

    let mut ip_pkt = IpV4::deserialize(bytes);
    if ip_pkt.source_ip != expected_remote_ip {
        return Ok(None);
    }

    if let Some(key) = shared_key {
        // Post-handshake: verify checksum + decrypt & authenticate payload
        if ip_pkt.decrypt_payload(key).is_err() {
            return Ok(None);
        }
    } else {
        // Handshake phase (SYN or SYN+ACK): verify IPv4 header checksum
        if !ip_pkt.is_valid_checksum() {
            return Ok(None);
        }
    }

    // Unpack inner TcpHeader and verify TCP checksum
    if ip_pkt.payload.len() < 20 {
        return Ok(None);
    }
    let tcp = TcpHeader::deserialize(&ip_pkt.payload);
    if !tcp.is_valid_checksum() {
        return Ok(None);
    }

    Ok(Some(tcp))
}

fn run_receiver(local_ip: [u8; 4], remote_ip: [u8; 4], local_port: u16) -> io::Result<()> {
    let socket = open_raw_socket(local_ip)?;
    let mut receiver = TransferReceiver::new(local_port, 8); // Accept batches of 8 packets
    let mut ip_id: u16 = 1;

    println!(
        "Receiver listening on {:?}:{} (waiting for X25519 contract from {:?})...",
        local_ip, local_port, remote_ip
    );

    loop {
        if let Some(incoming_tcp) = try_recv_tcp_packet(&socket, remote_ip, receiver.shared_key)? {
            match receiver.on_packet(&incoming_tcp) {
                Ok(Some(mut reply_tcp)) => {
                    // SYN+ACK carries our 32-byte public key so the sender can derive shared_key;
                    // it MUST be sent unencrypted (None). All later ACKs/FINs use receiver.shared_key!
                    let reply_key = if reply_tcp.has_flag(TcpHeader::SYN) {
                        None
                    } else {
                        receiver.shared_key
                    };

                    send_tcp_packet(
                        &socket,
                        local_ip,
                        remote_ip,
                        &mut ip_id,
                        &mut reply_tcp,
                        reply_key,
                    )?;
                }
                Ok(None) => {}
                Err((err, maybe_rst)) => {
                    if let Some(mut rst_tcp) = maybe_rst {
                        let _ = send_tcp_packet(
                            &socket,
                            local_ip,
                            remote_ip,
                            &mut ip_id,
                            &mut rst_tcp,
                            receiver.shared_key,
                        );
                    }
                    eprintln!("Receiver transfer failed: {:?}", err);
                    break;
                }
            }

            if receiver.state == ReceiverState::Completed {
                if let Some(data) = receiver.assemble_data() {
                    println!(
                        "Encrypted transfer complete! Received {} bytes:\n{}",
                        data.len(),
                        String::from_utf8_lossy(&data)
                    );
                }
                break;
            }
        }

        thread::sleep(Duration::from_millis(1));
    }

    Ok(())
}

fn run_sender(
    local_ip: [u8; 4],
    remote_ip: [u8; 4],
    local_port: u16,
    remote_port: u16,
) -> io::Result<()> {
    let socket = open_raw_socket(local_ip)?;
    let mut ip_id: u16 = 100;

    let message = "Hello from custom Rust IPv4 + X25519 ECDH + ChaCha20-Poly1305! ".repeat(50);
    let mut sender = TransferSender::new(
        local_port,
        remote_port,
        message.as_bytes(),
        512,                        // 512 bytes per chunk
        Duration::from_millis(200), // 200ms retransmission timeout
        5,                          // Max 5 retries per packet
    );

    println!(
        "Sender starting X25519 handshake & transfer ({} bytes in {} chunks) from {:?}:{} -> {:?}:{}",
        sender.total_bytes,
        sender.chunks.len(),
        local_ip,
        local_port,
        remote_ip,
        remote_port
    );

    loop {
        // 1. Poll & transmit packets:
        //    - During WaitingAgreement, sender.shared_key is None -> sends unencrypted SYN + public_key.
        //    - During SendingBatch, sender.shared_key is Some(key) -> encrypts every chunk!
        match sender.poll_packets_to_send() {
            Ok(mut packets) => {
                for pkt in &mut packets {
                    send_tcp_packet(
                        &socket,
                        local_ip,
                        remote_ip,
                        &mut ip_id,
                        pkt,
                        sender.shared_key,
                    )?;
                }
            }
            Err(err) => {
                eprintln!("Sender transfer failed: {:?}", err);
                break;
            }
        }

        // 2. Process incoming SYN+ACK (unencrypted) or ACK / FIN+ACK / RST (encrypted)
        if let Some(incoming_tcp) = try_recv_tcp_packet(&socket, remote_ip, sender.shared_key)? {
            if let Err(err) = sender.on_packet(&incoming_tcp) {
                eprintln!("Sender aborted: {:?}", err);
                break;
            }

            if sender.state == SenderState::Completed {
                println!(
                    "All {} encrypted chunks acknowledged! Transfer succeeded.",
                    sender.chunks.len()
                );
                break;
            }
        }

        thread::sleep(Duration::from_millis(1));
    }

    Ok(())
}

fn main() -> io::Result<()> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 4 {
        eprintln!("Usage:");
        eprintln!("  Receiver: {} receiver <LOCAL_IP> <REMOTE_IP>", args[0]);
        eprintln!("  Sender:   {} sender <LOCAL_IP> <REMOTE_IP>", args[0]);
        return Ok(());
    }

    let mode = args[1].as_str();
    let local_ip = parse_ipv4(&args[2]);
    let remote_ip = parse_ipv4(&args[3]);

    match mode {
        "receiver" => run_receiver(local_ip, remote_ip, 9000),
        "sender" => run_sender(local_ip, remote_ip, 50000, 9000),
        _ => {
            eprintln!("Unknown mode '{}'. Use 'receiver' or 'sender'.", mode);
            Ok(())
        }
    }
}
