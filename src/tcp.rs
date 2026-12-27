use std::time::{Duration, Instant};
use x25519_dalek::{EphemeralSecret, PublicKey};

#[derive(Debug, Clone)]
pub struct TcpHeader {
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence_number: u32,
    pub acknowledgment_number: u32,
    pub data_offset: u8, // 4 bits
    pub reserved: u8,    // 4 bits
    pub flags: u8,
    pub window_size: u16,
    pub checksum: u16,
    pub urgent_pointer: u16,
    pub payload: Vec<u8>,
}

impl TcpHeader {
    pub const FIN: u8 = 0b0000_0001; // 0x01 (Bit 0) - Finish
    pub const SYN: u8 = 0b0000_0010; // 0x02 (Bit 1) - Synchronize
    pub const RST: u8 = 0b0000_0100; // 0x04 (Bit 2) - Reset
    pub const PSH: u8 = 0b0000_1000; // 0x08 (Bit 3) - Push
    pub const ACK: u8 = 0b0001_0000; // 0x10 (Bit 4) - Acknowledgment

    pub fn new(
        source_port: u16,
        destination_port: u16,
        sequence_number: u32,
        acknowledgment_number: u32,
        window_size: u16,
        flags: u8,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            source_port,
            destination_port,
            sequence_number,
            acknowledgment_number,
            data_offset: 5,
            reserved: 0,
            flags,
            window_size,
            checksum: 0,
            urgent_pointer: 0,
            payload,
        }
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut bytes: Vec<u8> = Vec::with_capacity(20 + self.payload.len());

        let source_port_bytes: [u8; 2] = self.source_port.to_be_bytes();

        bytes.push(source_port_bytes[0]);
        bytes.push(source_port_bytes[1]);

        let destination_port_bytes: [u8; 2] = self.destination_port.to_be_bytes();

        bytes.push(destination_port_bytes[0]);
        bytes.push(destination_port_bytes[1]);

        let sequence_number_bytes: [u8; 4] = self.sequence_number.to_be_bytes();

        bytes.push(sequence_number_bytes[0]);
        bytes.push(sequence_number_bytes[1]);
        bytes.push(sequence_number_bytes[2]);
        bytes.push(sequence_number_bytes[3]);

        let acknowledgment_number_bytes: [u8; 4] = self.acknowledgment_number.to_be_bytes();

        bytes.push(acknowledgment_number_bytes[0]);
        bytes.push(acknowledgment_number_bytes[1]);
        bytes.push(acknowledgment_number_bytes[2]);
        bytes.push(acknowledgment_number_bytes[3]);

        let data_offset_reserved: u8 = (self.data_offset << 4) | (self.reserved & 0x0F);

        bytes.push(data_offset_reserved);
        bytes.push(self.flags);

        let window_size_bytes: [u8; 2] = self.window_size.to_be_bytes();

        bytes.push(window_size_bytes[0]);
        bytes.push(window_size_bytes[1]);

        let checksum_bytes: [u8; 2] = self.checksum.to_be_bytes();

        bytes.push(checksum_bytes[0]);
        bytes.push(checksum_bytes[1]);

        let urgent_pointer_bytes: [u8; 2] = self.urgent_pointer.to_be_bytes();

        bytes.push(urgent_pointer_bytes[0]);
        bytes.push(urgent_pointer_bytes[1]);

        bytes.extend_from_slice(&self.payload);

        bytes
    }
    pub fn deserialize(bytes: &[u8]) -> TcpHeader {
        TcpHeader {
            source_port: u16::from_be_bytes([bytes[0], bytes[1]]),
            destination_port: u16::from_be_bytes([bytes[2], bytes[3]]),
            sequence_number: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            acknowledgment_number: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            data_offset: bytes[12] >> 4,
            reserved: bytes[12] & 0x0F,
            flags: bytes[13],
            window_size: u16::from_be_bytes([bytes[14], bytes[15]]),
            checksum: u16::from_be_bytes([bytes[16], bytes[17]]),
            urgent_pointer: u16::from_be_bytes([bytes[18], bytes[19]]),
            payload: bytes[20..].to_vec(),
        }
    }

    pub fn has_flag(&self, flag: u8) -> bool {
        (self.flags & flag) != 0
    }

    pub fn calculate_checksum(&self) -> u16 {
        // Grab the 20 header bytes with header_checksum temporarily set to 0
        let mut copy = self.clone();
        copy.checksum = 0;
        let header_bytes = copy.serialize();
        let header = &header_bytes[..20];

        let mut sum: u32 = 0;

        // Sum every 2 bytes (16-bit word)
        for chunk in header.chunks(2) {
            let word = u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
            sum += word;
        }

        // Fold any 32-bit overflow carries back into the lower 16 bits
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        // One's complement (flip all bits)
        !(sum as u16)
    }

    pub fn update_checksum(&mut self) {
        self.checksum = self.calculate_checksum();
    }

    pub fn is_valid_checksum(&self) -> bool {
        self.checksum == self.calculate_checksum()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Contract {
    pub total_packets: u32,
    pub total_bytes: u32,
    public_key: [u8; 32],
}

impl Contract {
    pub fn new(total_packets: u32, total_bytes: u32, public_key: [u8; 32]) -> Self {
        Self {
            total_packets,
            total_bytes,
            public_key,
        }
    }

    pub fn serialize(&self) -> [u8; 40] {
        let mut bytes: [u8; 40] = [0u8; 40];
        let total_packets_bytes: [u8; 4] = self.total_packets.to_be_bytes();
        let total_bytes_bytes: [u8; 4] = self.total_bytes.to_be_bytes();
        bytes[0] = total_packets_bytes[0];
        bytes[1] = total_packets_bytes[1];
        bytes[2] = total_packets_bytes[2];
        bytes[3] = total_packets_bytes[3];
        bytes[4] = total_bytes_bytes[0];
        bytes[5] = total_bytes_bytes[1];
        bytes[6] = total_bytes_bytes[2];
        bytes[7] = total_bytes_bytes[3];
        bytes[8..40].copy_from_slice(&self.public_key);
        bytes
    }

    pub fn deserialize(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 40 {
            return None;
        }
        Some(Self {
            total_packets: u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            total_bytes: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            public_key: bytes[8..40].try_into().ok()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverState {
    WaitingContract, // waiting for the contract to be sent
    Receiving,       // receiving data
    Completed,       // data has been received successfully
    Failed,          // transfer failed due to an error
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferError {
    InvalidContract,     // Payload wasn't 8 bytes or total_packets == 0
    ContractTooLarge,    // Exceeds your max memory limit (e.g. > 50 MB)
    UnexpectedPacket,    // Received data before SYN handshake
    OutOfBoundsSequence, // sequence_number >= total_packets
    ConnectionReset,     // Peer sent RST flag
    Timeout,             // Peer stopped responding after N retries
}

pub struct TransferReceiver {
    pub state: ReceiverState,
    pub local_port: u16,
    pub remote_port: u16,
    pub window_size: u16,
    pub total_bytes: u32,
    pub buffer: Vec<Option<Vec<u8>>>,
    pub received_count: usize,
    pub public_key: Option<[u8; 32]>,
    pub shared_key: Option<[u8; 32]>,
}

const MAX_TRANSFER_BYTES: u32 = 50 * 1024 * 1024; // 50 MB safety cap

impl TransferReceiver {
    pub fn new(local_port: u16, window_size: u16) -> Self {
        Self {
            state: ReceiverState::WaitingContract,
            local_port,
            remote_port: 0,
            window_size,
            total_bytes: 0,
            buffer: Vec::new(),
            received_count: 0,
            public_key: None,
            shared_key: None,
        }
    }

    /// Helper: switches state to Failed and builds an RST packet to notify the peer
    fn abort_with_rst(&mut self, remote_port: u16) -> TcpHeader {
        self.state = ReceiverState::Failed;
        TcpHeader::new(
            self.local_port,
            remote_port,
            0,
            0,
            0,
            TcpHeader::RST,
            Vec::new(),
        )
    }

    pub fn on_packet(
        &mut self,
        tcp: &TcpHeader,
    ) -> Result<Option<TcpHeader>, (TransferError, Option<TcpHeader>)> {
        // Ignore traffic meant for another local port
        if tcp.destination_port != self.local_port {
            return Ok(None);
        }

        // If the peer sent RST at any point, abort immediately (don't send RST back to an RST)
        if tcp.has_flag(TcpHeader::RST) {
            self.state = ReceiverState::Failed;
            return Err((TransferError::ConnectionReset, None));
        }

        match self.state {
            ReceiverState::WaitingContract => {
                // Data arrived before any SYN contract was established
                if !tcp.has_flag(TcpHeader::SYN) {
                    let rst = self.abort_with_rst(tcp.source_port);
                    return Err((TransferError::UnexpectedPacket, Some(rst)));
                }

                // Validate 8-byte Contract payload and non-zero packet count
                let contract = match Contract::deserialize(&tcp.payload) {
                    Some(c) if c.total_packets > 0 && c.total_bytes > 0 => c,
                    _ => {
                        let rst = self.abort_with_rst(tcp.source_port);
                        return Err((TransferError::InvalidContract, Some(rst)));
                    }
                };

                // Reject contracts that exceed our memory limit
                if contract.total_bytes > MAX_TRANSFER_BYTES {
                    let rst = self.abort_with_rst(tcp.source_port);
                    return Err((TransferError::ContractTooLarge, Some(rst)));
                }

                // Perform X25519 Diffie-Hellman key exchange
                let peer_public = PublicKey::from(contract.public_key);
                let my_secret = EphemeralSecret::random();
                let my_public = PublicKey::from(&my_secret);
                let shared = my_secret.diffie_hellman(&peer_public);

                let my_public_bytes = my_public.to_bytes();
                self.public_key = Some(my_public_bytes);
                self.shared_key = Some(shared.to_bytes());

                self.remote_port = tcp.source_port;
                self.total_bytes = contract.total_bytes;
                self.buffer = vec![None; contract.total_packets as usize];
                self.received_count = 0;
                self.state = ReceiverState::Receiving;

                Ok(Some(TcpHeader::new(
                    self.local_port,
                    self.remote_port,
                    0,
                    0,
                    self.window_size,
                    TcpHeader::SYN | TcpHeader::ACK,
                    my_public_bytes.to_vec(),
                )))
            }

            ReceiverState::Receiving => {
                // Ignore packets from an unrelated sender port
                if tcp.source_port != self.remote_port {
                    return Ok(None);
                }

                // Sender missed our SYN+ACK and retried SYN -> resend SYN+ACK
                if tcp.has_flag(TcpHeader::SYN) {
                    let pub_payload = self.public_key.map(|k| k.to_vec()).unwrap_or_default();

                    return Ok(Some(TcpHeader::new(
                        self.local_port,
                        self.remote_port,
                        0,
                        0,
                        self.window_size,
                        TcpHeader::SYN | TcpHeader::ACK,
                        pub_payload,
                    )));
                }

                // Require PSH flag on data chunks
                if !tcp.has_flag(TcpHeader::PSH) {
                    let rst = self.abort_with_rst(self.remote_port);
                    return Err((TransferError::UnexpectedPacket, Some(rst)));
                }

                let idx = tcp.sequence_number as usize;
                if idx >= self.buffer.len() {
                    let rst = self.abort_with_rst(self.remote_port);
                    return Err((TransferError::OutOfBoundsSequence, Some(rst)));
                }

                if self.buffer[idx].is_none() {
                    self.buffer[idx] = Some(tcp.payload.clone());
                    self.received_count += 1;
                }

                if self.received_count == self.buffer.len() {
                    self.state = ReceiverState::Completed;
                    Ok(Some(TcpHeader::new(
                        self.local_port,
                        self.remote_port,
                        0,
                        tcp.sequence_number,
                        self.window_size,
                        TcpHeader::FIN | TcpHeader::ACK,
                        Vec::new(),
                    )))
                } else {
                    Ok(Some(TcpHeader::new(
                        self.local_port,
                        self.remote_port,
                        0,
                        tcp.sequence_number,
                        self.window_size,
                        TcpHeader::ACK,
                        Vec::new(),
                    )))
                }
            }

            ReceiverState::Completed => {
                if tcp.source_port == self.remote_port {
                    Ok(Some(TcpHeader::new(
                        self.local_port,
                        self.remote_port,
                        0,
                        tcp.sequence_number,
                        self.window_size,
                        TcpHeader::FIN | TcpHeader::ACK,
                        Vec::new(),
                    )))
                } else {
                    Ok(None)
                }
            }

            ReceiverState::Failed => Ok(None),
        }
    }

    pub fn assemble_data(&self) -> Option<Vec<u8>> {
        if self.state != ReceiverState::Completed {
            return None;
        }

        let mut output = Vec::with_capacity(self.total_bytes as usize);
        for slot in &self.buffer {
            output.extend_from_slice(slot.as_ref()?);
        }
        Some(output)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderState {
    WaitingAgreement, // Sent SYN contract, waiting for SYN+ACK
    SendingBatch,     // Sending chunks in batches & collecting ACKs
    Completed,        // Receiver confirmed all packets with FIN+ACK
    Failed,           // Transfer aborted (RST or Timeout)
}

pub struct TransferSender {
    pub state: SenderState,
    pub local_port: u16,
    pub remote_port: u16,
    pub total_bytes: u32,
    pub chunks: Vec<Vec<u8>>,
    pub acked: Vec<bool>,
    pub last_sent: Vec<Option<Instant>>,
    pub retries: Vec<u8>,
    pub batch_size: usize,
    pub syn_last_sent: Option<Instant>,
    pub syn_retries: u8,
    pub max_retries: u8,
    pub timeout: Duration,
    secret_key: Option<EphemeralSecret>,
    pub public_key: [u8; 32],
    pub shared_key: Option<[u8; 32]>,
}

impl TransferSender {
    pub fn new(
        local_port: u16,
        remote_port: u16,
        data: &[u8],
        chunk_size: usize,
        timeout: Duration,
        max_retries: u8,
    ) -> Self {
        let chunks: Vec<Vec<u8>> = data.chunks(chunk_size).map(|c| c.to_vec()).collect();
        let total_packets = chunks.len();

        // Generate fresh X25519 keypair for this transfer session
        let secret_key = EphemeralSecret::random();
        let public_key = PublicKey::from(&secret_key).to_bytes();

        Self {
            state: SenderState::WaitingAgreement,
            local_port,
            remote_port,
            total_bytes: data.len() as u32,
            chunks,
            acked: vec![false; total_packets],
            last_sent: vec![None; total_packets],
            retries: vec![0; total_packets],
            batch_size: 1, // Will be updated to receiver's agreed window_size on SYN+ACK
            syn_last_sent: None,
            syn_retries: 0,
            max_retries,
            timeout,
            secret_key: Some(secret_key),
            public_key,
            shared_key: None,
        }
    }

    /// Processes incoming ACK / SYN+ACK / FIN+ACK / RST packets from the receiver
    pub fn on_packet(&mut self, tcp: &TcpHeader) -> Result<(), TransferError> {
        if tcp.destination_port != self.local_port || tcp.source_port != self.remote_port {
            return Ok(());
        }

        // Peer rejected the contract or aborted mid-transfer
        if tcp.has_flag(TcpHeader::RST) {
            self.state = SenderState::Failed;
            return Err(TransferError::ConnectionReset);
        }

        match self.state {
            SenderState::WaitingAgreement => {
                if tcp.has_flag(TcpHeader::SYN) && tcp.has_flag(TcpHeader::ACK) {
                    // Extract the receiver's 32-byte X25519 public key
                    let peer_bytes: [u8; 32] = tcp.payload.as_slice().try_into().map_err(|_| {
                        self.state = SenderState::Failed;
                        TransferError::InvalidContract
                    })?;
                    if let Some(secret) = self.secret_key.take() {
                        let peer_public = PublicKey::from(peer_bytes);
                        let shared = secret.diffie_hellman(&peer_public);
                        self.shared_key = Some(shared.to_bytes());
                    }

                    // Use the receiver's advertised window_size (at least 1)
                    self.batch_size = (tcp.window_size as usize).max(1);
                    self.state = SenderState::SendingBatch;
                }
                Ok(())
            }

            SenderState::SendingBatch => {
                if tcp.has_flag(TcpHeader::ACK) {
                    let idx = tcp.acknowledgment_number as usize;
                    if idx < self.acked.len() {
                        self.acked[idx] = true;
                    }
                }

                // Receiver signals all slots are filled and assembled
                if tcp.has_flag(TcpHeader::FIN) && tcp.has_flag(TcpHeader::ACK) {
                    self.acked.fill(true);
                    self.state = SenderState::Completed;
                }

                Ok(())
            }

            SenderState::Completed | SenderState::Failed => Ok(()),
        }
    }

    /// Call this on every loop iteration to get packets that need to be sent or retried
    pub fn poll_packets_to_send(&mut self) -> Result<Vec<TcpHeader>, TransferError> {
        let now = Instant::now();
        let mut outgoing = Vec::new();

        match self.state {
            SenderState::WaitingAgreement => {
                let should_send = match self.syn_last_sent {
                    None => true,
                    Some(t) => now.duration_since(t) >= self.timeout,
                };

                if should_send {
                    if self.syn_retries >= self.max_retries {
                        self.state = SenderState::Failed;
                        return Err(TransferError::Timeout);
                    }

                    let contract =
                        Contract::new(self.chunks.len() as u32, self.total_bytes, self.public_key);
                    let syn_packet = TcpHeader::new(
                        self.local_port,
                        self.remote_port,
                        0,
                        0,
                        0,
                        TcpHeader::SYN,
                        contract.serialize().to_vec(),
                    );

                    self.syn_last_sent = Some(now);
                    self.syn_retries += 1;
                    outgoing.push(syn_packet);
                }
            }

            SenderState::SendingBatch => {
                // Count how many unacknowledged packets are currently in flight and haven't timed out yet
                let mut in_flight = 0;
                for i in 0..self.chunks.len() {
                    if !self.acked[i]
                        && let Some(t) = self.last_sent[i]
                        && now.duration_since(t) < self.timeout
                    {
                        in_flight += 1;
                    }
                }

                // Fill the batch window up to `self.batch_size` with unsent or timed-out packets
                for i in 0..self.chunks.len() {
                    if in_flight >= self.batch_size {
                        break;
                    }
                    if self.acked[i] {
                        continue;
                    }

                    let timed_out = match self.last_sent[i] {
                        None => true,
                        Some(t) => now.duration_since(t) >= self.timeout,
                    };

                    if timed_out {
                        if self.retries[i] >= self.max_retries {
                            self.state = SenderState::Failed;
                            return Err(TransferError::Timeout);
                        }

                        let data_packet = TcpHeader::new(
                            self.local_port,
                            self.remote_port,
                            i as u32, // Packet index acts as sequence number
                            0,
                            0,
                            TcpHeader::PSH | TcpHeader::ACK,
                            self.chunks[i].clone(),
                        );

                        self.last_sent[i] = Some(now);
                        self.retries[i] += 1;
                        in_flight += 1;
                        outgoing.push(data_packet);
                    }
                }
            }

            SenderState::Completed | SenderState::Failed => {}
        }

        Ok(outgoing)
    }
}
