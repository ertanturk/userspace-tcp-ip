use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit},
};

#[derive(Debug, Clone)]
pub struct IpV4 {
    pub version: u8,  // 4 bits will serialize
    pub ihl: u8,      // 4 bits will serialize (since ihl is word-aligned (1 word = 4 bytes))
    pub dscp_ecn: u8, // 1 byte total (6-bit DSCP + 2-bit ECN)
    pub total_length: u16,
    pub identification: u16,
    pub flags: u8, // bit 0: reserved, bit 1: don't fragment, bit 2: more fragments so 3 bits total serialize
    pub fragment_offset: u16, // 13 bits will serialize
    pub ttl: u8,
    pub protocol: u8,
    pub header_checksum: u16,
    pub source_ip: [u8; 4],
    pub destination_ip: [u8; 4],
    pub payload: Vec<u8>,
}

impl IpV4 {
    pub fn new(
        source_ip: [u8; 4],
        destination_ip: [u8; 4],
        identification: u16,
        payload: Vec<u8>,
        secret_key: [u8; 32],
    ) -> Result<Self, chacha20poly1305::Error> {
        let total_length: u16 = 20 + payload.len() as u16; // 20 bytes for the header, plus the payload length in bytes
        let mut packet = Self {
            version: 4,
            ihl: 5,
            dscp_ecn: 0,
            total_length,
            identification,
            flags: 0,
            fragment_offset: 0,
            ttl: 255,
            protocol: 253, // Custom protocol number
            header_checksum: 0,
            source_ip,
            destination_ip,
            payload,
        };
        packet.encrypt_payload(secret_key)?;
        packet.update_checksum();
        Ok(packet)
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut bytes: Vec<u8> = Vec::with_capacity(self.total_length as usize);

        let version_ihl: u8 = (self.version << 4) | (self.ihl & 0x0F);

        bytes.push(version_ihl);
        bytes.push(self.dscp_ecn);

        let total_lenght_in_bytes: [u8; 2] = self.total_length.to_be_bytes();
        bytes.push(total_lenght_in_bytes[0]);
        bytes.push(total_lenght_in_bytes[1]);

        let identification_in_bytes: [u8; 2] = self.identification.to_be_bytes();
        bytes.push(identification_in_bytes[0]);
        bytes.push(identification_in_bytes[1]);

        let flags_fragment_offset: u16 =
            (((self.flags & 0x07) as u16) << 13) | (self.fragment_offset & 0x1FFF);

        let flags_fragment_offset_in_bytes: [u8; 2] = flags_fragment_offset.to_be_bytes();
        bytes.push(flags_fragment_offset_in_bytes[0]);
        bytes.push(flags_fragment_offset_in_bytes[1]);

        bytes.push(self.ttl);
        bytes.push(self.protocol);

        let header_checksum_in_bytes: [u8; 2] = self.header_checksum.to_be_bytes();
        bytes.push(header_checksum_in_bytes[0]);
        bytes.push(header_checksum_in_bytes[1]);

        bytes.extend_from_slice(&self.source_ip);
        bytes.extend_from_slice(&self.destination_ip);
        bytes.extend_from_slice(&self.payload);

        bytes
    }

    pub fn deserialize(bytes: &[u8]) -> IpV4 {
        let flags_and_offset = u16::from_be_bytes([bytes[6], bytes[7]]);
        let total_len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        let header_len = ((bytes[0] & 0x0F) as usize) * 4;

        IpV4 {
            version: bytes[0] >> 4,
            ihl: bytes[0] & 0x0F,
            dscp_ecn: bytes[1],
            total_length: u16::from_be_bytes([bytes[2], bytes[3]]),
            identification: u16::from_be_bytes([bytes[4], bytes[5]]),
            flags: (flags_and_offset >> 13) as u8, // Top 3 bits
            fragment_offset: flags_and_offset & 0x1FFF, // Bottom 13 bits
            ttl: bytes[8],
            protocol: bytes[9],
            header_checksum: u16::from_be_bytes([bytes[10], bytes[11]]),
            source_ip: [bytes[12], bytes[13], bytes[14], bytes[15]],
            destination_ip: [bytes[16], bytes[17], bytes[18], bytes[19]],
            payload: bytes[header_len..total_len].to_vec(),
        }
    }

    pub fn calculate_checksum(&self) -> u16 {
        // Grab the 20 header bytes with header_checksum temporarily set to 0
        let mut copy = self.clone();
        copy.header_checksum = 0;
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
        self.header_checksum = self.calculate_checksum();
    }

    pub fn is_valid_checksum(&self) -> bool {
        self.header_checksum == self.calculate_checksum()
    }

    fn header_nonce(&self) -> Nonce {
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[0..4].copy_from_slice(&self.source_ip); // 4 bytes
        nonce_bytes[4..8].copy_from_slice(&self.destination_ip); // 4 bytes
        nonce_bytes[8..10].copy_from_slice(&self.identification.to_be_bytes()); // 2 bytes
        nonce_bytes[10] = self.protocol; // 1 byte
        nonce_bytes[11] = self.flags; // 1 byte
        nonce_bytes.into()
    }

    pub fn encrypt_payload(&mut self, secret_key: [u8; 32]) -> Result<(), chacha20poly1305::Error> {
        let cipher = ChaCha20Poly1305::new(&secret_key.into());
        let nonce = self.header_nonce();
        self.payload = cipher.encrypt(&nonce, self.payload.as_slice())?;
        self.total_length = 20 + self.payload.len() as u16;
        Ok(())
    }
    pub fn decrypt_payload(&mut self, secret_key: [u8; 32]) -> Result<(), chacha20poly1305::Error> {
        if !self.is_valid_checksum() {
            return Err(chacha20poly1305::Error);
        }
        let cipher = ChaCha20Poly1305::new(&secret_key.into());
        let nonce = self.header_nonce();
        self.payload = cipher.decrypt(&nonce, self.payload.as_slice())?;
        self.total_length = 20 + self.payload.len() as u16;
        self.update_checksum();
        Ok(())
    }

    pub fn new_unencrypted(
        source_ip: [u8; 4],
        destination_ip: [u8; 4],
        identification: u16,
        payload: Vec<u8>,
    ) -> Self {
        let total_length: u16 = 20 + payload.len() as u16;
        let mut packet = Self {
            version: 4,
            ihl: 5,
            dscp_ecn: 0,
            total_length,
            identification,
            flags: 0,
            fragment_offset: 0,
            ttl: 255,
            protocol: 253,
            header_checksum: 0,
            source_ip,
            destination_ip,
            payload,
        };
        packet.update_checksum();
        packet
    }
}
