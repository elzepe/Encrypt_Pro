use argon2::Argon2;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key as ChaChaKey,
};
pub use chacha20poly1305::Nonce;
use std::fs::File;
use std::io::{Read, Seek, Write};
use zeroize::Zeroize;

// --- Security Constants ---
// We define sizes to avoid "magic numbers" and make future changes easier.
pub const FINGERPRINT_SIZE: usize = 8;
pub const SALT_SIZE: usize = 16; // Recommended size for Argon2 salt
pub const NONCE_SIZE: usize = 12; // Standard size for ChaCha20 Nonce
pub const METADATA_SIZE: usize = FINGERPRINT_SIZE + SALT_SIZE + NONCE_SIZE;

// The key will be 32 bytes (256 bits), standard for ChaCha20.
pub type Key = [u8; 32];

/// Derives a 32-byte key from a password, a salt, and the system fingerprint.
/// Uses Argon2id, a modern and secure Key Derivation Function (KDF).
pub fn derive_key(password: &str, salt: &[u8], system_fingerprint: u64) -> Result<Key, argon2::Error> {
    // We combine the password with the system fingerprint into a single byte vector.
    // This ensures that the derived key is unique for this machine/user.
    let mut input_data = password.as_bytes().to_vec();
    input_data.extend_from_slice(&system_fingerprint.to_le_bytes());
    
    let mut output_key = [0u8; 32];
    Argon2::default().hash_password_into(&input_data, salt, &mut output_key)?;
    
    // Clear the temporary vector that contained the plain text password from RAM
    input_data.zeroize();

    Ok(output_key)
}

/// Encrypts the data using ChaCha20-Poly1305 (an AEAD cipher).
/// Returns a vector with the encrypted data and the authentication tag.
pub fn encrypt_data(data: &[u8], key: &Key, nonce: &Nonce) -> Result<Vec<u8>, chacha20poly1305::Error> {
    let cipher = ChaCha20Poly1305::new(ChaChaKey::from_slice(key));
    cipher.encrypt(nonce, data)
}

/// Decrypts the data using ChaCha20-Poly1305.
/// Automatically verifies the authentication tag. If it fails, it returns an error.
/// This error indicates that the key is incorrect or the data has been tampered with.
pub fn decrypt_data(ciphertext: &[u8], key: &Key, nonce: &Nonce) -> Result<Vec<u8>, chacha20poly1305::Error> {
    let cipher = ChaCha20Poly1305::new(ChaChaKey::from_slice(key));
    cipher.decrypt(nonce, ciphertext)
}

/// Saves the encrypted file using the new format: [fingerprint][salt][nonce][ciphertext_with_tag].
pub fn save_encrypted_file(
    path: &str,
    fingerprint: u64,
    salt: &[u8],
    nonce: &Nonce,
    ciphertext: &[u8],
) -> std::io::Result<()> {
    let mut file = File::create(path)?;
    file.write_all(&fingerprint.to_le_bytes())?;
    file.write_all(salt)?;
    file.write_all(nonce)?;
    file.write_all(ciphertext)?;
    Ok(())
}

/// Reads the metadata (fingerprint, salt, nonce) from the beginning of the encrypted file.
pub fn read_encrypted_metadata(path: &str) -> std::io::Result<(u64, Vec<u8>, Nonce)> {
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;

    if metadata.len() < METADATA_SIZE as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "The file is too short to contain the encryption metadata.",
        ));
    }

    let mut fingerprint_bytes = [0u8; FINGERPRINT_SIZE];
    file.read_exact(&mut fingerprint_bytes)?;
    let fingerprint = u64::from_le_bytes(fingerprint_bytes);

    let mut salt = vec![0u8; SALT_SIZE];
    file.read_exact(&mut salt)?;

    let mut nonce_bytes = [0u8; NONCE_SIZE];
    file.read_exact(&mut nonce_bytes)?;
    let nonce = Nonce::from(nonce_bytes);

    Ok((fingerprint, salt, nonce))
}

/// Reads only the encrypted data portion (ciphertext) from the file.
pub fn read_ciphertext(path: &str) -> std::io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;

    if metadata.len() < METADATA_SIZE as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "The file is too short to contain encrypted data.",
        ));
    }

    // Skip the metadata to read only the ciphertext from that position to the end.
    file.seek(std::io::SeekFrom::Start(METADATA_SIZE as u64))?;

    let mut ciphertext = Vec::new();
    file.read_to_end(&mut ciphertext)?;

    Ok(ciphertext)
}