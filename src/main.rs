// This attribute is CRUCIAL. It prevents a black console window from opening when executed from the context menu.
#![windows_subsystem = "windows"]

use std::env;
use std::fs;
use std::io::Write;
use std::process::Command;
use tinyfiledialogs as tfd;
use rand::RngCore;
use sha2::{Sha256, Digest};
use mac_address::get_mac_address;
use zeroize::Zeroize;

// Import functions from your modules to use them.
mod crypto_functions;
mod security_checks;
mod user_interact;
// Import the secure cryptographic functions.
use crypto_functions::{
    encrypt_data, derive_key, decrypt_data, save_encrypted_file,
    read_ciphertext, read_encrypted_metadata, Key, Nonce, SALT_SIZE, NONCE_SIZE,
};
use user_interact::ask_for_password;

fn generate_digital_fingerprint() -> u64 {
    let mut hasher = Sha256::new();

    // Obtain environment data
    let username = env::var("USERNAME").unwrap_or_default();
    let computer_name = env::var("COMPUTERNAME").unwrap_or_default();
    let mac_address_str = match get_mac_address() {
        Ok(Some(ma)) => ma.to_string(),
        _ => "UNKNOWN_MAC".to_string(),
    };

    // Feed the cryptographic hasher
    hasher.update(username.as_bytes());
    hasher.update(computer_name.as_bytes());
    hasher.update(mac_address_str.as_bytes());

    // Take the first 8 bytes of the SHA-256 hash to maintain compatibility with the u64 format
    let result = hasher.finalize();
    let bytes_u64: [u8; 8] = result[0..8].try_into().unwrap();
    u64::from_le_bytes(bytes_u64)
}

fn main() {
    // --- ACTIVE DEFENSE: ANTI-DEBUGGING ---
    // This is the very first action of the program. If it detects a debugger,
    // the process will terminate right here and will not continue.
    security_checks::detect_debugger();

    let args: Vec<String> = env::args().collect();
    // Now we expect 3 arguments: [program, command, file_path]
    if args.len() != 3 {
        tfd::message_box_ok("Usage Error", 
            &format!("This program is meant to be used from the right-click context menu.\nArguments received: {}", args.len()), 
            tfd::MessageBoxIcon::Error);
        return;
    }

    let command = &args[1];
    let path = &args[2]; // The file path now comes from the context menu

    match command.as_str() {
        "encrypt" => encrypt_file(path),
        "decrypt" => decrypt_file(path),
        _ => {
            tfd::message_box_ok("Error", "Command not recognized.", tfd::MessageBoxIcon::Error);
        }
    }
}

fn encrypt_file(path: &str) {
    if !std::path::Path::new(path).exists() {
        tfd::message_box_ok("Error", "The file to encrypt does not exist.", tfd::MessageBoxIcon::Error);
        return;
    }

    // Read the original content of the file.
    let original_data = match fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            tfd::message_box_ok("Read Error", &format!("Could not read the file:\n{}", e), tfd::MessageBoxIcon::Error);
            return;
        }
    };
    
    let context = generate_digital_fingerprint();
    let mut password = ask_for_password();
    
    if password.is_empty() {
        return;
    }
    
    // 1. Generate a random "salt" and "nonce" for each encryption.
    // The salt ensures the key derivation is unique every time.
    // The nonce ensures the encryption is unique, even with the same key.
    let mut salt = vec![0u8; SALT_SIZE];
    rand::thread_rng().fill_bytes(&mut salt);
    
    let mut nonce_bytes = [0u8; NONCE_SIZE];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from(nonce_bytes);

    // 2. Derive the encryption key using Argon2.
    let mut key: Key = match derive_key(&password, &salt, context) {
        Ok(k) => k,
        Err(e) => {
            tfd::message_box_ok("Critical Cryptography Error", &format!("Could not derive the encryption key:\n{}", e), tfd::MessageBoxIcon::Error);
            password.zeroize();
            return;
        }
    };
    
    // Erase the user's password from RAM immediately
    password.zeroize();

    // 3. Encrypt the data using ChaCha20-Poly1305.
    let ciphertext = match encrypt_data(&original_data, &key, &nonce) {
        Ok(ct) => ct,
        Err(_) => {
            tfd::message_box_ok("Encryption Error", "An internal error occurred during encryption.", tfd::MessageBoxIcon::Error);
            return;
        }
    };

    // Erase the master key from RAM
    key.zeroize();

    // 4. Save the file with the new format: [fingerprint][salt][nonce][ciphertext].
    match save_encrypted_file(path, context, &salt, &nonce, &ciphertext) {
        Ok(_) => tfd::message_box_ok("Success", "File encrypted and saved successfully.", tfd::MessageBoxIcon::Info),
        Err(e) => tfd::message_box_ok("Save Error", &format!("Could not save the encrypted file:\n{}", e), tfd::MessageBoxIcon::Error),
    }
}

fn decrypt_file(path: &str) {
    // 1. Read the metadata (fingerprint, salt, nonce) from the file.
    let (saved_fingerprint, salt, nonce) = match read_encrypted_metadata(path) {
        Ok(metadata) => metadata,
        Err(e) => {
            tfd::message_box_ok("Metadata Error", &format!("Could not read the metadata.\nIs the file encrypted with this tool?\n\nError: {}", e), tfd::MessageBoxIcon::Error);
            return;
        }
    };

    // 2. Validate that the machine fingerprint matches.
    let current_fingerprint = generate_digital_fingerprint();
    if saved_fingerprint != current_fingerprint {
        tfd::message_box_ok("Validation Error", "The file was encrypted on a different machine or by a different user.", tfd::MessageBoxIcon::Error);
        return;
    }

    // 3. Ask the user for the secret password.
    let mut password = ask_for_password();
    if password.is_empty() {
        return;
    }

    // 4. Read the encrypted content (ciphertext) from the file.
    let ciphertext = match read_ciphertext(path) {
        Ok(ct) => ct,
        Err(e) => {
            tfd::message_box_ok("Read Error", &format!("Could not read the encrypted data from the file:\n{}", e), tfd::MessageBoxIcon::Error);
            return;
        }
    };

    // 5. Derive the key using the password, the salt read from the file, and the current fingerprint.
    let mut key: Key = match derive_key(&password, &salt, current_fingerprint) {
        Ok(k) => k,
        Err(e) => {
            tfd::message_box_ok("Critical Cryptography Error", &format!("Could not derive the decryption key:\n{}", e), tfd::MessageBoxIcon::Error);
            password.zeroize(); // Ensure memory is cleared even in case of error
            return;
        }
    };

    // Erase the password from memory
    password.zeroize();

    // 6. Decrypt and authenticate. ChaCha20-Poly1305 does both.
    // If the key is incorrect or the data was manipulated, this function will return an error.
    let decrypted_data = match decrypt_data(&ciphertext, &key, &nonce) {
        Ok(plaintext) => plaintext,
        Err(_) => {
            tfd::message_box_ok("Decryption Error", "Incorrect secret password or corrupted file! The file has not been modified.", tfd::MessageBoxIcon::Warning);
            return;
        }
    };

    // Erase the master key from memory
    key.zeroize();

    // 7. Attempt to display the content in memory or save it if it's binary.
    match String::from_utf8(decrypted_data) {
        Ok(text) => {
            // Strategy: The Protected Temporary File
            match tempfile::Builder::new().suffix(".txt").tempfile() {
                Ok(mut temp_file) => {
                    // Write the content to the temporary file
                    if let Err(e) = temp_file.write_all(text.as_bytes()) {
                        tfd::message_box_ok("Error", &format!("Could not write to the temporary file:\n{}", e), tfd::MessageBoxIcon::Error);
                        return;
                    }

                    // In Windows, we convert to TempPath to close the Rust "handle" and allow Notepad to read it without a locking error.
                    // TempPath still guarantees that the file is deleted upon exiting this block.
                    let temp_path = temp_file.into_temp_path();

                    // We use explorer instead of cmd to avoid quote escaping issues with temporary paths
                    let _ = Command::new("explorer")
                        .arg(temp_path.as_os_str())
                        .spawn();

                    // Block execution with a message. 
                    // While this window is open, the file exists. Pressing OK destroys temp_path and deletes the file.
                    tfd::message_box_ok(
                        "Secure Reading (Temporary File)",
                        "The decrypted content has been opened in your default text editor.\n\nIMPORTANT: When you finish reviewing or copying it, close the editor and press [OK] on this dialog to delete the temporary file and leave no trace.",
                        tfd::MessageBoxIcon::Warning,
                    );
                },
                Err(e) => {
                    tfd::message_box_ok("Critical Error", &format!("Could not create the secure temporary environment:\n{}", e), tfd::MessageBoxIcon::Error);
                }
            }
        }
        Err(e) => {
            // The content is not text (probably a binary file).
            // We recover the bytes from the error and ask the user if they want to save it.
            let decrypted_binary_data = e.into_bytes();
            let decision = tfd::message_box_yes_no(
                "Binary File Detected",
                "The decrypted content does not appear to be plain text. Do you want to save it to a file?",
                tfd::MessageBoxIcon::Question,
                tfd::YesNo::Yes,
            );

            if decision == tfd::YesNo::Yes {
                let original_path = std::path::Path::new(path);
                let file_name = original_path.file_name().unwrap_or_default().to_string_lossy();
                let out_path = original_path.with_file_name(format!("decrypted_{}", file_name));

                match fs::write(&out_path, &decrypted_binary_data) {
                    Ok(_) => tfd::message_box_ok("Success", &format!("File saved as: {}", out_path.display()), tfd::MessageBoxIcon::Info),
                    Err(e) => tfd::message_box_ok("Save Error", &format!("Could not save the file:\n{}", e), tfd::MessageBoxIcon::Error),
                }
            }
        }
    }
}