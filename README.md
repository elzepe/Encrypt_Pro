# Encrypt_Pro 🛡️

**Encrypt_Pro** is a highly secure, Rust-based file encryption tool that integrates directly into the Windows right-click context menu. It combines modern cryptography with **unique hardware-binding**, ensuring that your files can *only* be decrypted on the exact physical machine where they were originally encrypted.

## ✨ Key Features

*   🔒 **Hardware-Bound Encryption:** Ties the encryption key to your system's unique digital fingerprint (combining MAC address, Computer Name, and Username). If someone steals your encrypted files, they cannot open them on another PC, even if they know the password.
*   ⚡ **Windows Context Menu Integration:** Extremely convenient. Just right-click any file to encrypt or decrypt it instantly.
*   🛡️ **Modern Cryptography:** Powered by **ChaCha20-Poly1305** for authenticated encryption and **Argon2id** for robust key derivation.
*   🧹 **Zero-Trace & Active Defense:** Uses `zeroize` to aggressively wipe passwords and master keys from RAM immediately after use. It also features active anti-debugging techniques to thwart reverse-engineering attempts.
*   👁️ **Secure Text Viewing:** Safely decrypts text files into a temporary space, automatically destroying the file the moment you finish reading it.

## 🚀 Installation

This tool is currently designed exclusively for **Windows**.

1. **Compile the executable:** Ensure you have Rust installed. Open your terminal in the project directory and build the release version:
   ```bash
   cargo build --release
   ```
2. **Register the Context Menu:** Once compiled, double-click the `instalar_menu.bat` script. This will automatically add the tool to your Windows Registry so it appears when you right-click a file.

## 🗑️ Uninstallation

To remove the tool from your Windows right-click menu, simply run the `desinstalar_menu.bat` script. This will safely clean up the Registry entries.

## 📖 How to Use

1. Right-click any file on your computer.
2. Select **"Encrypt Pro"** (Look for the closed padlock icon).
3. Enter a secret passphrase when prompted via the secure dialog box.
4. To decrypt, right-click the newly encrypted file and select **"Decrypt Pro"**.

---

*Disclaimer: This is a personal security project. Use at your own risk. Do not forget your passphrase or change your core hardware components (like your network card), or your files will be unrecoverable.*
