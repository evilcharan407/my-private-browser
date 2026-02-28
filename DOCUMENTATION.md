# 📚 LoHA Privacy Browser - Complete Technical Documentation

> **For Students, Developers, and Privacy Enthusiasts**

This comprehensive guide explains everything about the LoHA Privacy Browser, from architecture to encryption mechanisms. Students can use this document to understand, run, and modify the project.

---

## 📋 Table of Contents

1. [Project Overview](#1-project-overview)
2. [Architecture](#2-architecture)
3. [Encryption & Security Deep Dive](#3-encryption--security-deep-dive)
4. [Folder Structure](#4-folder-structure)
5. [Setup & Installation](#5-setup--installation)
6. [Code Walkthrough](#6-code-walkthrough)
7. [Privacy Features](#7-privacy-features)
8. [How to Use the Private Vault](#8-how-to-use-the-private-vault)
9. [Building the Installer](#9-building-the-installer)
10. [For Students: Learning & Modifications](#10-for-students-learning--modifications)

---

## 1. Project Overview

### What is LoHA?

**LoHA Privacy Browser** is a secure, privacy-focused web browser built using **Rust** and **WebView2**. It provides:

- 🔒 **Encrypted Private Vault** - Store files securely with AES-256 encryption
- 🛡️ **Anti-Tracking** - Blocks fingerprinting, WebRTC leaks, and trackers
- 🚫 **Scam Detection** - Identifies phishing URLs and suspicious domains
- 🌐 **Privacy-First Browsing** - All privacy features enabled by default

### Target Audience

- **Students** learning about encryption and secure application development
- **Privacy enthusiasts** who want a secure local file storage solution
- **Developers** interested in Rust-based desktop applications

### Technology Stack

| Technology | Purpose |
|------------|---------|
| **Rust** | Core application logic, encryption, file handling |
| **WebView2** | Browser rendering engine (Windows Edge-based) |
| **Wry** | Cross-platform WebView wrapper for Rust |
| **Tao** | Cross-platform window creation |
| **AES-256-GCM** | File encryption in Private Vault |
| **PBKDF2** | Key derivation from user passkey |

---

## 2. Architecture

### High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        LoHA Privacy Browser                          │
├─────────────────────────────────────────────────────────────────────┤
│                                                                       │
│  ┌─────────────────────┐     ┌─────────────────────────────────────┐ │
│  │    UI Toolbar       │     │           Browser Tabs               │ │
│  │   (WebView #1)      │     │          (WebView #N)                │ │
│  │                     │     │                                       │ │
│  │  - Tab management   │     │  - Web page rendering                │ │
│  │  - URL bar          │     │  - Home page with search             │ │
│  │  - Navigation btns  │     │  - Private Vault interface           │ │
│  └─────────┬───────────┘     └──────────────┬────────────────────────┘ │
│            │          IPC Messages          │                         │
│            └───────────────┬────────────────┘                         │
│                            ▼                                          │
│  ┌─────────────────────────────────────────────────────────────────┐ │
│  │                    Rust Backend (main.rs)                        │ │
│  │                                                                   │ │
│  │  ┌──────────────┐  ┌──────────────┐  ┌───────────────────────┐  │ │
│  │  │ URL Handling │  │ Tab Manager  │  │ Private Vault Module  │  │ │
│  │  │ & Sanitizing │  │              │  │   (private_vault.rs)  │  │ │
│  │  └──────────────┘  └──────────────┘  └───────────────────────┘  │ │
│  └─────────────────────────────────────────────────────────────────┘ │
│                                                                       │
└───────────────────────────────────────────────────────────────────────┘
                                    │
                                    ▼
                    ┌───────────────────────────────┐
                    │       File System              │
                    │                                │
                    │  ~/.loha_vault/                │
                    │    ├── vault.meta (settings)   │
                    │    ├── index.enc (encrypted)   │
                    │    └── files/ (encrypted)      │
                    └───────────────────────────────┘
```

### Component Interaction Flow

1. **User Interaction** → HTML/JavaScript in WebView
2. **IPC Message** → `window.ipc.postMessage()` sends command to Rust
3. **Rust Handler** → `main.rs` processes command
4. **Vault Operations** → `private_vault.rs` handles encryption/decryption
5. **Response** → JavaScript callback updates the UI

---

## 3. Encryption & Security Deep Dive

### 3.1 Why AES-256-GCM?

**AES-256-GCM** (Advanced Encryption Standard with Galois/Counter Mode) is chosen because:

| Property | Description |
|----------|-------------|
| **256-bit Key** | Provides 2^256 possible keys (virtually unbreakable) |
| **GCM Mode** | Authenticated encryption - detects tampering |
| **Hardware Acceleration** | Modern CPUs have AES-NI for fast encryption |
| **Industry Standard** | Used by banks, governments, and secure communications |

### 3.2 Encryption Process Explained

```
                        USER INPUT
                            │
                            ▼
            ┌───────────────────────────────┐
            │     Passkey (6-8 chars)       │
            │     Example: "MyPass1"        │
            └───────────────┬───────────────┘
                            │
                            ▼
            ┌───────────────────────────────┐
            │      PBKDF2-HMAC-SHA256       │
            │                               │
            │  • Salt: 256-bit random       │
            │  • Iterations: 100,000        │
            │  • Output: 256-bit key        │
            │                               │
            │  WHY 100,000 iterations?      │
            │  → Slows brute-force attacks  │
            │  → 10 attempts/sec vs 1M/sec  │
            └───────────────┬───────────────┘
                            │
                            ▼
            ┌───────────────────────────────┐
            │      256-bit AES Key          │
            │  (derived from passkey)       │
            └───────────────┬───────────────┘
                            │
    ┌───────────────────────┼───────────────────────┐
    │                       │                       │
    ▼                       ▼                       ▼
┌─────────┐         ┌─────────────┐         ┌─────────────┐
│File Data│    +    │96-bit Nonce │    =    │ Encrypted   │
│(bytes)  │         │(random/file)│         │ File + Tag  │
└─────────┘         └─────────────┘         └─────────────┘
```

### 3.3 Key Security Concepts

#### PBKDF2 (Password-Based Key Derivation Function 2)

```rust
// From private_vault.rs
const PBKDF2_ITERATIONS: u32 = 100_000;

fn derive_key(passkey: &str, salt: &[u8]) -> [u8; 32] {
    pbkdf2_hmac_array::<Sha256, 32>(
        passkey.as_bytes(), 
        salt, 
        PBKDF2_ITERATIONS
    )
}
```

**Why use PBKDF2?**
- Converts weak human passwords into strong cryptographic keys
- The high iteration count (100,000) makes brute-force attacks slow
- Each vault has a unique salt, so identical passwords produce different keys

#### Nonce (Number Used Once)

- 96-bit random value generated for **each file**
- Ensures same file encrypted twice produces different ciphertext
- Stored prepended to the encrypted data

#### Authentication Tag

- GCM mode produces a 128-bit authentication tag
- If someone modifies the encrypted file, decryption will fail
- Protects against tampering

### 3.4 Why No Recovery Option?

The encryption is designed so that:

```
Lost Passkey = Lost Data (Forever)
```

**This is intentional:**
- No backdoors that could be exploited
- No "master key" that could be stolen
- True privacy - even developers can't recover your files

### 3.5 File Storage Structure

```
~/.loha_vault/                    # Hidden folder (user's home)
│
├── vault.meta                    # Unencrypted JSON
│   ├── salt (base64)            # Random salt for key derivation
│   ├── passkey_hash             # Hash for verification (not encryption)
│   └── version                  # Vault format version
│
├── index.enc                     # Encrypted file index
│   └── Contains: [{id, name, type, size, date}, ...]
│
└── files/                        # Encrypted files
    ├── abc123.enc               # Each file has random ID
    ├── def456.enc
    └── ...
```

---

## 4. Folder Structure

```
loha-privacy-browser/
│
├── 📁 src/
│   ├── main.rs                  # Main application (1500+ lines)
│   │   ├── Window creation & event loop
│   │   ├── WebView initialization
│   │   ├── IPC message handlers
│   │   ├── Tab management
│   │   ├── URL sanitization & scam detection
│   │   └── Vault command processing
│   │
│   └── private_vault.rs         # Encryption module (380+ lines)
│       ├── init_vault()         # Create new vault
│       ├── verify_passkey()     # Check passkey
│       ├── add_file()           # Encrypt & store file
│       ├── get_file()           # Decrypt & retrieve file
│       ├── delete_file()        # Remove file from vault
│       └── Encryption helpers (AES, PBKDF2)
│
├── 📄 home.html                 # Browser home page
│   ├── Search engine selector
│   ├── Quick links
│   └── Vault button
│
├── 📄 vault.html                # Private Vault UI
│   ├── Setup screen (create vault)
│   ├── Login screen (unlock vault)
│   ├── Dashboard (file grid)
│   └── Preview modal (view files)
│
├── 📄 Cargo.toml                # Rust dependencies
├── 📄 icon.ico                  # Application icon
├── 📄 README.md                 # Quick start guide
├── 📄 DOCUMENTATION.md          # This file
├── 📄 LICENSE                   # MIT License
│
└── 📁 wix/                      # Windows installer config
    ├── main.wxs                 # Installer script
    ├── License.rtf              # License for installer
    └── Product.ico              # Installer icon
```

---

## 5. Setup & Installation

### Prerequisites

| Software | Download |
|----------|----------|
| **Rust** | https://rustup.rs |
| **Visual Studio Build Tools** | https://visualstudio.microsoft.com/visual-cpp-build-tools/ |
| **WebView2 Runtime** | https://developer.microsoft.com/en-us/microsoft-edge/webview2/ |

### Step-by-Step Installation

```powershell
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/loha-privacy-browser.git
cd loha-privacy-browser

# 2. Verify Rust installation
rustc --version
cargo --version

# 3. Build and run (debug mode - faster build)
cargo run

# 4. Build release version (optimized)
cargo build --release

# The executable will be at: target/release/loha-browser.exe
```

### Common Issues

| Issue | Solution |
|-------|----------|
| **WebView2 not found** | Install WebView2 Runtime from Microsoft |
| **Linker error** | Install Visual Studio Build Tools with C++ |
| **Slow first build** | Normal - Rust compiles all dependencies once |

---

## 6. Code Walkthrough

### 6.1 Application Entry Point (main.rs)

```rust
fn main() -> wry::Result<()> {
    // 1. Create event loop with custom message type
    let event_loop = EventLoopBuilder::<BrowserMessage>::with_user_event().build();
    
    // 2. Create browser window
    let window = WindowBuilder::new()
        .with_title("LoHA Privacy Browser v2.0")
        .build(&event_loop)?;
    
    // 3. Create UI toolbar (top WebView)
    let ui_view = WebViewBuilder::new()
        .with_html(FALLBACK_UI_HTML)
        .with_ipc_handler(/* handle toolbar commands */)
        .build(&window)?;
    
    // 4. Create initial browser tab
    let initial_view = WebViewBuilder::new()
        .with_html(home_html)
        .with_ipc_handler(/* handle page commands */)
        .build(&window)?;
    
    // 5. Run event loop
    event_loop.run(|event, _, control_flow| {
        // Handle window events, IPC messages, etc.
    });
}
```

### 6.2 IPC Message Flow

**Frontend (JavaScript):**
```javascript
// Send command to Rust
window.ipc.postMessage('vault:upload:MyPasskey');

// Handle response from Rust
function handleVaultResponse(data) {
    if (data.type === 'vault_file_added') {
        loadFiles(); // Refresh file list
    }
}
```

**Backend (Rust):**
```rust
Event::UserEvent(BrowserMessage::VaultCommand(tab_id, cmd)) => {
    if cmd.starts_with("vault:upload:") {
        let passkey = &cmd[13..];
        // Show file picker
        if let Some(path) = rfd::FileDialog::new().pick_file() {
            // Encrypt and store file
            match private_vault::add_file(path, passkey) {
                Ok(_) => {
                    // Send success response to JavaScript
                    view.evaluate_script(r#"handleVaultResponse({"type":"vault_file_added"})"#);
                }
                Err(e) => { /* Send error */ }
            }
        }
    }
}
```

### 6.3 Encryption Implementation

```rust
// private_vault.rs

/// Encrypt data with AES-256-GCM
fn encrypt_data(data: &[u8], key: &[u8; 32]) -> VaultResult<Vec<u8>> {
    // Create cipher with the key
    let cipher = Aes256Gcm::new_from_slice(key)?;
    
    // Generate random 96-bit nonce
    let nonce_bytes = generate_nonce();
    let nonce = Nonce::from_slice(&nonce_bytes);
    
    // Encrypt (includes authentication tag)
    let ciphertext = cipher.encrypt(nonce, data)?;
    
    // Prepend nonce to ciphertext
    let mut result = nonce_bytes.to_vec();
    result.extend(ciphertext);
    Ok(result)
}

/// Decrypt data with AES-256-GCM
fn decrypt_data(encrypted: &[u8], key: &[u8; 32]) -> VaultResult<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)?;
    
    // Extract nonce (first 12 bytes)
    let nonce = Nonce::from_slice(&encrypted[..12]);
    let ciphertext = &encrypted[12..];
    
    // Decrypt (automatically verifies authentication tag)
    cipher.decrypt(nonce, ciphertext)
}
```

---

## 7. Privacy Features

### 7.1 Blocked APIs

The browser injects a **lockdown script** that blocks privacy-invasive APIs:

| API | Why Blocked |
|-----|-------------|
| `navigator.geolocation` | Prevents location tracking |
| `navigator.mediaDevices` | Blocks camera/microphone access |
| `RTCPeerConnection` | Prevents WebRTC IP leaks |
| `canvas.getContext()` | Adds noise to prevent fingerprinting |
| `AudioContext` | Randomizes audio fingerprint data |
| `navigator.bluetooth` | Blocks Bluetooth device scanning |
| `navigator.usb` | Prevents USB device enumeration |
| `ServiceWorker.register` | Prevents persistent tracking |

### 7.2 Scam Protection

The browser detects and blocks:

- **Phishing URLs** with suspicious keywords (e.g., "verify-identity", "payment-failed")
- **Lookalike domains** (e.g., "g00gle.com", "paypa1.com")
- **Suspicious TLDs** (.xyz, .tk, .ml, etc.)
- **IP-based URLs** (often used in phishing)
- **Homograph attacks** (Cyrillic characters that look like Latin)

---

## 8. How to Use the Private Vault

### Creating a New Vault

1. Click the 🔐 button on the home page
2. Enter a passkey (6-8 characters)
3. Confirm the passkey
4. Click "Create Secure Vault"

### Uploading Files and Folders

1.  Unlock the vault with your passkey
2.  **Files**: Click "📄 Files" to select and upload individual files
3.  **Folders**: Click "📁 Folder" to upload an entire directory (preserves structure)
4.  **Drag & Drop**: Drag files or folders directly onto the drop zone
5.  **Cancel**: During large uploads, click "Cancel" next to the progress bar to stop

### Viewing Files (Secure Preview)

1.  Click the **"👁️"** button on any file
2.  Supports: Images, Videos, Audio, PDFs, Text/Code
3.  **Security**: The file is decrypted in memory only; no temporary file is written to disk

### Downloading Files

1.  Click the **"⬇️"** button on any file
2.  Choose where to save the decrypted file
3.  The file is decrypted and saved to your chosen location

### Managing Files (Delete & Empty)

1.  **Single Delete**: Click "🗑️" on any file card
2.  **Bulk Delete**:
    *   Select multiple files using the checkboxes
    *   Click "Delete Selected" in the toolbar
3.  **Empty Vault**:
    *   Click "🗑️ Empty" in the top header
    *   Type `DELETE` to confirm permanently removing ALL files

---

## 9. Building the Installer

### Prerequisites

```powershell
# Install WiX Toolset 3.11+
# Download from: https://wixtoolset.org/docs/wix3/

# Install cargo-wix
cargo install cargo-wix
```

### Build Commands

```powershell
# Build release binary
cargo build --release

# Create MSI installer
cargo wix

# Output: target/wix/loha-browser-0.2.0-x86_64.msi
```

---

## 10. For Students: Learning & Modifications

### Understanding the Code

1. **Start with `Cargo.toml`** - See all dependencies
2. **Read `main.rs`** - Understand the application flow
3. **Study `private_vault.rs`** - Learn encryption implementation
4. **Explore `vault.html`** - See frontend/backend communication

### Suggested Modifications

| Difficulty | Modification |
|------------|--------------|
| ⭐ Easy | Change the passkey length requirements |
| ⭐ Easy | Add more file type icons in `vault.html` |
| ⭐⭐ Medium | Add file search/filter in the vault |
| ⭐⭐ Medium | Add passkey change functionality |
| ⭐⭐⭐ Hard | Add file sharing with encryption keys |
| ⭐⭐⭐ Hard | Implement cloud backup (encrypted) |

### Key Learning Points

1. **Rust WebView Applications** - Desktop apps with web UI
2. **AES-256-GCM Encryption** - Industry-standard encryption
3. **PBKDF2 Key Derivation** - Password-to-key conversion
4. **IPC Communication** - Frontend-backend messaging
5. **Privacy Engineering** - Blocking tracking APIs

### Running Tests

```powershell
# Run unit tests
cargo test

# Run with verbose output
cargo test -- --nocapture
```

### Debug Tips

```powershell
# Run with debug output
cargo run 2>&1 | Out-File debug.log

# Check for compile errors
cargo check

# Format code
cargo fmt

# Lint code
cargo clippy
```

---

## 📝 License

MIT License - Feel free to use, modify, and distribute.

---

## 🙋 Questions?

- Open an issue on GitHub
- Check the README.md for quick reference

---

**Made with ❤️ for Privacy and Education**
