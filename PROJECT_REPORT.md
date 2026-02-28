# LoHA Privacy Browser - Project Report (v2.1)

## Overview

**LoHA Privacy Browser** (Local Hidden Archive) is a privacy-focused desktop web browser built with Rust, using the Wry/Tao framework. It prioritizes user security through extensive fingerprinting protection, an encrypted file vault, and a powerful media sniffer.

---

## Architecture

```mermaid
flowchart TB
    subgraph UI["User Interface Layer"]
        HM["home.html<br/>Home Page"]
        VT["vault.html<br/>Private Vault UI"]
        TB["Embedded Toolbar<br/>(FALLBACK_UI_HTML)"]
        SB["sidebar.html<br/>Media Sniffer UI"]
        DL["downloads.html<br/>Download Manager UI"]
    end
    
    subgraph Core["Core Application (Rust)"]
        MN["main.rs<br/>Event Loop & WebView Management"]
        PV["private_vault.rs<br/>Encrypted File Storage"]
        DM["Download Manager<br/>Async reqwest/tokio"]
    end
    
    subgraph Security["Security Features"]
        LS["Lockdown Script<br/>Fingerprint Protection"]
        SD["Scam Detection<br/>URL Analysis"]
        SM["Session Manager<br/>Auto-cleanup"]
    end
    
    HM --> MN
    VT --> MN
    TB --> MN
    SB --> MN
    DL --> MN
    MN --> PV
    MN --> LS
    MN --> SD
    MN --> SM
    MN --> DM
```

---

## Component Details

### 1. Main Application (`main.rs`)

| Feature | Description |
|---------|-------------|
| **WebView Management** | Multi-tab browsing with isolated WebContext and custom sidebar integration |
| **IPC Handler** | Processes messages from HTML UI (navigation, search, vault, media sniffer) |
| **Privacy Protection** | Injects lockdown script blocking fingerprinting APIs (WebGL, Canvas, Audio) |
| **Scam Detection** | Real-time URL analysis for phishing and suspicious TLDs |

### 2. Media Sniffer Overhaul (v2.1)

| Feature | Description |
|---------|-------------|
| **Smarter Detection** | Deep scanning of `srcset`, `data-file-url`, and base64 images |
| **Chrome Mimicry** | Spoofed headers to bypass anti-bot protections (fixing 403 errors) |
| **Fuzzy Fallback** | Automatic fallback to browser-based fetching or screen-captured thumbnails |
| **Auto-Naming** | Uses metadata (alt tags, titles) for clean filenames (e.g., `Cute_Cat.jpg`) |

### 3. Private Vault (`private_vault.rs`)

| Feature | Description |
|---------|-------------|
| **Encryption** | AES-256-GCM with PBKDF2 key derivation |
| **Management** | Supports bulk deletion, folder synchronization, and upload progress tracking |
| **Storage** | Secure, hidden storage with encrypted indexing |

---

## Security Features

```mermaid
flowchart LR
    subgraph Blocked["APIs Blocked by Lockdown Script"]
        GEO["Geolocation"]
        CAM["Camera/Mic"]
        BT["Bluetooth"]
        USB["USB Access"]
        WGL["WebGL Fingerprinting"]
        CNV["Canvas Fingerprinting"]
        AUD["Audio Fingerprinting"]
        RTC["WebRTC IP Leaks"]
    end
    
    LS["Lockdown Script"] --> Blocked
```

---

## Recent Changes (v2.1)

1.  **Media Sniffer Overhaul**: Rebuilt detection and download system for high-res targeting and anti-bot bypass.
2.  **UI Integration**: Sidebars (Sniffer/Downloads) now appear correctly within the app window.
3.  **Loading Visuals**: Added a real-time page loading progress bar to the toolbar.
4.  **Vault Enhancements**: Implemented folder uploads, cancellation, and bulk file management.
5.  **Build Reliability**: Resolved file access issues and optimized toolbar layout (130px height).

---

## Build & Run

```powershell
# Build and Run
cargo run
```
