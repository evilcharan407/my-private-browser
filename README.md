# LoHA Privacy Browser v2.1

**LoHA** (Local Hidden Archive) is a privacy-first desktop web browser built with Rust, Wry, and Tao. It features a custom borderless UI, an encrypted file vault, and an advanced media sniffer.

---

## 🚀 Recent Updates (v2.1) - Media Sniffer Overhaul

We've completely rebuilt the media detection and download system to be smarter and more resilient.

### 1. Smarter Detection (The "Sniffer")
- **High-Res Targeting**: Specifically looks for original file links (`data-file-url`) on gallery sites like Danbooru/Gelbooru, ensuring you get the full-quality image instead of just the thumbnail.
- **Deep Scanning**: Now finds images in `srcset` (responsive images), `data:` URLs (base64), CSS backgrounds, and meta tags.

### 2. Intelligent Downloading
- **Chrome Mimicry**: Updated HTTP headers (User-Agent triggers Chrome 121, removed `Origin`) to bypass strict anti-bot protections (fixing 403 Forbidden errors).
- **Graceful Fallback**: If the high-res download fails, it automatically:
  1. Tries to fetch via the browser (using your session cookies).
  2. Tries to fetch without credentials (for public CDNs).
  3. **Last Resort**: Scans the screen for a matching thumbnail (fuzzy match) and captures that, so you never get an empty file.

### 3. Better User Experience
- **Auto-Naming**: Uses the image's `alt` text or title to name files (e.g., `Cute_Cat.jpg`) instead of random codes.
- **"Download All"**: Now reliably grabs everything detected, handling the queue in the background.

---

## Key Features

- **Privacy Lockdown**: Aggressive script injection blocks fingerprinting, geolocation, and sensors.
- **Encrypted Vault**: AES-256-GCM encrypted local storage for sensitive files (`~/.loha_vault`).
- **Media Sniffer**: Sidebar tool to extract images/video from any page.
- **Download Manager**: Resumable downloads with speed tracking.
- **Custom UI**: Borderless window with custom tabs and controls.

## Build & Run

```bash
cargo run
```

## Tech Stack

- **Rust**: Core logic (2021 edition)
- **Wry/Tao**: WebView and Window management
- **Tokio/Reqwest**: Async runtime and HTTP client
- **AES-GCM**: Encryption
