// Hide console window on Windows release builds
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashMap;
use std::env;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tao::{
    dpi::{PhysicalPosition, PhysicalSize, Position, Size},
    event::{Event, StartCause, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder},
    window::{Theme, WindowBuilder},
};
use wry::{PageLoadEvent, Rect, WebContext, WebView, WebViewBuilder};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};

mod private_vault;

// Basic Ad Blocklist
// Cosmetic Ad Block Script
const ADBLOCK_SCRIPT: &str = r#"
(function() {
    const css = `
        div[id^="ad-"], div[class*="ad-"], 
        iframe[src*="doubleclick"], iframe[src*="googleads"], iframe[src*="googlesyndication"],
        .adsbygoogle, .ad-banner, .popup-container, #popup, .modal-backdrop
        { display: none !important; }
    `;
    const style = document.createElement('style');
    style.id = 'loha-adblock';
    style.textContent = css;

    window.enableAdBlock = function(enable) {
        if (enable) {
            if (!document.getElementById('loha-adblock')) {
                document.head.appendChild(style);
                console.log("LoHA AdBlock: Enabled");
            }
        } else {
            const el = document.getElementById('loha-adblock');
            if (el) {
                el.remove();
                console.log("LoHA AdBlock: Disabled");
            }
        }
    };

    // Helper to receive messages from Rust (if not using window message listener)
    // Actually, we will evaluate 'window.enableAdBlock(true)' from Rust.
    
    // Request initial status
    setTimeout(() => window.ipc.postMessage('adblock:status'), 500);
})();
"#;

const TOOLBAR_HEIGHT_LOGICAL: f64 = 150.0;
const SESSION_MAX_AGE_SECONDS: u64 = 86400; // 24 hours to-clear session after 1 hour
const MAX_TABS: usize = 20; // Prevent resource exhaustion

// ðŸ”’ Enhanced Lockdown Script with more privacy protections
const LOCKDOWN_SCRIPT: &str = r#"
    // Title Observer
    (function() {
        function updateTitle() {
            window.ipc.postMessage('get_title:' + document.title);
        }
        const observer = new MutationObserver(updateTitle);
        observer.observe(document.querySelector('title') || document.documentElement, { subtree: true, characterData: true, childList: true });
        updateTitle();
    })();

    // Geolocation blocking
    if (navigator.geolocation) {
        navigator.geolocation.getCurrentPosition = (s,e) => e && e({code: 1, message: "Blocked by Privacy First Browse"});
        navigator.geolocation.watchPosition = () => ({ remove: () => {} });
        Object.defineProperty(navigator, 'geolocation', {
            value: undefined,
            writable: false
        });
    }

    // Media devices blocking
    if (navigator.mediaDevices) {
        const blockMedia = () => Promise.reject(new DOMException("Permission denied", "NotAllowedError"));
        navigator.mediaDevices.getUserMedia = blockMedia;
        navigator.mediaDevices.enumerateDevices = () => Promise.resolve([]);
        Object.defineProperty(navigator.mediaDevices, 'getDisplayMedia', {
            value: blockMedia,
            writable: false
        });
    }

    // Notification blocking
    Object.defineProperty(window, 'Notification', {
        value: undefined,
        writable: false,
        configurable: false
    });

    // Sensor APIs blocking
    ['Accelerometer', 'Gyroscope', 'Magnetometer', 'AbsoluteOrientationSensor',
     'RelativeOrientationSensor', 'AmbientLightSensor', 'ProximitySensor'].forEach(sensor => {
        window[sensor] = undefined;
    });

    // Anti-scareware and anti-phishing
    const originalAlert = window.alert;
    const originalConfirm = window.confirm;
    const originalPrompt = window.prompt;
    
    window.alert = (msg) => {
        // Block common scareware patterns
        const scamPatterns = [
            /virus/i, /infected/i, /critical/i, /warning.*microsoft/i,
            /pc.*locked/i, /illegal.*activity/i, /police/i, /fbi/i,
            /pay.*now/i, /ransom/i, /hacked/i
        ];
        
        if (scamPatterns.some(pattern => pattern.test(msg))) {
            console.warn('Blocked potential scareware alert:', msg);
            return;
        }
        originalAlert(msg);
    };
    
    window.confirm = (msg) => {
        // Block suspicious confirm dialogs
        if (msg.toLowerCase().includes('install') || 
            msg.toLowerCase().includes('allow') ||
            msg.toLowerCase().includes('permission')) {
            console.warn('Blocked potential malicious confirmation:', msg);
            return false;
        }
        return originalConfirm(msg);
    };
    
    window.prompt = (msg, defaultText) => {
        // Block credential phishing attempts
        if (msg.toLowerCase().includes('password') ||
            msg.toLowerCase().includes('credit card') ||
            msg.toLowerCase().includes('social security')) {
            console.warn('Blocked potential phishing prompt:', msg);
            return null;
        }
        return originalPrompt(msg, defaultText);
    };

    // Block fullscreen to prevent clickjacking
    document.addEventListener('fullscreenchange', () => {
        if (document.fullscreenElement) {
            document.exitFullscreen().catch(() => {});
        }
    });
    
    document.addEventListener('webkitfullscreenchange', () => {
        if (document.webkitFullscreenElement) {
            document.webkitExitFullscreen().catch(() => {});
        }
    });

    // Prevent WebRTC IP leakage
    if (window.RTCPeerConnection) {
        const originalRTCPeerConnection = window.RTCPeerConnection;
        window.RTCPeerConnection = function(...args) {
            const pc = new originalRTCPeerConnection(...args);
            
            // Block all ICE candidates except relay
            pc.onicecandidate = (event) => {
                if (event.candidate && 
                    !event.candidate.candidate.includes('relay') &&
                    !event.candidate.candidate.includes('srflx')) {
                    event.preventDefault();
                }
            };
            
            return pc;
        };
    }

    // Block canvas fingerprinting
    const originalGetContext = HTMLCanvasElement.prototype.getContext;
    HTMLCanvasElement.prototype.getContext = function(...args) {
        const context = originalGetContext.apply(this, args);
        if (context) {
            // Add noise to fingerprintable methods
            const originalFillText = context.fillText;
            context.fillText = function(...textArgs) {
                // Add minor random offset
                if (textArgs.length >= 3) {
                    textArgs[1] += Math.random() * 0.1;
                    textArgs[2] += Math.random() * 0.1;
                }
                return originalFillText.apply(this, textArgs);
            };
        }
        return context;
    };

    // Block audio fingerprinting
    if (window.AudioContext) {
        const originalCreateAnalyser = AudioContext.prototype.createAnalyser;
        AudioContext.prototype.createAnalyser = function() {
            const analyser = originalCreateAnalyser.apply(this, arguments);
            
            // Add small random values to frequency data
            const originalGetFloatFrequencyData = analyser.getFloatFrequencyData;
            analyser.getFloatFrequencyData = function(array) {
                originalGetFloatFrequencyData.apply(this, arguments);
                for (let i = 0; i < array.length; i++) {
                    array[i] += (Math.random() - 0.5) * 0.1;
                }
                return array;
            };
            
            return analyser;
        };
    }

    // Prevent autoplay
    document.addEventListener('DOMContentLoaded', () => {
        const videos = document.querySelectorAll('video');
        videos.forEach(video => {
            video.autoplay = false;
            video.preload = 'none';
        });
    });

    // Block battery API
    if (navigator.getBattery) {
        navigator.getBattery = () => Promise.resolve({
            charging: false,
            chargingTime: 0,
            dischargingTime: Infinity,
            level: 0.5
        });
    }

    // Block clipboard access
    if (navigator.clipboard) {
        Object.defineProperty(navigator.clipboard, 'readText', {
            value: () => Promise.reject(new DOMException('Blocked', 'NotAllowedError')),
            writable: false
        });
    }

    // Block vibration API
    if (navigator.vibrate) {
        navigator.vibrate = () => false;
    }

    // Block gamepad API
    Object.defineProperty(navigator, 'getGamepads', {
        value: () => [],
        writable: false
    });

    // ðŸ†• WebGL fingerprint protection
    const getParameterProto = WebGLRenderingContext.prototype.getParameter;
    WebGLRenderingContext.prototype.getParameter = function(param) {
        // UNMASKED_VENDOR_WEBGL
        if (param === 37445) {
            return 'Generic Vendor';
        }
        // UNMASKED_RENDERER_WEBGL
        if (param === 37446) {
            return 'Generic Renderer';
        }
        return getParameterProto.call(this, param);
    };

    // WebGL2 fingerprint protection
    if (window.WebGL2RenderingContext) {
        const getParameter2Proto = WebGL2RenderingContext.prototype.getParameter;
        WebGL2RenderingContext.prototype.getParameter = function(param) {
            if (param === 37445) return 'Generic Vendor';
            if (param === 37446) return 'Generic Renderer';
            return getParameter2Proto.call(this, param);
        };
    }

    // ðŸ†• Block font enumeration (font fingerprinting)
    if (document.fonts && document.fonts.check) {
        document.fonts.check = () => true;
    }

    // ðŸ†• Block Network Information API (connection fingerprinting)
    if (navigator.connection) {
        Object.defineProperty(navigator, 'connection', {
            value: undefined,
            writable: false,
            configurable: false
        });
    }

    // ðŸ†• Block Bluetooth API
    if (navigator.bluetooth) {
        Object.defineProperty(navigator, 'bluetooth', {
            value: undefined,
            writable: false,
            configurable: false
        });
    }

    // ðŸ†• Block USB API
    if (navigator.usb) {
        Object.defineProperty(navigator, 'usb', {
            value: undefined,
            writable: false,
            configurable: false
        });
    }

    // ðŸ†• Block Speech Recognition API
    window.SpeechRecognition = undefined;
    window.webkitSpeechRecognition = undefined;

    // ðŸ†• Block Web Share API targeting info
    if (navigator.share) {
        navigator.share = () => Promise.reject(new DOMException('Blocked', 'NotAllowedError'));
    }

    // ðŸ†• Sanitize document.referrer
    try {
        Object.defineProperty(document, 'referrer', {
            value: '',
            writable: false,
            configurable: false
        });
    } catch(e) {}

    // ðŸ†• Block Service Worker registration (tracking prevention)
    if (navigator.serviceWorker) {
        navigator.serviceWorker.register = () => Promise.reject(new DOMException('Blocked', 'SecurityError'));
    }

    // ðŸ†• Block devicePixelRatio fingerprinting
    Object.defineProperty(window, 'devicePixelRatio', {
        value: 1,
        writable: false,
        configurable: false
    });

    // ðŸ†• Block screen fingerprinting details
    try {
        Object.defineProperty(screen, 'colorDepth', { value: 24, writable: false });
        Object.defineProperty(screen, 'pixelDepth', { value: 24, writable: false });
    } catch(e) {}
"#;

// Fallback UI HTML (embedded for safety)
const FALLBACK_UI_HTML: &str = include_str!("../ui/toolbar.html");
const FALLBACK_HOME_HTML: &str = include_str!("../ui/home.html");
const SIDEBAR_HTML: &str = include_str!("../ui/sidebar.html");
const DOWNLOADS_HTML: &str = include_str!("../ui/downloads.html");
const AI_SIDEBAR_HTML: &str = include_str!("../ui/ai_sidebar.html");
const AI_NAV_HTML: &str = include_str!("../ui/ai_nav.html");
const VAULT_HTML: &str = include_str!("../vault.html");

fn is_scam_url(url: &str) -> bool {
    // Keywords for scam detection (expanded list)
    let scam_keywords = [
        "police",
        "cybercrime",
        "legal-action",
        "government-warning",
        "pay-now",
        "fine-now",
        "device-locked",
        "illegal-activity",
        "ransom",
        "virus-alert",
        "critical-warning",
        "security-alert",
        "account-suspended",
        "verify-identity",
        "password-reset-urgent",
        "bitcoin-payment",
        "wire-transfer",
        "social-security-alert",
        "irs",
        "tax-evasion",
        "court-summons",
        "fbi-warning",
        // Additional patterns
        "your-account",
        "confirm-identity",
        "unusual-activity",
        "locked-account",
        "suspended-account",
        "verify-now",
        "urgent-action",
        "immediate-action",
        "act-now",
        "claim-prize",
        "lottery-winner",
        "inheritance-claim",
        "tech-support",
        "microsoft-support",
        "apple-support",
        "update-payment",
        "payment-failed",
        "billing-issue",
    ];

    // Suspicious TLDs (expanded)
    let suspicious_tlds = [
        ".xyz",
        ".top",
        ".club",
        ".loan",
        ".win",
        ".bid",
        ".date",
        ".faith",
        ".review",
        ".trade",
        ".stream",
        ".download",
        ".gq",
        ".cf",
        ".ml",
        ".tk",
        ".ga",
        ".work",
        ".party",
        ".science",
        ".racing",
        ".cricket",
        ".click",
        ".link",
        ".buzz",
        ".info",
        ".online",
        ".site",
        ".website",
        ".space",
    ];

    // Check keywords (ASCII lowercase is much faster and allocates less / avoids unicode tables overhead)
    let url_lower = url.to_ascii_lowercase();

    if scam_keywords.iter().any(|k| url_lower.contains(k)) {
        return true;
    }

    // Check suspicious TLDs for non-HTTPS URLs
    if !url_lower.starts_with("https://") {
        if suspicious_tlds
            .iter()
            .any(|tld| url_lower.ends_with(tld) || url_lower.contains(&format!("{}/", tld)))
        {
            return true;
        }
    }

    // Check for IP addresses (often used in phishing)
    let url_no_protocol = url_lower.replace("http://", "").replace("https://", "");
    let domain_part = url_no_protocol.split('/').next().unwrap_or("");
    let domain_without_port = domain_part.split(':').next().unwrap_or("");

    // Check if domain is an IP address (phishing sites often use direct IPs)
    let parts: Vec<&str> = domain_without_port.split('.').collect();
    if parts.len() == 4 && parts.iter().all(|part| part.parse::<u8>().is_ok()) {
        return true;
    }

    // ðŸ†• Homograph attack detection - check for mixed scripts/suspicious chars
    let suspicious_chars = "Ð°ÐµÐ¾Ñ€Ñ Ñ…Ñ•Ñ–Ñ˜"; // Cyrillic lookalikes
    if url.chars().any(|c| suspicious_chars.contains(c)) {
        return true;
    }

    // ðŸ†• Lookalike domain detection for popular sites
    let lookalike_patterns = [
        "g00gle",
        "go0gle",
        "googie",
        "gooogle",
        "gogle",
        "faceb00k",
        "facebok",
        "faceboook",
        "facebook-",
        "amaz0n",
        "amazom",
        "arnazon",
        "amazonn",
        "paypa1",
        "paypa-l",
        "paypai",
        "pay-pal",
        "micr0soft",
        "mircosoft",
        "microsoft-",
        "app1e",
        "appie",
        "apple-id",
        "icloud-",
        "netf1ix",
        "netfllx",
        "netflix-",
        "bank-of",
        "secure-bank",
        "login-bank",
    ];

    if lookalike_patterns.iter().any(|p| url_lower.contains(p)) {
        return true;
    }

    false
}

// ðŸ›¡ï¸ URL sanitizer to prevent XSS and other attacks
fn sanitize_url(url: &str) -> String {
    let trimmed = url.trim();

    // ðŸ†• Block excessively long URLs (potential DoS)
    if trimmed.len() > 2048 {
        return "about:blank".to_string();
    }

    let mut sanitized = trimmed.to_string();

    // Block dangerous protocols
    let dangerous_protocols = [
        "javascript:",
        "data:",
        "vbscript:",
        "file://",
        "blob:",
        "about:javascript",
        "view-source:",
    ];

    let lower = sanitized.to_lowercase();
    for proto in dangerous_protocols.iter() {
        if lower.starts_with(proto) {
            return "about:blank".to_string();
        }
    }

    // Ensure proper protocol
    if !sanitized.starts_with("http://") && !sanitized.starts_with("https://") {
        if sanitized.contains('.') && !sanitized.starts_with("about:") {
            sanitized = format!("https://{}", sanitized);
        } else if !sanitized.starts_with("about:") {
            sanitized = "about:blank".to_string();
        }
    }

    sanitized
}

// ðŸ”’ Session manager with auto-cleanup
struct SessionManager {
    data_path: std::path::PathBuf,
    created_at: u64,
}

impl SessionManager {
    fn new() -> Self {
        // Use AppData/Local for user-writable storage (works from Program Files)
        let mut data_path = dirs::data_local_dir().unwrap_or_else(|| env::temp_dir());
        data_path.push("LoHA");
        data_path.push("browser_data");

        // Create unique session directory
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        data_path.push(format!("session_{}", timestamp));

        let _ = fs::create_dir_all(&data_path);

        Self {
            data_path,
            created_at: timestamp,
        }
    }

    fn should_cleanup(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        now - self.created_at > SESSION_MAX_AGE_SECONDS
    }

    fn cleanup(&self) {
        let _ = fs::remove_dir_all(&self.data_path);
    }

    fn get_path(&self) -> &std::path::Path {
        &self.data_path
    }
}

#[allow(dead_code)]
enum BrowserMessage {
    UICommand(u32, String),
    TabCommand(u32, String),
    VaultCommand(u32, String),
    VaultUploadProgress(u32, usize, usize, String), // tab_id, current, total, filename
    VaultUploadComplete(u32, usize),                // tab_id, count
    VaultUploadError(u32, String),                  // tab_id, error message
    CleanupSession,
    TabUpdate(u32, String, String), // tab_id, title, url
    LoadingStatus(u32, bool),       // tab_id, is_loading
    WindowAction(String),
    MediaScanResults(String, Vec<serde_json::Value>), // (pageUrl, media items)
    SidebarToggle,
    DownloadsToggle,
    DownloadUpdate(String),                       // JSON payload for UI
    BrowserFetchFallback(String, String, String), // (download_id, url, file_path)
    BrowserFetchResult(String, String, String),   // (download_id, base64_data, mime_type)
    AdBlockToggle,
    AdBlockStatus(u32), // tab_id
    AISidebarToggle,
    AISidebarLoad(String),
    AISidebarOpen,
    AISidebarSendPage(String, String),   // (title, page_text)
    AISidebarSendFinal(String, String),  // (service_url, formatted_prompt)
    AISidebarInjectText,                 // delayed injection trigger
}

    // Restore external HTML files for Sidebar/Downloads (removed duplicates)
    
    fn main() -> wry::Result<()> {
        let event_loop = EventLoopBuilder::<BrowserMessage>::with_user_event().build();
        let proxy = event_loop.create_proxy();
    
        // Initialize session manager
        // Initialize session manager
        // active_tab_id is already defined globally/later? No, wait.
        // Line 614: let active_tab_id ...
        // Line 748: let active_tab_id ...
        // I should remove the one effectively "shadowed" or unused.
        // The error said `unused variable: active_tab_id --> src\main.rs:614:13`.
        // So I will remove line 614.
        let ad_block_enabled = Arc::new(AtomicBool::new(true)); // Default to enabled
        let session_manager = Arc::new(Mutex::new(SessionManager::new()));
        let _active_uploads: Arc<Mutex<HashMap<u32, Arc<AtomicBool>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let active_downloads: Arc<Mutex<HashMap<String, (Arc<AtomicBool>, Arc<AtomicBool>)>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let download_progress: Arc<Mutex<HashMap<String, f64>>> =
            Arc::new(Mutex::new(HashMap::new()));
            
        let rt = tokio::runtime::Runtime::new().unwrap();

    let window = match WindowBuilder::new()
        .with_title("LoHA Privacy Browser v2.0")
        .with_inner_size(PhysicalSize::new(1024, 768))
        .with_min_inner_size(PhysicalSize::new(400, 300))
        .with_theme(Some(Theme::Dark))
        .with_visible(false)
        .with_decorations(false)
        .with_transparent(true)
        .build(&event_loop)
    {
        Ok(w) => w,
        Err(e) => panic!("Window creation failed: {:?}", e),
    };

    // Use embedded HTML instead of external files
    let ui_html = FALLBACK_UI_HTML.to_string();
    let home_html = FALLBACK_HOME_HTML.to_string();

    let scale_factor = window.scale_factor();
    let toolbar_physical_h = (TOOLBAR_HEIGHT_LOGICAL * scale_factor) as u32;
    let window_size = window.inner_size();

    // Create a user-writable directory for WebView2 data (critical for Program Files installation)
    let webview_data_dir = dirs::data_local_dir()
        .unwrap_or_else(|| env::temp_dir())
        .join("LoHA")
        .join("webview_ui");
    let _ = fs::create_dir_all(&webview_data_dir);

    // ===== GLOBAL STATE (Hoisted for Access) =====
    let sidebar_open = Arc::new(AtomicBool::new(false));
    let downloads_open = Arc::new(AtomicBool::new(false));
    let ai_sidebar_open = Arc::new(AtomicBool::new(false));
    let split_mode = Arc::new(AtomicBool::new(false));
    let split_tab_id: Arc<Mutex<Option<u32>>> = Arc::new(Mutex::new(None));
    let split_ratio = Arc::new(std::sync::atomic::AtomicU32::new(50));
    let pending_ai_text: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let last_ai_service: Arc<Mutex<String>> = Arc::new(Mutex::new("https://gemini.google.com".to_string()));

    // ===== SIDEBAR VIEW (Media Sniffer) =====
    let mut sidebar_context = WebContext::new(Some(webview_data_dir.join("sidebar")));
    let sidebar_view = match WebViewBuilder::with_web_context(&mut sidebar_context)
        .with_html(SIDEBAR_HTML)
        .with_bounds(Rect {
            position: Position::Physical(PhysicalPosition::new(window_size.width as i32, 0)),
            size: Size::Physical(PhysicalSize::new(0, window_size.height)),
        })
        .with_visible(false)
        .with_transparent(true)
        .with_ipc_handler({
            let proxy = proxy.clone();
            move |req: wry::http::Request<String>| {
                let body = req.body().to_string();
                if body == "media:toggle" {
                    let _ = proxy.send_event(BrowserMessage::SidebarToggle);
                } else {
                    // Forward other messages (like download_media) as UICommand
                    let _ = proxy.send_event(BrowserMessage::UICommand(0, body));
                }
            }
        })
        .build(&window)
    {
        Ok(view) => view,
        Err(e) => return Err(e),
    };

    // ===== DOWNLOADS VIEW =====
    let mut dl_context = WebContext::new(Some(webview_data_dir.join("downloads")));
    let downloads_view = match WebViewBuilder::with_web_context(&mut dl_context)
        .with_html(DOWNLOADS_HTML)
        .with_bounds(Rect {
            position: Position::Physical(PhysicalPosition::new(window_size.width as i32, 0)),
            size: Size::Physical(PhysicalSize::new(0, window_size.height)),
        })
        .with_visible(false)
        .with_transparent(true)
        .with_ipc_handler({
            let proxy = proxy.clone();
            move |req: wry::http::Request<String>| {
                let body = req.body().to_string();
                if body == "downloads:toggle" {
                    let _ = proxy.send_event(BrowserMessage::DownloadsToggle);
                } else {
                    let _ = proxy.send_event(BrowserMessage::UICommand(0, body));
                }
            }
        })
        .build(&window)
    {
        Ok(view) => view,
        Err(e) => return Err(e),
    };

    // ===== AI SIDEBAR VIEW =====
    let mut ai_context = WebContext::new(Some(webview_data_dir.join("ai_sidebar")));
    let ai_sidebar_view = match WebViewBuilder::with_web_context(&mut ai_context)
        .with_html(AI_SIDEBAR_HTML)
        .with_bounds(Rect {
            position: Position::Physical(PhysicalPosition::new(window_size.width as i32, 0)),
            size: Size::Physical(PhysicalSize::new(0, window_size.height)),
        })
        .with_visible(false)
        .with_transparent(true)
        .with_ipc_handler({
            let proxy = proxy.clone();
            move |req: wry::http::Request<String>| {
                let body = req.body().to_string();
                if body == "ai:toggle" {
                    let _ = proxy.send_event(BrowserMessage::AISidebarToggle);
                } else if body == "ai:home" {
                    let _ = proxy.send_event(BrowserMessage::AISidebarLoad("home".to_string()));
                } else if body.starts_with("ai:load:") {
                    let url = body[8..].to_string();
                    let _ = proxy.send_event(BrowserMessage::AISidebarLoad(url));
                } else if body.starts_with("ai:send_final:") {
                    let payload = body[14..].to_string();
                    let parts: Vec<&str> = payload.splitn(2, "|||").collect();
                    let service_url = parts.get(0).unwrap_or(&"").to_string();
                    let prompt = parts.get(1).unwrap_or(&"").to_string();
                    let _ = proxy.send_event(BrowserMessage::AISidebarSendFinal(service_url, prompt));
                } else {
                    let _ = proxy.send_event(BrowserMessage::UICommand(0, body));
                }
            }
        })
        .build(&window)
    {
        Ok(view) => view,
        Err(e) => return Err(e),
    };

    // ===== AI NAV VIEW =====
    let mut ai_nav_context = WebContext::new(Some(webview_data_dir.join("ai_nav")));
    let ai_nav_view = match WebViewBuilder::with_web_context(&mut ai_nav_context)
        .with_html(AI_NAV_HTML)
        .with_bounds(Rect {
            position: Position::Physical(PhysicalPosition::new(window_size.width as i32, 0)),
            size: Size::Physical(PhysicalSize::new(0, window_size.height)),
        })
        .with_visible(false)
        .with_transparent(true)
        .with_ipc_handler({
            let proxy = proxy.clone();
            move |req: wry::http::Request<String>| {
                let body = req.body().to_string();
                if body.starts_with("ai:nav_load:") {
                    let url = body[12..].to_string();
                    let _ = proxy.send_event(BrowserMessage::AISidebarLoad(url));
                } else if body.starts_with("ai:toggle") {
                    let _ = proxy.send_event(BrowserMessage::AISidebarToggle);
                } else {
                    let _ = proxy.send_event(BrowserMessage::UICommand(0, body));
                }
            }
        })
        .build(&window)
    {
        Ok(view) => view,
        Err(e) => return Err(e),
    };

    // ===== UI TOOLBAR =====
    let mut ui_context = WebContext::new(Some(webview_data_dir.clone()));
    let ui_view = match WebViewBuilder::with_web_context(&mut ui_context)
        .with_html(ui_html)
        .with_bounds(Rect {
            position: Position::Physical(PhysicalPosition::new(0, 0)),
            size: Size::Physical(PhysicalSize::new(window_size.width, toolbar_physical_h)),
        })
        .with_ipc_handler({
            let proxy = proxy.clone();
            // Capture hoisted variables to handle toggles properly if needed here
            // Note: Sidebar toggles are handled by sending events, so we don't strictly *need* to access atoms here,
            // but for completeness or status checks we might.
            // Actually, we just send events.
            move |req: wry::http::Request<String>| {
                let body = req.body().to_string();
                if body == "downloads:toggle" {
                    let _ = proxy.send_event(BrowserMessage::DownloadsToggle);
                } else if body == "media:toggle" {
                    let _ = proxy.send_event(BrowserMessage::SidebarToggle);
                } else if body == "adblock:toggle" {
                    let _ = proxy.send_event(BrowserMessage::AdBlockToggle);
                } else if body == "adblock:status" {
                    let _ = proxy.send_event(BrowserMessage::AdBlockStatus(0));
                } else if body.starts_with("ctx_action:new_tab:") {
                    let url = body[19..].to_string();
                    let _ = proxy.send_event(BrowserMessage::UICommand(0, format!("new_tab:{}", url)));
                } else if body == "ai:toggle" {
                    let _ = proxy.send_event(BrowserMessage::AISidebarToggle);
                } else {
                    let _ = proxy.send_event(BrowserMessage::UICommand(0, body));
                    // 0 = generic/active
                }
            }
        })
        .with_initialization_script(LOCKDOWN_SCRIPT)
        .build(&window)
    {
        Ok(view) => view,
        Err(e) => return Err(e),
    };

    let tabs: Arc<Mutex<HashMap<u32, WebView>>> = Arc::new(Mutex::new(HashMap::new()));
    let active_tab_id: Arc<Mutex<Option<u32>>> = Arc::new(Mutex::new(None));

    // Create initial tab with ID 0
    let scale = window.scale_factor();
    let top_y = (TOOLBAR_HEIGHT_LOGICAL * scale) as i32;
    let browser_h = window_size.height.saturating_sub(top_y as u32);
    let tab_proxy = proxy.clone();

    let mut main_context = WebContext::new(Some(
        session_manager.lock().unwrap().get_path().to_path_buf(),
    ));

    let initial_view = match WebViewBuilder::with_web_context(&mut main_context)
        .with_html(home_html.clone())
        .with_bounds(Rect {
            position: Position::Physical(PhysicalPosition::new(0, top_y)),
            size: Size::Physical(PhysicalSize::new(window_size.width, browser_h)),
        })
        .with_visible(true)
        .with_initialization_script(LOCKDOWN_SCRIPT)
        .with_initialization_script(MEDIA_SNIFFER_SCRIPT)
        .with_initialization_script(CONTEXT_MENU_SCRIPT)
        .with_on_page_load_handler({
            let proxy = tab_proxy.clone();
            move |event, url| {
                match event {
                    PageLoadEvent::Started => {
                        let _ = proxy.send_event(BrowserMessage::LoadingStatus(0, true));
                    }
                    PageLoadEvent::Finished => {
                        let _ = proxy.send_event(BrowserMessage::LoadingStatus(0, false));
                        let _ = proxy.send_event(BrowserMessage::TabUpdate(0, String::new(), url));
                    }
                }
            }
        })
        .with_navigation_handler(|uri| {
            let clean_uri = sanitize_url(&uri);
            !is_scam_url(&clean_uri)
        })
        .with_new_window_req_handler(|_| false)
        .with_drag_drop_handler(|_| false)
        .with_ipc_handler({
            let proxy = tab_proxy.clone();
            move |req: wry::http::Request<String>| {
                let cmd = req.body().to_string();
                if cmd.starts_with("search:") {
                    let _ = proxy.send_event(BrowserMessage::TabCommand(0, cmd));
                } else if cmd.starts_with("vault:") {
                    let _ = proxy.send_event(BrowserMessage::VaultCommand(0, cmd));
                } else if cmd.starts_with("get_title:") {
                    let title = &cmd[10..];
                    let _ = proxy.send_event(BrowserMessage::TabUpdate(0, title.to_string(), String::new()));
                } else if cmd.starts_with("media_scan_results:") {
                    let json = &cmd[19..];
                    if let Ok(items) = serde_json::from_str::<Vec<serde_json::Value>>(json) {
                        let _ = proxy.send_event(BrowserMessage::MediaScanResults(String::new(), items));
                    }
                } else if cmd.starts_with("media_blob:") {
                    let json = &cmd[11..];
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(json) {
                         let id = val.get("id").and_then(|v| v.as_str()).unwrap_or_default().to_string();
                         let data = val.get("data").and_then(|v| v.as_str()).unwrap_or_default().to_string();
                         let mime = val.get("mime").and_then(|v| v.as_str()).unwrap_or("image/jpeg").to_string();
                         let _ = proxy.send_event(BrowserMessage::BrowserFetchResult(id, data, mime));
                    }
                } else if cmd == "ai:toggle_open" {
                    let _ = proxy.send_event(BrowserMessage::AISidebarOpen);
                } else if cmd.starts_with("download_media:") {
                    let url = cmd[15..].to_string();
                    let dl_id = format!("ctx_{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis());
                    let filename = url.split('/').last().unwrap_or("media").split('?').next().unwrap_or("media").to_string();
                    let _ = proxy.send_event(BrowserMessage::DownloadUpdate(
                        format!(r#"{{"id":"{}","status":"Downloading","percent":0,"current":0,"total":0,"filename":"{}"}}"#, dl_id, filename)
                    ));
                    let _ = proxy.send_event(BrowserMessage::BrowserFetchFallback(dl_id, url, String::new()));
                } else if cmd.starts_with("ai:send_final:") {
                    let payload = cmd[14..].to_string();
                    let parts: Vec<&str> = payload.splitn(2, "|||").collect();
                    let svc = parts.get(0).unwrap_or(&"").to_string();
                    let prompt = parts.get(1).unwrap_or(&"").to_string();
                    let _ = proxy.send_event(BrowserMessage::AISidebarSendFinal(svc, prompt));
                } else if cmd.starts_with("ai:send_page:") {
                    let payload = cmd[13..].to_string();
                    let parts: Vec<&str> = payload.splitn(2, "|||").collect();
                    let title = parts.get(0).unwrap_or(&"").to_string();
                    let text = parts.get(1).unwrap_or(&"").to_string();
                    let _ = proxy.send_event(BrowserMessage::AISidebarSendPage(title, text));
                } else {
                    let _ = proxy.send_event(BrowserMessage::UICommand(0, cmd));
                }
            }
        })
        .build(&window)
    {
        Ok(view) => view,
        Err(e) => panic!("Browser tab creation failed: {:?}", e),
    };

    tabs.lock().unwrap().insert(0, initial_view);
    *active_tab_id.lock().unwrap() = Some(0);

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::NewEvents(StartCause::Init) => {
                window.set_visible(true);
                let _ = window.request_redraw();
                let proxy_clone = proxy.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(300));
                    let _ = proxy_clone.send_event(BrowserMessage::CleanupSession);
                });
            }

            Event::UserEvent(BrowserMessage::CleanupSession) => {
                let manager = session_manager.lock().unwrap();
                if manager.should_cleanup() {
                    manager.cleanup();
                }
            }

            Event::UserEvent(BrowserMessage::SidebarToggle) => {
                let is_open = sidebar_open.load(Ordering::Relaxed);
                let new_state = !is_open;
                sidebar_open.store(new_state, Ordering::Relaxed);
                
                if new_state {
                    // Close downloads + AI sidebar if opening media sniffer
                    downloads_open.store(false, Ordering::Relaxed);
                    let _ = downloads_view.set_visible(false);
                    ai_sidebar_open.store(false, Ordering::Relaxed);
                    let _ = ai_sidebar_view.set_visible(false);
                    let _ = sidebar_view.set_visible(true);
                    let _ = sidebar_view.focus();
                } else {
                    let _ = sidebar_view.set_visible(false);
                }
                
                let _ = proxy.send_event(BrowserMessage::WindowAction("resize_internal".to_string()));
            }

            Event::UserEvent(BrowserMessage::DownloadsToggle) => {
                let is_open = downloads_open.load(Ordering::Relaxed);
                let new_state = !is_open;
                downloads_open.store(new_state, Ordering::Relaxed);
                
                if new_state {
                    // Close media sniffer + AI sidebar if opening downloads
                    sidebar_open.store(false, Ordering::Relaxed);
                    let _ = sidebar_view.set_visible(false);
                    ai_sidebar_open.store(false, Ordering::Relaxed);
                    let _ = ai_sidebar_view.set_visible(false);
                    let _ = ai_nav_view.set_visible(false);
                    let _ = downloads_view.set_visible(true);
                    let _ = downloads_view.focus();
                } else {
                    let _ = downloads_view.set_visible(false);
                }
                
                let _ = proxy.send_event(BrowserMessage::WindowAction("resize_internal".to_string()));
            }

            Event::UserEvent(BrowserMessage::AISidebarToggle) => {
                let is_open = ai_sidebar_open.load(Ordering::Relaxed);
                let new_state = !is_open;
                ai_sidebar_open.store(new_state, Ordering::Relaxed);
                
                if new_state {
                    // Close other sidebars if opening AI
                    sidebar_open.store(false, Ordering::Relaxed);
                    let _ = sidebar_view.set_visible(false);
                    downloads_open.store(false, Ordering::Relaxed);
                    let _ = downloads_view.set_visible(false);
                    let _ = ai_sidebar_view.set_visible(true);
                    let _ = ai_nav_view.set_visible(true);
                    let _ = ai_sidebar_view.focus();
                } else {
                    let _ = ai_sidebar_view.set_visible(false);
                    let _ = ai_nav_view.set_visible(false);
                }
                
                let _ = proxy.send_event(BrowserMessage::WindowAction("resize_internal".to_string()));
            }
            Event::UserEvent(BrowserMessage::AISidebarLoad(url)) => {
                *last_ai_service.lock().unwrap() = url.clone();
                if url == "home" {
                    let _ = ai_sidebar_view.load_html(AI_SIDEBAR_HTML);
                } else {
                    let _ = ai_sidebar_view.load_url(&url);
                }
            }

            Event::UserEvent(BrowserMessage::AISidebarOpen) => {
                if !ai_sidebar_open.load(Ordering::Relaxed) {
                    ai_sidebar_open.store(true, Ordering::Relaxed);
                    sidebar_open.store(false, Ordering::Relaxed);
                    let _ = sidebar_view.set_visible(false);
                    downloads_open.store(false, Ordering::Relaxed);
                    let _ = downloads_view.set_visible(false);
                    let _ = ai_sidebar_view.set_visible(true);
                    let _ = ai_nav_view.set_visible(true);
                    let _ = ai_sidebar_view.focus();
                    let _ = proxy.send_event(BrowserMessage::WindowAction("resize_internal".to_string()));
                }
            }

            Event::UserEvent(BrowserMessage::AISidebarSendPage(title, text)) => {
                // Reset sidebar to picker HTML, then switch to send mode
                let escaped_html = AI_SIDEBAR_HTML.replace('\\', "\\\\").replace('`', "\\`");
                // Use document.write + re-inject IPC bridge (document.write breaks window.ipc)
                let reset_js = format!("document.open(); document.write(`{}`); document.close(); if(window.chrome && window.chrome.webview) {{ window.ipc = {{ postMessage: function(s) {{ window.chrome.webview.postMessage(s); }} }}; }}", escaped_html);
                let _ = ai_sidebar_view.evaluate_script(&reset_js);

                // Auto-open AI sidebar
                if !ai_sidebar_open.load(Ordering::Relaxed) {
                    ai_sidebar_open.store(true, Ordering::Relaxed);
                    sidebar_open.store(false, Ordering::Relaxed);
                    let _ = sidebar_view.set_visible(false);
                    downloads_open.store(false, Ordering::Relaxed);
                    let _ = downloads_view.set_visible(false);
                    let _ = ai_sidebar_view.set_visible(true);
                    let _ = ai_nav_view.set_visible(true);
                    let _ = ai_sidebar_view.focus();
                    let _ = proxy.send_event(BrowserMessage::WindowAction("resize_internal".to_string()));
                }

                // After brief load, trigger the send mode UI with last service
                let escaped_title = title.replace('\\', "\\\\").replace('\'', "\\'").replace('\n', " ");
                let escaped_text = text.replace('\\', "\\\\").replace('\'', "\\'").replace('\n', "\\n").replace('\r', "");
                let svc = last_ai_service.lock().unwrap().clone();
                let js = format!("setTimeout(function(){{ if(typeof showSendMode==='function') showSendMode('{}', '{}', '{}'); }}, 500);", escaped_title, escaped_text, svc);
                let _ = ai_sidebar_view.evaluate_script(&js);
            }

            Event::UserEvent(BrowserMessage::AISidebarSendFinal(service_url, prompt)) => {
                // Remember this service for next time
                *last_ai_service.lock().unwrap() = service_url.clone();
                // Store text for injection
                *pending_ai_text.lock().unwrap() = Some(prompt);

                // Auto-open AI sidebar
                if !ai_sidebar_open.load(Ordering::Relaxed) {
                    ai_sidebar_open.store(true, Ordering::Relaxed);
                    sidebar_open.store(false, Ordering::Relaxed);
                    let _ = sidebar_view.set_visible(false);
                    downloads_open.store(false, Ordering::Relaxed);
                    let _ = downloads_view.set_visible(false);
                    let _ = ai_sidebar_view.set_visible(true);
                    let _ = ai_nav_view.set_visible(true);
                    let _ = ai_sidebar_view.focus();
                    let _ = proxy.send_event(BrowserMessage::WindowAction("resize_internal".to_string()));
                }

                // Load the selected AI service
                let _ = ai_sidebar_view.load_url(&service_url);

                // Wait for page load, then inject text + auto-submit
                let proxy_clone = proxy.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(5));
                    let _ = proxy_clone.send_event(BrowserMessage::AISidebarInjectText);
                });
            }

            Event::UserEvent(BrowserMessage::AISidebarInjectText) => {
                if let Some(text) = pending_ai_text.lock().unwrap().take() {
                    // Escape text for JS string
                    let escaped = text
                        .replace('\\', "\\\\")
                        .replace('"', "\\\"")
                        .replace('\n', "\\n")
                        .replace('\r', "")
                        .replace('\t', "\\t");

                    let inject_js = format!(r#"
                        (function() {{
                            const text = "{}";
                            const selectors = [
                                'div[contenteditable="true"]',
                                '#prompt-textarea',
                                'textarea',
                                '[role="textbox"]',
                                'div.ProseMirror'
                            ];
                            for (let sel of selectors) {{
                                const el = document.querySelector(sel);
                                if (el) {{
                                    el.focus();
                                    if (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') {{
                                        el.value = text;
                                        el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                                    }} else {{
                                        el.innerText = text;
                                        el.dispatchEvent(new Event('input', {{ bubbles: true }}));
                                    }}
                                    // Auto-submit: try clicking send button after a short delay
                                    setTimeout(function() {{
                                        const sendSelectors = [
                                            'button[aria-label="Send message"]',
                                            'button[data-testid="send-button"]',
                                            'button.send-button',
                                            'button[aria-label="Send"]',
                                            'div.send-button-container button',
                                            'button[type="submit"]',
                                            'form button:last-of-type'
                                        ];
                                        for (let ss of sendSelectors) {{
                                            const btn = document.querySelector(ss);
                                            if (btn && !btn.disabled) {{
                                                btn.click();
                                                break;
                                            }}
                                        }}
                                        // Fallback: try pressing Enter
                                        el.dispatchEvent(new KeyboardEvent('keydown', {{key:'Enter', code:'Enter', keyCode:13, bubbles:true}}));
                                    }}, 500);
                                    break;
                                }}
                            }}
                        }})();
                    "#, escaped);

                    let _ = ai_sidebar_view.evaluate_script(&inject_js);
                }
            }



            Event::UserEvent(BrowserMessage::WindowAction(action)) => {
                if action == "focus_ui" {
                    let _ = ui_view.set_visible(true);
                    let _ = ui_view.focus();
                } else if action == "resize_internal" {
                    let window_size = window.inner_size();
                    let scale = window.scale_factor();
                    let titlebar_h_physical = (TOOLBAR_HEIGHT_LOGICAL * scale) as i32;
                    let is_sniffer = sidebar_open.load(Ordering::Relaxed);
                    let is_downloads = downloads_open.load(Ordering::Relaxed);
                    let is_ai = ai_sidebar_open.load(Ordering::Relaxed);

                    let sidebar_w_physical = if is_ai {
                        (350.0 * scale) as u32  // AI main chat area is 350
                    } else if is_sniffer || is_downloads {
                        (320.0 * scale) as u32
                    } else {
                        0
                    };
                    
                    let nav_w_physical = if is_ai {
                        (50.0 * scale) as u32   // AI nav strip is 50
                    } else {
                        0
                    };
                    
                    let total_sidebar_w = sidebar_w_physical + nav_w_physical;
                    let content_w_physical = window_size.width - total_sidebar_w;

                    let toolbar_h_physical = titlebar_h_physical;

                    let content_y_physical = toolbar_h_physical;
                    let content_h_physical = window_size.height.saturating_sub(content_y_physical as u32);

                    let _ = ui_view.set_bounds(Rect {
                        position: Position::Physical(PhysicalPosition::new(0, 0)),
                        size: Size::Physical(PhysicalSize::new(
                            window_size.width,
                            toolbar_h_physical as u32,
                        )),
                    });

                    // Ensure UI is on top during resize - added small delay via event loop
                    let proxy_clone = proxy.clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(std::time::Duration::from_millis(100));
                        let _ = proxy_clone.send_event(BrowserMessage::WindowAction("focus_ui".to_string()));
                    });

                    let _ = sidebar_view.set_bounds(Rect {
                        position: Position::Physical(PhysicalPosition::new(
                            content_w_physical as i32,
                            content_y_physical,
                        )),
                        size: Size::Physical(PhysicalSize::new(
                            sidebar_w_physical,
                            content_h_physical,
                        )),
                    });

                    let _ = downloads_view.set_bounds(Rect {
                        position: Position::Physical(PhysicalPosition::new(
                            content_w_physical as i32,
                            content_y_physical,
                        )),
                        size: Size::Physical(PhysicalSize::new(
                            sidebar_w_physical,
                            content_h_physical,
                        )),
                    });

                    let _ = ai_sidebar_view.set_bounds(Rect {
                        position: Position::Physical(PhysicalPosition::new(
                            content_w_physical as i32,
                            content_y_physical,
                        )),
                        size: Size::Physical(PhysicalSize::new(
                            sidebar_w_physical,
                            content_h_physical,
                        )),
                    });

                    let _ = ai_nav_view.set_bounds(Rect {
                        position: Position::Physical(PhysicalPosition::new(
                            (content_w_physical + sidebar_w_physical) as i32,
                            content_y_physical,
                        )),
                        size: Size::Physical(PhysicalSize::new(
                            nav_w_physical,
                            content_h_physical,
                        )),
                    });

                    let tabs_lock = tabs.lock().unwrap();
                    let _ = proxy.send_event(BrowserMessage::UICommand(
                        0,
                        format!("resize:{}", content_w_physical),
                    ));

                    let is_split = split_mode.load(Ordering::Relaxed);
                    let mut primary_w = content_w_physical;
                    let mut secondary_w = 0;
                    if is_split {
                        let ratio_pct = split_ratio.load(Ordering::Relaxed) as f32 / 100.0;
                        primary_w = (content_w_physical as f32 * ratio_pct) as u32;
                        secondary_w = content_w_physical.saturating_sub(primary_w);
                    }

                    if let Some(active_id) = *active_tab_id.lock().unwrap() {
                        if let Some(view) = tabs_lock.get(&active_id) {
                            let _ = view.set_bounds(Rect {
                                position: Position::Physical(PhysicalPosition::new(0, content_y_physical)),
                                size: Size::Physical(PhysicalSize::new(
                                    primary_w,
                                    content_h_physical,
                                )),
                            });
                            let _ = view.set_visible(true);
                        }
                    }

                    if is_split {
                        if let Some(split_id) = *split_tab_id.lock().unwrap() {
                            if let Some(view) = tabs_lock.get(&split_id) {
                                let _ = view.set_bounds(Rect {
                                    position: Position::Physical(PhysicalPosition::new(primary_w as i32, titlebar_h_physical)),
                                    size: Size::Physical(PhysicalSize::new(
                                        secondary_w,
                                        window_size.height.saturating_sub(titlebar_h_physical as u32),
                                    )),
                                });
                                let _ = view.set_visible(true);
                            }
                        }
                    }

                    // Sync UI Sidebar Button Highlights
                    let s_open = sidebar_open.load(Ordering::Relaxed);
                    let d_open = downloads_open.load(Ordering::Relaxed);
                    let a_open = ai_sidebar_open.load(Ordering::Relaxed);
                    let mut split_id_val: i32 = -1;
                    if let Some(s_id) = *split_tab_id.lock().unwrap() {
                        split_id_val = s_id as i32;
                    }
                    let script = format!(
                        "window.postMessage({{type:'sidebarStatus', media:{}, downloads:{}, ai:{}, split:{}, splitId:{}}}, '*');",
                        s_open, d_open, a_open, is_split, split_id_val
                    );
                    let _ = ui_view.evaluate_script(&script);
                }
            }

            Event::UserEvent(BrowserMessage::TabCommand(tab_id, cmd)) => {
                let tabs_lock = tabs.lock().unwrap();
                if let Some(view) = tabs_lock.get(&tab_id) {
                    if cmd.starts_with("search:") {
                        let parts: Vec<&str> = cmd.splitn(3, ':').collect();
                        if parts.len() == 3 {
                            let engine = parts[1];
                            let query = parts[2];
                            let url = match engine {
                                "duck" => format!("https://duckduckgo.com/?q={}", query),
                                "google" => format!("https://www.google.com/search?q={}", query),
                                "brave" => format!("https://search.brave.com/search?q={}", query),
                                "startpage" => {
                                    format!("https://www.startpage.com/do/search?query={}", query)
                                }
                                _ => format!("https://duckduckgo.com/?q={}", query),
                            };
                            // Instant title update
                            let _ = proxy.send_event(BrowserMessage::TabUpdate(tab_id, format!("🔍 {}", query), url.clone()));
                            let _ = view.load_url(&url);
                        }
                    } else if cmd.starts_with("navigate:") {
                        let url = &cmd[9..];
                        let _ = view.load_url(url);
                    } else if cmd.starts_with("close_tab:") {
                        // Tab closing logic handled in UICommand usually?
                        // "close_tab:" is sent by sidebar.
                        // Wait, "close_tab" message comes from UI usually.
                        // But if it comes from Tab via IPC?
                        // The initial tab logic:
                        // if cmd.starts_with("search:") -> TabCommand
                        // else -> UICommand
                        // So checking close_tab here is probably dead code?
                        // Whatever, leave it safe.
                    }
                }
            }

            Event::UserEvent(BrowserMessage::AdBlockToggle) => {
                let current = ad_block_enabled.load(Ordering::Relaxed);
                let new_state = !current;
                ad_block_enabled.store(new_state, Ordering::Relaxed);
                
                // 1. Notify UI
                let _ = proxy.send_event(BrowserMessage::UICommand(0, format!("adblock:update:{}", new_state)));
                
                // 2. Notify All Tabs
                let tabs_lock = tabs.lock().unwrap();
                for (_, view) in tabs_lock.iter() {
                    let script = format!("window.enableAdBlock({})", new_state);
                     let _ = view.evaluate_script(&script);
                }
            }

            Event::UserEvent(BrowserMessage::AdBlockStatus(tab_id)) => {
                let current = ad_block_enabled.load(Ordering::Relaxed);
                let tabs_lock = tabs.lock().unwrap();
                if let Some(view) = tabs_lock.get(&tab_id) {
                     let script = format!("window.enableAdBlock({})", current);
                     let _ = view.evaluate_script(&script);
                }
            }

            Event::UserEvent(BrowserMessage::UICommand(_tab_id, cmd)) => {
                let window_size = window.inner_size();
                let scale = window.scale_factor();
                let titlebar_h_physical = (TOOLBAR_HEIGHT_LOGICAL * scale) as i32;

                if cmd.starts_with("new_tab:") {
                    let mut tabs_lock = tabs.lock().unwrap();
                    if tabs_lock.len() >= MAX_TABS {
                        println!("Max tabs reached");
                    } else {
                    let new_id = cmd[8..].parse::<u32>().unwrap_or(0);
                    let is_sidebar = sidebar_open.load(Ordering::Relaxed)
                        || downloads_open.load(Ordering::Relaxed);
                    let sidebar_w = if is_sidebar {
                        (320.0 * scale) as u32
                    } else {
                        0
                    };
                    let content_w = window_size.width - sidebar_w;
                    
                    let is_split = split_mode.load(Ordering::Relaxed);
                    let mut start_x = 0;
                    let mut render_w = content_w;
                    
                    if is_split {
                        let ratio_pct = split_ratio.load(Ordering::Relaxed) as f32 / 100.0;
                        let primary_w = (content_w as f32 * ratio_pct) as u32;
                        start_x = primary_w as i32;
                        render_w = content_w.saturating_sub(primary_w); 
                    }

                    let proxy_clone = proxy.clone();

                    let content_y_physical = titlebar_h_physical;
                    let content_h_physical = window_size.height.saturating_sub(content_y_physical as u32);

                    let new_view = WebViewBuilder::with_web_context(&mut main_context)
                        .with_html(home_html.clone())
                        .with_bounds(Rect {
                            position: Position::Physical(PhysicalPosition::new(start_x, content_y_physical)),
                            size: Size::Physical(PhysicalSize::new(
                                render_w,
                                content_h_physical,
                            )),
                        })
                        .with_visible(true)
                        .with_initialization_script(LOCKDOWN_SCRIPT)
                        .with_initialization_script(MEDIA_SNIFFER_SCRIPT)
                        .with_initialization_script(ADBLOCK_SCRIPT)
                        .with_initialization_script(CONTEXT_MENU_SCRIPT)
                        .with_on_page_load_handler({
                            let proxy = proxy_clone.clone();
                            move |event, url| {
                                match event {
                                    PageLoadEvent::Started => {
                                        let _ = proxy.send_event(BrowserMessage::LoadingStatus(new_id, true));
                                    }
                                    PageLoadEvent::Finished => {
                                        let _ = proxy.send_event(BrowserMessage::LoadingStatus(new_id, false));
                                        let _ = proxy.send_event(BrowserMessage::TabUpdate(new_id, String::new(), url));
                                    }
                                }
                            }
                        })
                        .with_navigation_handler(|uri| !is_scam_url(&uri))
                        .with_new_window_req_handler(|_| false)
                         .with_navigation_handler(|uri| !is_scam_url(&uri))
                        .with_new_window_req_handler(|_| false)
                        .with_drag_drop_handler(|_| false)
                        .with_ipc_handler(move |req: wry::http::Request<String>| {
                            let cmd = req.body().to_string();
                            if cmd.starts_with("search:") {
                                let _ =
                                    proxy_clone.send_event(BrowserMessage::TabCommand(new_id, cmd));
                            } else if cmd.starts_with("vault:") {
                                let _ = proxy_clone
                                    .send_event(BrowserMessage::VaultCommand(new_id, cmd));
                            } else if cmd.starts_with("get_title:") {
                                let title = &cmd[10..];
                                let _ = proxy_clone.send_event(BrowserMessage::TabUpdate(new_id, title.to_string(), String::new()));
                            } else if cmd.starts_with("media_scan_results:") {
                                let json = &cmd[19..];
                                if let Ok(items) = serde_json::from_str::<Vec<serde_json::Value>>(json) {
                                    let _ = proxy_clone.send_event(BrowserMessage::MediaScanResults(String::new(), items));
                                }
                            } else if cmd.starts_with("media_blob:") {
                                let json = &cmd[11..];
                                if let Ok(val) = serde_json::from_str::<serde_json::Value>(json) {
                                     let id = val.get("id").and_then(|v| v.as_str()).unwrap_or_default().to_string();
                                     let data = val.get("data").and_then(|v| v.as_str()).unwrap_or_default().to_string();
                                     let mime = val.get("mime").and_then(|v| v.as_str()).unwrap_or("image/jpeg").to_string();
                                     let _ = proxy_clone.send_event(BrowserMessage::BrowserFetchResult(id, data, mime));
                                }
                            } else if cmd.starts_with("media_blob_error:") {
                                let dl_id = cmd[16..].to_string();
                                let _ = proxy_clone.send_event(BrowserMessage::DownloadUpdate(
                                    format!(r#"{{"id":"{}","status":"Error"}}"#, dl_id),
                                ));
                            } else if cmd == "adblock:toggle" {
                                let _ = proxy_clone.send_event(BrowserMessage::AdBlockToggle);
                            } else if cmd == "adblock:status" {
                                let _ = proxy_clone.send_event(BrowserMessage::AdBlockStatus(new_id));
                            } else if cmd.starts_with("ctx_action:new_tab:") {
                                let url = cmd[19..].to_string();
                                let _ = proxy_clone.send_event(BrowserMessage::UICommand(new_id, format!("new_tab:{}", url)));
                            } else if cmd == "ctx_action:inspect" {
                                let _ = proxy_clone.send_event(BrowserMessage::UICommand(new_id, "ctx_action:inspect".to_string()));
                            } else if cmd == "ai:toggle_open" {
                                let _ = proxy_clone.send_event(BrowserMessage::AISidebarOpen);
                            } else if cmd.starts_with("download_media:") {
                                // Delegate contextual downloads to UICommand where perform_download env exists
                                let _ = proxy_clone.send_event(BrowserMessage::UICommand(new_id, cmd));
                            } else if cmd.starts_with("ai:send_final:") {
                                let payload = cmd[14..].to_string();
                                let parts: Vec<&str> = payload.splitn(2, "|||").collect();
                                let svc = parts.get(0).unwrap_or(&"").to_string();
                                let prompt = parts.get(1).unwrap_or(&"").to_string();
                                let _ = proxy_clone.send_event(BrowserMessage::AISidebarSendFinal(svc, prompt));
                            } else if cmd.starts_with("ai:send_page:") {
                                let payload = cmd[13..].to_string();
                                let parts: Vec<&str> = payload.splitn(2, "|||").collect();
                                let title = parts.get(0).unwrap_or(&"").to_string();
                                let text = parts.get(1).unwrap_or(&"").to_string();
                                let _ = proxy_clone.send_event(BrowserMessage::AISidebarSendPage(title, text));
                            } else {
                                let _ =
                                    proxy_clone.send_event(BrowserMessage::UICommand(new_id, cmd));
                            }
                        })
                        .build(&window);

                    if let Ok(view) = new_view {
                        // Hide current active tab
                        if let Some(curr_id) = *active_tab_id.lock().unwrap() {
                            if let Some(curr_view) = tabs_lock.get(&curr_id) {
                                let _ = curr_view.set_visible(false);
                            }
                        }

                        tabs_lock.insert(new_id, view);
                        *active_tab_id.lock().unwrap() = Some(new_id);
                        
                        // Ensure UI is on top and layout is correct - added delay and resize trigger
                        let proxy_clone_inner = proxy.clone();
                        std::thread::spawn(move || {
                            std::thread::sleep(std::time::Duration::from_millis(100));
                            let _ = proxy_clone_inner.send_event(BrowserMessage::WindowAction("resize_internal".to_string()));
                            std::thread::sleep(std::time::Duration::from_millis(50));
                            let _ = proxy_clone_inner.send_event(BrowserMessage::WindowAction("focus_ui".to_string()));
                        });

                        // Update title in UI
                        let _ = ui_view.evaluate_script(&format!(
                            "window.postMessage({{type:'tabUpdate', tabId:{}, title:'🔍 Secure Search', url:''}}, '*')",
                            new_id
                        ));
                    }
                    }
                }
                
                if cmd.starts_with("split:invoke_context:") {
                    let tabs_json = &cmd[21..];
                    let current = split_mode.load(Ordering::Relaxed);
                    if current {
                        // Toggle off if already split
                        let _ = proxy.send_event(BrowserMessage::UICommand(0, "split:off".to_string()));
                    } else {
                        if let Some(active_id) = *active_tab_id.lock().unwrap() {
                            if let Some(view) = tabs.lock().unwrap().get(&active_id) {
                                let script = format!("window.showSplitContextMenu('{}');", tabs_json.replace("'", "\\'"));
                                let _ = view.evaluate_script(&script);
                            }
                        }
                    }
                } else if cmd == "split:invoke_context_from_native" {
                    let _ = ui_view.evaluate_script(
                        "window.postMessage({type: 'request_split_context'}, '*');"
                    );
                } else if cmd == "split:toggle" {
                    split_mode.store(true, Ordering::Relaxed);
                    let _ = proxy.send_event(BrowserMessage::WindowAction("resize_internal".to_string()));
                    
                    if let Some(active_id) = *active_tab_id.lock().unwrap() {
                        if let Some(view) = tabs.lock().unwrap().get(&active_id) {
                            let _ = view.evaluate_script("if(window.enableSplitDragger) window.enableSplitDragger();");
                        }
                    }
                } else if cmd.starts_with("split:toggle_with:") {
                    let target_id = cmd[18..].parse::<u32>().unwrap_or(0);
                    split_mode.store(true, Ordering::Relaxed);
                    *split_tab_id.lock().unwrap() = Some(target_id);
                    let _ = proxy.send_event(BrowserMessage::WindowAction("resize_internal".to_string()));
                    
                    if let Some(active_id) = *active_tab_id.lock().unwrap() {
                        if let Some(view) = tabs.lock().unwrap().get(&active_id) {
                            let _ = view.evaluate_script("if(window.enableSplitDragger) window.enableSplitDragger();");
                        }
                    }
                } else if cmd == "split:off" {
                    split_mode.store(false, Ordering::Relaxed);
                    if let Some(active_id) = *active_tab_id.lock().unwrap() {
                        if let Some(view) = tabs.lock().unwrap().get(&active_id) {
                            let _ = view.evaluate_script("if(window.disableSplitDragger) window.disableSplitDragger();");
                        }
                    }
                    if let Some(s_id) = *split_tab_id.lock().unwrap() {
                        if let Some(view) = tabs.lock().unwrap().get(&s_id) {
                            let _ = view.set_visible(false);
                        }
                    }
                    *split_tab_id.lock().unwrap() = None;
                    let _ = proxy.send_event(BrowserMessage::WindowAction("resize_internal".to_string()));
                } else if cmd.starts_with("split:ratio:") {
                    let val = cmd[12..].parse::<u32>().unwrap_or(50);
                    split_ratio.store(val, Ordering::Relaxed);
                    let _ = proxy.send_event(BrowserMessage::WindowAction("resize_internal".to_string()));
                } else if cmd.starts_with("switch_tab:") {
                    let id = cmd[11..].parse::<u32>().unwrap_or(0);

                    let is_split = split_mode.load(Ordering::Relaxed);
                    let split_id_opt = *split_tab_id.lock().unwrap();
                    let curr_active_opt = *active_tab_id.lock().unwrap();

                    // Prevent assigning the split pane to the pane we are switching TO.
                    if is_split && Some(id) == split_id_opt {
                        if let Some(active) = curr_active_opt {
                             *split_tab_id.lock().unwrap() = Some(active);
                        }
                    }

                    // Hide the currently active tab if it's NOT the pinned split pane
                    let updated_split_id = *split_tab_id.lock().unwrap();
                    if let Some(curr) = curr_active_opt {
                        let is_new_split = is_split && Some(curr) == updated_split_id;
                        if !is_new_split {
                            let tabs_lock = tabs.lock().unwrap();
                            if let Some(v) = tabs_lock.get(&curr) {
                                let _ = v.set_visible(false);
                                let _ = v.evaluate_script("if(window.disableSplitDragger) window.disableSplitDragger();");
                            }
                        }
                    }

                    // Set the newly requested tab as active
                    *active_tab_id.lock().unwrap() = Some(id);

                    // Show new
                    {
                        let tabs_lock = tabs.lock().unwrap();
                        if let Some(v) = tabs_lock.get(&id) {
                            let _ = v.set_visible(true);
                            if is_split && Some(id) != updated_split_id {
                                let _ = v.evaluate_script("if(window.enableSplitDragger) window.enableSplitDragger();");
                            }
                            
                            // Update resize via event
                            let _ = proxy.send_event(BrowserMessage::WindowAction("resize_internal".to_string()));

                            // Update URL bar only (don't overwrite tab title)
                            let current_url = v.url().map(|u| u.to_string()).unwrap_or_default();
                            let _ = ui_view.evaluate_script(&format!(
                                "window.postMessage({{type:'tabUpdate', tabId:{}, title:'', url:'{}'}}, '*')",
                                id, current_url.replace("'", "\\'")
                            ));
                        }
                    }
                } else if cmd == "ctx_action:inspect" {
                    if let Some(curr_id) = *active_tab_id.lock().unwrap() {
                        if let Some(view) = tabs.lock().unwrap().get(&curr_id) {
                            view.open_devtools();
                        }
                    }
                } else if cmd.starts_with("close_tab:") {
                    let id = cmd[10..].parse::<u32>().unwrap_or(0);
                    tabs.lock().unwrap().remove(&id);
                    if Some(id) == *split_tab_id.lock().unwrap() {
                        split_mode.store(false, Ordering::Relaxed);
                        *split_tab_id.lock().unwrap() = None;
                        let _ = proxy.send_event(BrowserMessage::WindowAction("resize_internal".to_string()));
                    }
                } else if cmd.starts_with("download:cancel:") {
                    let id = &cmd[16..];
                    download_progress.lock().unwrap().remove(id);
                    let _ = proxy.send_event(BrowserMessage::DownloadUpdate(
                        format!(r#"{{"id":"{}","status":"Canceled","percent":0}}"#, id)
                    ));
                } else if cmd.starts_with("download:open_folder") {
                    let mut path = env::current_exe().unwrap_or_default().parent().unwrap().to_path_buf();
                    path.push("downloads");
                    let _ = fs::create_dir_all(&path);
                    #[cfg(target_os = "windows")]
                    let _ = std::process::Command::new("explorer").arg(&path).spawn();
                    #[cfg(not(target_os = "windows"))]
                    let _ = std::process::Command::new("xdg-open").arg(&path).spawn();
                } else if cmd == "download:clear_all" {
                    download_progress.lock().unwrap().clear();
                    let _ = ui_view.evaluate_script("window.postMessage({type:'totalProgress', percent:0}, '*')");
                } else if cmd.starts_with("download_media:") {
                    let url = cmd[15..].to_string();
                    if !url.is_empty() {
                        let proxy = proxy.clone();
                        let active_downloads = active_downloads.clone();
                        let cancel_flag = Arc::new(AtomicBool::new(false));
                        let pause_flag = Arc::new(AtomicBool::new(false));
                        let id = format!("ctxdl_{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos());
                        let name = url.split('/').last().unwrap_or("media").split('?').next().unwrap_or("media").to_string();
                        
                        active_downloads.lock().unwrap().insert(id.clone(), (cancel_flag.clone(), pause_flag.clone()));
                        let page_url = url.clone();
                        rt.spawn(async move {
                            perform_download(id, url, name, page_url, proxy, cancel_flag, pause_flag).await;
                        });
                    }
                } else if cmd.starts_with("navigate:") {
                    if let Some(curr) = *active_tab_id.lock().unwrap() {
                        if let Some(v) = tabs.lock().unwrap().get(&curr) {
                            let input = cmd[9..].trim();
                            
                            let url = if input.starts_with("http://") || input.starts_with("https://") || input.starts_with("about:") || input.starts_with("data:") {
                                input.to_string()
                            } else if input.contains('.') && !input.contains(' ') {
                                format!("https://{}", input)
                            } else {
                                format!("https://duckduckgo.com/?q={}", input.replace(' ', "+"))
                            };
                            
                            // Instant title update
                            let title = if url.starts_with("http") { "🌏 Loading..." } else { "🔍 Searching..." };
                            let _ = proxy.send_event(BrowserMessage::TabUpdate(curr, title.to_string(), url.clone()));
                            let _ = v.load_url(&url);
                        }
                    }
                } else if cmd.starts_with("back") {
                    if let Some(curr) = *active_tab_id.lock().unwrap() {
                        if let Some(v) = tabs.lock().unwrap().get(&curr) {
                            let _ = v.evaluate_script("window.history.back()");
                        }
                    }
                } else if cmd.starts_with("forward") {
                    if let Some(curr) = *active_tab_id.lock().unwrap() {
                        if let Some(v) = tabs.lock().unwrap().get(&curr) {
                            let _ = v.evaluate_script("window.history.forward()");
                        }
                    }
                } else if cmd.starts_with("refresh") {
                    if let Some(curr) = *active_tab_id.lock().unwrap() {
                        if let Some(v) = tabs.lock().unwrap().get(&curr) {
                            let _ = v.evaluate_script("location.reload()");
                        }
                    }
                } else if cmd.starts_with("home") {
                    if let Some(curr) = *active_tab_id.lock().unwrap() {
                        if let Some(v) = tabs.lock().unwrap().get(&curr) {
                            let _ = v.load_url("data:text/html;charset=utf-8,"); // clear
                            let _ = v.load_html(&home_html);
                            
                            // Clear address bar in UI
                            let _ = ui_view.evaluate_script(&format!(
                                "window.postMessage({{type:'tabUpdate', tabId:{}, url:''}}, '*')",
                                curr
                            ));
                        }
                    }
                } else if cmd.starts_with("scroll_page:") {
                    if let Some(curr) = *active_tab_id.lock().unwrap() {
                        if let Some(v) = tabs.lock().unwrap().get(&curr) {
                            let direction = &cmd[12..];
                            let amount = if direction == "up" {
                                "-window.innerHeight/2"
                            } else {
                                "window.innerHeight/2"
                            };
                            let _ = v.evaluate_script(&format!(
                                "window.scrollBy({{ top: {}, behavior: 'smooth' }})",
                                amount
                            ));
                        }
                    }
                } else if cmd == "media:close" {
                    let _ = proxy.send_event(BrowserMessage::SidebarToggle);
                } else if cmd == "downloads:close" {
                    let _ = proxy.send_event(BrowserMessage::DownloadsToggle);
                } else if cmd.starts_with("download:open_folder:") {
                     let _ = std::process::Command::new("explorer")
                        .arg(env::current_exe().unwrap_or_default().parent().unwrap().join("downloads"))
                        .spawn();
                } else if cmd == "download:clear_all" {
                    download_progress.lock().unwrap().clear();
                    let _ = ui_view.evaluate_script("window.postMessage({type:'totalProgress', percent:0}, '*')");
                } else if cmd.starts_with("download:cancel:") {
                    let id = &cmd[16..];
                    if let Some(flags) = active_downloads.lock().unwrap().get(id) {
                        flags.0.store(true, Ordering::Relaxed);
                    }
                } else if cmd.starts_with("download:toggle:") {
                    let id = &cmd[16..];
                    if let Some(flags) = active_downloads.lock().unwrap().get(id) {
                        let current = flags.1.load(Ordering::Relaxed);
                        flags.1.store(!current, Ordering::Relaxed);
                    }
                } else if cmd.starts_with("media:download_items:") {
                    // JSON: { items: [...], pageUrl: ... }
                    let json = &cmd[21..];
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(json) {
                        if let Some(items) = val.get("items").and_then(|i| i.as_array()) {
                             let page_url = val.get("pageUrl").and_then(|s| s.as_str()).unwrap_or("").to_string();
                             
                             for item in items {
                                 let url = item.get("url").and_then(|s| s.as_str()).unwrap_or("").to_string();
                                 let name = item.get("name").and_then(|s| s.as_str()).unwrap_or("").to_string();
                                 
                                 if !url.is_empty() {
                                     let proxy = proxy.clone();
                                     let active_downloads = active_downloads.clone();
                                     let page_url = page_url.clone();
                                     let cancel_flag = Arc::new(AtomicBool::new(false));
                                     let pause_flag = Arc::new(AtomicBool::new(false));
                                     let id = format!("dl_{}", SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos());
                                     
                                     active_downloads.lock().unwrap().insert(id.clone(), (cancel_flag.clone(), pause_flag.clone()));
                                     
                                     rt.spawn(async move {
                                         perform_download(id, url, name, page_url, proxy, cancel_flag, pause_flag).await;
                                     });
                                 }
                             }
                        }
                    }
                } else if cmd == "window:drag" {
                    let _ = window.drag_window();
                } else if cmd == "window:minimize" {
                    window.set_minimized(true);
                } else if cmd == "window:maximize" {
                    if window.is_maximized() {
                        window.set_maximized(false);
                    } else {
                        window.set_maximized(true);
                    }
                } else if cmd == "window:close" {
                    *control_flow = ControlFlow::Exit;
                } else if cmd == "media:scan_current" {
                     if let Some(curr) = *active_tab_id.lock().unwrap() {
                        if let Some(v) = tabs.lock().unwrap().get(&curr) {
                            let _ = v.evaluate_script("window.postMessage('scanMedia', '*')");
                        }
                    }
                }
            }

            Event::WindowEvent {
                event: WindowEvent::Resized(_),
                ..
            } => {
                let _ =
                    proxy.send_event(BrowserMessage::WindowAction("resize_internal".to_string()));
            }

            Event::UserEvent(BrowserMessage::VaultCommand(tab_id, cmd)) => {
                let parts: Vec<&str> = cmd.split(':').collect();
                if parts.len() >= 2 {
                    let action = parts[1];

                    if action == "open" {
                         if let Some(view) = tabs.lock().unwrap().get(&tab_id) {
                             let _ = view.load_html(VAULT_HTML);
                         }
                    } else if action == "check" {
                         let exists = private_vault::vault_exists();
                         let _ = ui_view.evaluate_script(&format!(
                            "window.postMessage({{type:'vault_status', exists:{}}}, '*')", exists
                         ));
                    } else if action == "init" && parts.len() >= 3 {
                        let passkey = parts[2];
                        let res = private_vault::init_vault(passkey);
                        if res.is_ok() {
                             let _ = ui_view.evaluate_script("window.postMessage({type:'vault_init_success'}, '*')");
                        } else {
                             let err = res.err().unwrap_or_default();
                             let _ = ui_view.evaluate_script(&format!(
                                "window.postMessage({{type:'vault_error', message:'{}'}}, '*')",
                                err.replace("'", "\\'")
                             ));
                        }
                    } else if action == "unlock" && parts.len() >= 3 {
                        let passkey = parts[2];
                        let res = private_vault::verify_passkey(passkey);
                        match res {
                            Ok(true) => {
                                let _ = ui_view.evaluate_script("window.postMessage({type:'vault_unlock_success'}, '*')");
                            }
                            _ => {
                                let _ = ui_view.evaluate_script("window.postMessage({type:'vault_error', message:'Invalid Passkey'}, '*')");
                            }
                        }
                    } else if action == "list" && parts.len() >= 3 {
                        let passkey = parts[2];
                        let res = private_vault::list_files_json(passkey);
                        match res {
                            Ok(json) => {
                                let _ = ui_view.evaluate_script(&format!(
                                    "window.postMessage({{type:'vault_files', files:{}}}, '*')",
                                    json
                                ));
                            }
                            Err(e) => {
                                let _ = ui_view.evaluate_script(&format!(
                                    "window.postMessage({{type:'vault_error', message:'{}'}}, '*')",
                                    e.replace("'", "\\'")
                                ));
                            }
                        }
                    } else if action == "upload" && parts.len() >= 3 {
                        let passkey = parts[2].to_string();
                        let proxy = proxy.clone();
                        std::thread::spawn(move || {
                            if let Some(path) = rfd::FileDialog::new().pick_file() {
                                let path_str = path.to_string_lossy().to_string();
                                let _ = private_vault::add_file(&path_str, &passkey);
                                let _ = proxy.send_event(BrowserMessage::VaultCommand(tab_id, format!("vault:list:{}", passkey)));
                            }
                        });
                    } else if action == "upload_folder" && parts.len() >= 3 {
                        let passkey = parts[2].to_string();
                        let proxy = proxy.clone();
                        let cancel_flag = Arc::new(AtomicBool::new(false));
                        _active_uploads.lock().unwrap().insert(tab_id, cancel_flag.clone());
                        
                        std::thread::spawn(move || {
                            if let Some(path) = rfd::FileDialog::new().pick_folder() {
                                let mut files = Vec::new();
                                fn collect_files(dir: &std::path::Path, list: &mut Vec<std::path::PathBuf>) {
                                    if let Ok(entries) = std::fs::read_dir(dir) {
                                        for entry in entries.flatten() {
                                            let p = entry.path();
                                            if p.is_dir() { collect_files(&p, list); }
                                            else { list.push(p); }
                                        }
                                    }
                                }
                                collect_files(&path, &mut files);
                                
                                let total = files.len();
                                for (i, f) in files.iter().enumerate() {
                                    if cancel_flag.load(Ordering::Relaxed) {
                                        let _ = proxy.send_event(BrowserMessage::VaultUploadError(tab_id, "Upload Cancelled".to_string()));
                                        return;
                                    }
                                    let rel_path = f.strip_prefix(&path).unwrap_or(f);
                                    let folder_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("Folder");
                                    let mut rel_str = rel_path.parent().and_then(|p| p.to_str()).unwrap_or("").to_string();
                                    if rel_str.is_empty() { rel_str = folder_name.to_string(); }
                                    else { rel_str = format!("{}/{}", folder_name, rel_str); }
                                    
                                    let _ = private_vault::add_file_with_path(&f.to_string_lossy(), &passkey, &rel_str);
                                    let _ = proxy.send_event(BrowserMessage::VaultUploadProgress(tab_id, i+1, total, f.file_name().and_then(|n| n.to_str()).unwrap_or("file").to_string()));
                                }
                                let _ = proxy.send_event(BrowserMessage::VaultUploadComplete(tab_id, total));
                                let _ = proxy.send_event(BrowserMessage::VaultCommand(tab_id, format!("vault:list:{}", passkey)));
                            }
                        });
                    } else if action == "cancel_upload" {
                         if let Some(flag) = _active_uploads.lock().unwrap().get(&tab_id) {
                             flag.store(true, Ordering::Relaxed);
                         }
                    } else if action == "view" && parts.len() >= 4 {
                        let passkey = parts[2];
                        let id = parts[3];
                        match private_vault::get_file(id, passkey) {
                            Ok((entry, data)) => {
                                let b64 = base64::engine::general_purpose::STANDARD.encode(data);
                                let _ = ui_view.evaluate_script(&format!(
                                    "window.postMessage({{type:'vaultPreview', id:'{}', data:'{}', name:'{}', fileType:'{}'}}, '*')",
                                    id, b64, entry.original_name, entry.file_type
                                ));
                                // Also try to call the specific handler if it's in a tab
                                if let Some(view) = tabs.lock().unwrap().get(&tab_id) {
                                     let _ = view.evaluate_script(&format!(
                                         "handlePreviewData('{}', '{}', '{}')",
                                         entry.file_type, b64, entry.original_name
                                     ));
                                }
                            }
                            Err(e) => {
                                let _ = ui_view.evaluate_script(&format!(
                                    "window.postMessage({{type:'vault_error', message:'{}'}}, '*')",
                                    e.replace("'", "\\'")
                                ));
                            }
                        }
                    } else if action == "download" && parts.len() >= 4 {
                        let passkey = parts[2];
                        let id = parts[3];
                        if let Ok((entry, data)) = private_vault::get_file(id, passkey) {
                             std::thread::spawn(move || {
                                 if let Some(path) = rfd::FileDialog::new()
                                     .set_file_name(&entry.original_name)
                                     .save_file() {
                                     let _ = std::fs::write(path, data);
                                 }
                             });
                        }
                    } else if action == "delete" && parts.len() >= 4 {
                        let passkey = parts[2];
                        let id = parts[3];
                        let _ = private_vault::delete_file(id, passkey);
                        let _ = proxy.send_event(BrowserMessage::VaultCommand(tab_id, format!("vault:list:{}", passkey)));
                    } else if action == "delete_bulk" && parts.len() >= 4 {
                        let passkey = parts[2];
                        let ids_json = parts[3];
                        if let Ok(ids) = serde_json::from_str::<Vec<String>>(ids_json) {
                             let _ = private_vault::delete_files(&ids, passkey);
                             let _ = proxy.send_event(BrowserMessage::VaultCommand(tab_id, format!("vault:list:{}", passkey)));
                        }
                    } else if action == "empty" && parts.len() >= 3 {
                        let passkey = parts[2];
                        let _ = private_vault::empty_vault(passkey);
                        let _ = proxy.send_event(BrowserMessage::VaultCommand(tab_id, format!("vault:list:{}", passkey)));
                    }
                }
            }
            Event::UserEvent(BrowserMessage::VaultUploadProgress(id, current, total, filename)) => {
                if let Some(view) = tabs.lock().unwrap().get(&id) {
                    let _ = view.evaluate_script(&format!(
                        "window.postMessage({{type:'vault_upload_progress', current:{}, total:{}, name:'{}'}}, '*')",
                        current, total, filename.replace("'", "\\'")
                    ));
                }
            }
            Event::UserEvent(BrowserMessage::VaultUploadComplete(id, count)) => {
                if let Some(view) = tabs.lock().unwrap().get(&id) {
                    let _ = view.evaluate_script(&format!(
                        "window.postMessage({{type:'vault_upload_complete', count:{}}}, '*')",
                        count
                    ));
                }
            }
            Event::UserEvent(BrowserMessage::VaultUploadError(id, msg)) => {
                if let Some(view) = tabs.lock().unwrap().get(&id) {
                    let _ = view.evaluate_script(&format!(
                        "window.postMessage({{type:'vault_error', message:'{}'}}, '*')",
                        msg.replace("'", "\\'")
                    ));
                }
            }
            Event::UserEvent(BrowserMessage::TabUpdate(id, title, url)) => {
                 let _ = ui_view.evaluate_script(&format!(
                     "window.postMessage({{type:'tabUpdate', tabId:{}, title:'{}', url:'{}'}}, '*')",
                     id, title.replace("'", "\\'"), url.replace("'", "\\'")
                 ));
            }
            Event::UserEvent(BrowserMessage::LoadingStatus(id, loading)) => {
                 let _ = ui_view.evaluate_script(&format!(
                     "window.postMessage({{type:'loadingStatus', tabId:{}, loading:{}}}, '*')",
                     id, loading
                 ));
            }
            Event::UserEvent(BrowserMessage::MediaScanResults(page_url, items)) => {
                 let json = serde_json::to_string(&items).unwrap_or_default();
                 // Send to sidebar
                 let _ = sidebar_view.evaluate_script(&format!(
                     "window.postMessage({{type:'mediaResults', pageUrl:'{}', media:{}}}, '*')",
                     page_url.replace("'", "\\'"),
                     json
                 ));
            }
            Event::UserEvent(BrowserMessage::DownloadUpdate(json)) => {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&json) {
                    if let (Some(id), Some(status)) = (val.get("id").and_then(|v| v.as_str()), val.get("status").and_then(|v| v.as_str())) {
                        let mut progress_lock = download_progress.lock().unwrap();
                        let s = status.to_lowercase();
                        
                        if s.contains("complete") || s.contains("error") || s.contains("cancel") {
                            progress_lock.remove(id);
                            if s.contains("complete") {
                                let _ = ui_view.evaluate_script("window.postMessage({type:'downloadComplete'}, '*');");
                            }
                        } else {
                            let percent = val.get("percent").and_then(|v| v.as_f64()).unwrap_or(0.0);
                            progress_lock.insert(id.to_string(), percent);
                        }

                        // Calculate total progress
                        let total_items = progress_lock.len();
                        let total_percent = if total_items > 0 {
                            progress_lock.values().sum::<f64>() / total_items as f64
                        } else {
                            0.0
                        };

                        let _ = ui_view.evaluate_script(&format!(
                            "window.postMessage({{type:'totalProgress', percent:{}}}, '*')",
                            total_percent
                        ));
                    }
                }

                let _ = downloads_view.evaluate_script(&format!(
                    "window.postMessage({{type:'downloadUpdate', data:{}}}, '*')",
                    json
                ));
            }
            Event::UserEvent(BrowserMessage::BrowserFetchFallback(id, url, _path)) => {
                // Fallback: Ask active tab to fetch blob
                if let Some(curr) = *active_tab_id.lock().unwrap() {
                    let tabs_lock = tabs.lock().unwrap();
                    if let Some(v) = tabs_lock.get(&curr) {
                         let script = format!(r#"
                            (async () => {{
                                try {{
                                    const res = await fetch('{}');
                                    const blob = await res.blob();
                                    const type = blob.type;
                                    const reader = new FileReader();
                                    reader.onloadend = () => {{
                                        const base64 = reader.result.split(',')[1];
                                        window.ipc.postMessage('media_blob:' + JSON.stringify({{id:'{}', data:base64, mime:type}}));
                                    }};
                                    reader.readAsDataURL(blob);
                                }} catch(e) {{
                                    window.ipc.postMessage('media_blob_error:{}');
                                }}
                            }})();
                         "#, url, id, id);
                         let _ = v.evaluate_script(&script);
                    }
                }
            }
            Event::UserEvent(BrowserMessage::BrowserFetchResult(id, data, mime)) => {
                let proxy_clone = proxy.clone();
                rt.spawn(async move {
                     if let Ok(bytes) = Engine::decode(&BASE64, &data) {
                          let mut path = env::current_exe().unwrap_or_default().parent().unwrap().to_path_buf();
                          path.push("downloads");
                          let _ = fs::create_dir_all(&path);
                          
                          let ext = match mime.as_str() {
                              "image/jpeg" => "jpg",
                              "image/png" => "png",
                              "image/gif" => "gif",
                              "image/webp" => "webp",
                              "image/svg+xml" => "svg",
                              "video/mp4" => "mp4",
                              "video/webm" => "webm",
                              _ => "jpg", // Default to jpg if unknown but still an image blob
                          };
                          
                          let filename = format!("{}.{}", id, ext);
                          let final_path = path.join(&filename);
                          let len = bytes.len();
                          if let Ok(_) = fs::write(&final_path, &bytes) {
                               let _ = proxy_clone.send_event(BrowserMessage::DownloadUpdate(
                                   format!(r#"{{"id":"{}","status":"Completed","percent":100,"current":{},"total":{},"filename":"{}"}}"#, id, len, len, filename)
                               ));
                          }
                     }
                });
            }

            _ => (),
        }
    });
}
// ==================================================================================
// ðŸ“¦ DOWNLOAD MANAGER & MEDIA SNIFFER IMPLEMENTATION
// ==================================================================================

// 📽️  Media Sniffer Script (Deep Scanning + Network Interception)
const MEDIA_SNIFFER_SCRIPT: &str = r#"
(function() {
    // ===== NETWORK INTERCEPTION =====
    // Store intercepted media URLs from fetch/XHR
    const _interceptedMedia = new Set();

    const _MEDIA_RE = /\.(m3u8|mpd|mp4|webm|mkv|avi|mov|ts|flv|f4v|ogv|3gp|mp3|ogg|wav|flac|aac|m4a)(\?|$)/i;
    const _STREAM_RE = /\.(m3u8|mpd)(\?|$)/i;
    const _VIDEO_RE = /\.(mp4|webm|mkv|avi|mov|ts|flv|f4v|ogv|3gp)(\?|$)/i;
    const _AUDIO_RE = /\.(mp3|ogg|wav|flac|aac|m4a)(\?|$)/i;
    const _IMAGE_RE = /\.(jpg|jpeg|png|gif|webp|svg|bmp|ico)(\?|$)/i;

    function _classifyUrl(url) {
        if (_STREAM_RE.test(url)) return 'stream';
        if (_VIDEO_RE.test(url)) return 'video';
        if (_AUDIO_RE.test(url)) return 'audio';
        if (_IMAGE_RE.test(url)) return 'image';
        return null;
    }

    function _extractName(url) {
        try {
            const parts = new URL(url, location.href).pathname.split('/');
            return parts[parts.length - 1].split('?')[0] || 'media';
        } catch(e) { return 'media'; }
    }

    function _captureUrl(rawUrl) {
        try {
            const url = new URL(rawUrl, location.href).href;
            if (_MEDIA_RE.test(url) && !url.startsWith('blob:') && !url.startsWith('data:')) {
                _interceptedMedia.add(url);
            }
        } catch(e) {}
    }

    // Patch fetch()
    const _origFetch = window.fetch;
    window.fetch = function(input, init) {
        try {
            const url = (typeof input === 'string') ? input : (input && input.url ? input.url : '');
            _captureUrl(url);
        } catch(e) {}
        return _origFetch.apply(this, arguments);
    };

    // Patch XMLHttpRequest.open()
    const _origXhrOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function(method, url) {
        try { _captureUrl(url); } catch(e) {}
        return _origXhrOpen.apply(this, arguments);
    };

    // Patch HTMLMediaElement.src setter to catch programmatic player.src = "url"
    try {
        const _origSrcDesc = Object.getOwnPropertyDescriptor(HTMLMediaElement.prototype, 'src');
        if (_origSrcDesc && _origSrcDesc.set) {
            Object.defineProperty(HTMLMediaElement.prototype, 'src', {
                set: function(val) {
                    try { _captureUrl(val); } catch(e) {}
                    _origSrcDesc.set.call(this, val);
                },
                get: _origSrcDesc.get,
                configurable: true,
                enumerable: true
            });
        }
    } catch(e) {}

    // Patch <source> element src too
    try {
        const _origSourceDesc = Object.getOwnPropertyDescriptor(HTMLSourceElement.prototype, 'src');
        if (_origSourceDesc && _origSourceDesc.set) {
            Object.defineProperty(HTMLSourceElement.prototype, 'src', {
                set: function(val) {
                    try { _captureUrl(val); } catch(e) {}
                    _origSourceDesc.set.call(this, val);
                },
                get: _origSourceDesc.get,
                configurable: true,
                enumerable: true
            });
        }
    } catch(e) {}

    // ===== DOM SCANNING (existing logic, enhanced) =====
    function scanMedia() {
        const images = Array.from(document.querySelectorAll('img')).map(img => {
            let src = img.currentSrc || img.src;
            if (img.srcset) {
                const sources = img.srcset.split(',').map(s => {
                    const parts = s.trim().split(/\s+/);
                    return { url: parts[0], w: parts[1] ? parseInt(parts[1]) : 0 };
                }).sort((a,b) => b.w - a.w);
                if (sources.length > 0) src = sources[0].url;
            }
            if (img.getAttribute('data-file-url')) {
                src = img.getAttribute('data-file-url');
            }
            let name = img.getAttribute('alt') || img.getAttribute('title') || img.getAttribute('aria-label');
            if (!name) { name = _extractName(src); }
            return { type: 'image', url: src, name: name };
        });

        const videos = Array.from(document.querySelectorAll('video')).map(v => {
            let src = v.currentSrc || v.src;
            let variants = [];
            
            const sourceElements = Array.from(v.querySelectorAll('source'));
            if (sourceElements.length > 0) {
                sourceElements.forEach(s => {
                    const res = s.getAttribute('res') || s.getAttribute('size') || s.getAttribute('label') || s.getAttribute('data-res');
                    if (s.src) {
                        variants.push({ url: s.src, quality: res || 'Unknown' });
                    }
                });
            }
            if (variants.length === 0 && src) {
                variants.push({ url: src, quality: 'Default' });
            }
            
            if (!src && variants.length > 0) src = variants[0].url;
            
            let name = v.getAttribute('title') || '';
            if (!name) { name = _extractName(src); }
            const type = _classifyUrl(src) || 'video';
            return { type: type, url: src, name: name, variants: variants };
        });

        const audios = Array.from(document.querySelectorAll('audio')).map(a => {
            let src = a.currentSrc || a.src;
            if (!src && a.querySelector('source')) {
                src = a.querySelector('source').src;
            }
            let name = a.getAttribute('title') || '';
            if (!name) { name = _extractName(src); }
            return { type: 'audio', url: src, name: name };
        });
        
        const links = Array.from(document.querySelectorAll('a')).filter(a => {
            return /\.(jpg|jpeg|png|gif|mp4|webm|m3u8|mpd|mp3|ogg|wav)$/i.test(a.href);
        }).map(a => {
            let name = a.innerText || a.getAttribute('title');
            if (!name) { name = _extractName(a.href); }
            const type = _classifyUrl(a.href) || 'video';
            return { type: type, url: a.href, name: name };
        });

        // Merge network-intercepted URLs
        const intercepted = Array.from(_interceptedMedia).map(url => {
            const type = _classifyUrl(url) || 'video';
            return { type: type, url: url, name: _extractName(url) };
        });

        // ===== DEEP EXTRACTORS (TikTok, Instagram, Pinterest) =====
        function _runDeepExtractors() {
            const results = [];
            const host = window.location.hostname;
            const scripts = Array.from(document.querySelectorAll('script'));

            // 1. TikTok
            if (host.includes('tiktok.com')) {
                for (let script of scripts) {
                    const text = script.textContent || '';
                    if (text.includes('SIGI_STATE') || text.includes('__UNIVERSAL_DATA_FOR_REHYDRATION__')) {
                        const playAddrRegex = /"playAddr":"(https?:\/\/[^"]+)"/g;
                        let match;
                        while ((match = playAddrRegex.exec(text)) !== null) {
                            let cleanUrl = match[1].replace(/\\u0026/g, '&').replace(/\\/g, '');
                            results.push({ type: 'video', url: cleanUrl, name: '🌟 TikTok Video (Deep Extract)' });
                        }
                    }
                }
            }

            // 2. Instagram
            if (host.includes('instagram.com')) {
                for (let script of scripts) {
                    const text = script.textContent || '';
                    if (text.includes('video_url')) {
                        const vidRegex = /"video_url":"(https?:\/\/[^"]+)"/g;
                        let match;
                        while ((match = vidRegex.exec(text)) !== null) {
                            let cleanUrl = match[1].replace(/\\u0026/g, '&').replace(/\\/g, '');
                            results.push({ type: 'video', url: cleanUrl, name: '🌟 IG Video (Deep Extract)' });
                        }
                    }
                    if (text.includes('display_url')) {
                        const imgRegex = /"display_url":"(https?:\/\/[^"]+)"/g;
                        let match;
                        while ((match = imgRegex.exec(text)) !== null) {
                            let cleanUrl = match[1].replace(/\\u0026/g, '&').replace(/\\/g, '');
                            // avoid capturing empty or massive data blobs randomly
                            if (cleanUrl.length < 1000) {
                                results.push({ type: 'image', url: cleanUrl, name: '🌟 IG Image (Deep Extract)' });
                            }
                        }
                    }
                }
            }

            // 3. Pinterest
            if (host.includes('pinterest.com')) {
                for (let script of scripts) {
                    const text = script.textContent || '';
                    if (text.includes('"orig":')) {
                        const origRegex = /"orig":\{"url":"(https?:\/\/[^"]+)"/g;
                        let match;
                        while ((match = origRegex.exec(text)) !== null) {
                            let cleanUrl = match[1].replace(/\\u0026/g, '&').replace(/\\/g, '');
                            results.push({ type: 'image', url: cleanUrl, name: '🌟 Pinterest High-Res' });
                        }
                    }
                }
            }

            return results;
        }

        const deepExtracted = _runDeepExtractors();

        const all = [...images, ...videos, ...audios, ...links, ...intercepted, ...deepExtracted];
        const unique = [];
        const seen = new Set();
        
        all.forEach(item => {
            if (item.url && !seen.has(item.url) && !item.url.startsWith('blob:') && !item.url.startsWith('data:')) {
                seen.add(item.url);
                unique.push(item);
            }
        });

        window.ipc.postMessage('media_scan_results:' + JSON.stringify(unique));
    }

    window.addEventListener('message', (e) => {
        if (e.data === 'scanMedia') {
            scanMedia();
        }
    });
})();
"#;

// 🖱️ Context Menu Script (Custom Right-Click Menu)
const CONTEXT_MENU_SCRIPT: &str = r#"
(function() {
    let currentMenu = null;

    // Inject CSS for the context menu
    const style = document.createElement('style');
    style.textContent = `
        #loha-context-menu {
            position: fixed;
            z-index: 2147483647;
            background: rgba(5, 10, 20, 0.85);
            backdrop-filter: blur(16px);
            -webkit-backdrop-filter: blur(16px);
            border: 1px solid rgba(255, 255, 255, 0.1);
            border-radius: 12px;
            box-shadow: 0 8px 32px rgba(0, 0, 0, 0.5);
            padding: 6px;
            min-width: 180px;
            color: #fff;
            font-family: 'Inter', system-ui, sans-serif;
            font-size: 13px;
            user-select: none;
            opacity: 0;
            transform: scale(0.95);
            transform-origin: top left;
            transition: opacity 0.15s cubic-bezier(0.16, 1, 0.3, 1), transform 0.15s cubic-bezier(0.16, 1, 0.3, 1);
        }
        #loha-context-menu.ready {
            opacity: 1;
            transform: scale(1);
        }
        .loha-ctx-item {
            padding: 8px 12px;
            border-radius: 6px;
            cursor: pointer;
            display: flex;
            align-items: center;
            gap: 10px;
            color: #e0e0e0;
            transition: all 0.1s;
        }
        .loha-ctx-item:hover {
            background: rgba(255, 255, 255, 0.1);
            color: #fff;
        }
        .loha-ctx-divider {
            height: 1px;
            background: rgba(255, 255, 255, 0.1);
            margin: 6px 4px;
        }
        .loha-ctx-icon {
            font-size: 14px;
            opacity: 0.7;
        }
        .loha-ctx-label {
            padding: 4px 12px;
            font-size: 10px;
            font-weight: 700;
            color: #00ffa3;
            text-transform: uppercase;
            letter-spacing: 1px;
            opacity: 0.7;
        }
        .loha-ctx-back {
            padding: 6px 12px;
            border-radius: 6px;
            cursor: pointer;
            display: flex;
            align-items: center;
            gap: 8px;
            color: #64748b;
            font-size: 11px;
            transition: all 0.1s;
        }
        .loha-ctx-back:hover { background: rgba(255,255,255,0.05); color: #aaa; }
    `;
    document.head.appendChild(style);

    function removeMenu() {
        if (currentMenu) {
            const menuToRemove = currentMenu;
            currentMenu = null;
            menuToRemove.style.opacity = '0';
            menuToRemove.style.transform = 'scale(0.95)';
            setTimeout(() => { if (menuToRemove.parentNode) menuToRemove.remove(); }, 150);
        }
    }

    document.addEventListener('click', removeMenu);
    document.addEventListener('scroll', removeMenu, { capture: true, passive: true });
    window.addEventListener('resize', removeMenu);

    // Store pending AI prompt for step 2
    let pendingAIPrompt = '';

    document.addEventListener('contextmenu', (e) => {
        e.preventDefault();
        e.stopImmediatePropagation();
        removeMenu();

        let linkUrl = null;
        let imageUrl = null;
        let videoUrl = null;

        // Traverse up to find a link, image, or video
        let target = e.target;
        while (target && target !== document) {
            if (target.tagName === 'A' && target.href) linkUrl = target.href;
            if (target.tagName === 'IMG' && target.src) imageUrl = target.src;
            if (target.tagName === 'VIDEO') {
                videoUrl = target.currentSrc || target.src;
                if (!videoUrl) {
                    const source = target.querySelector('source');
                    if (source) videoUrl = source.src;
                }
            }
            if (target.tagName === 'SOURCE' && target.src) videoUrl = target.src;
            target = target.parentNode;
        }

        const menu = document.createElement('div');
        menu.id = 'loha-context-menu';

        let itemsHtml = '';

        if (linkUrl) {
            itemsHtml += `
                <div class="loha-ctx-item" data-action="new_tab" data-url="${linkUrl}"><span class="loha-ctx-icon">↗</span> Open Link in New Tab</div>
                <div class="loha-ctx-item" data-action="copy" data-text="${linkUrl}"><span class="loha-ctx-icon">📋</span> Copy Link Address</div>
                <div class="loha-ctx-divider"></div>
            `;
        }

        if (imageUrl) {
            itemsHtml += `
                <div class="loha-ctx-item" data-action="new_tab" data-url="${imageUrl}"><span class="loha-ctx-icon">🖼️</span> Open Image in New Tab</div>
                <div class="loha-ctx-item" data-action="copy" data-text="${imageUrl}"><span class="loha-ctx-icon">📋</span> Copy Image Link</div>
                <div class="loha-ctx-item" data-action="download_media" data-url="${imageUrl}"><span class="loha-ctx-icon">⬇️</span> Download Image</div>
                <div class="loha-ctx-divider"></div>
            `;
        }

        if (videoUrl) {
            itemsHtml += `
                <div class="loha-ctx-item" data-action="new_tab" data-url="${videoUrl}"><span class="loha-ctx-icon">🎬</span> Open Video in New Tab</div>
                <div class="loha-ctx-item" data-action="copy" data-text="${videoUrl}"><span class="loha-ctx-icon">📋</span> Copy Video Link</div>
                <div class="loha-ctx-item" data-action="download_media" data-url="${videoUrl}"><span class="loha-ctx-icon">⬇️</span> Download Video</div>
                <div class="loha-ctx-divider"></div>
            `;
        }

        if (!linkUrl && !imageUrl && !videoUrl) {
            itemsHtml += `
                <div class="loha-ctx-item" data-action="back"><span class="loha-ctx-icon">←</span> Back</div>
                <div class="loha-ctx-item" data-action="forward"><span class="loha-ctx-icon">→</span> Forward</div>
                <div class="loha-ctx-item" data-action="reload"><span class="loha-ctx-icon">↻</span> Reload</div>
                <div class="loha-ctx-divider"></div>
            `;
        }


        itemsHtml += `
            <div class="loha-ctx-item" data-action="copy_page_url"><span class="loha-ctx-icon">🔗</span> Copy Page URL</div>
            <div class="loha-ctx-item" data-action="inspect"><span class="loha-ctx-icon">🛠️</span> Inspect Element</div>
            <div class="loha-ctx-divider"></div>
            <div class="loha-ctx-item" data-action="split_view"><span class="loha-ctx-icon">🪟</span> Split View</div>
            <div class="loha-ctx-divider"></div>
            <div class="loha-ctx-label">🤖 AI Actions</div>
            <div class="loha-ctx-item" data-action="ai_action" data-prompt="Summarize"><span class="loha-ctx-icon">📋</span> Summarize page</div>
            <div class="loha-ctx-item" data-action="ai_action" data-prompt="Explain"><span class="loha-ctx-icon">💡</span> Explain page</div>
            <div class="loha-ctx-item" data-action="ai_action" data-prompt="Find the key points in"><span class="loha-ctx-icon">🔑</span> Key points</div>
            <div class="loha-ctx-item" data-action="ai_action" data-prompt="Translate to English"><span class="loha-ctx-icon">🌐</span> Translate page</div>
            <div class="loha-ctx-item" data-action="ai_action" data-prompt="Explain like I am 5 years old"><span class="loha-ctx-icon">👶</span> Simplify (ELI5)</div>
            <div class="loha-ctx-item" data-action="ai_action" data-prompt="Create a quiz based on"><span class="loha-ctx-icon">📝</span> Quiz me</div>
        `;

        menu.innerHTML = itemsHtml;
        document.body.appendChild(menu);
        currentMenu = menu;

        // Position the menu, keeping it inside the viewport
        const bounds = menu.getBoundingClientRect();
        let left = e.clientX;
        let top = e.clientY;

        if (left + bounds.width > window.innerWidth) left = window.innerWidth - bounds.width - 10;
        if (top + bounds.height > window.innerHeight) top = window.innerHeight - bounds.height - 10;

        menu.style.left = `${left}px`;
        menu.style.top = `${top}px`;
        
        // Trigger animation
        requestAnimationFrame(() => menu.classList.add('ready'));

        // Handle clicks
        menu.addEventListener('click', (ev) => {
            ev.stopPropagation(); // Prevent document click from closing menu
            const item = ev.target.closest('.loha-ctx-item') || ev.target.closest('.loha-ctx-back');
            if (!item) return;
            
            const action = item.getAttribute('data-action');
            if (action === 'new_tab') {
                window.ipc.postMessage('ctx_action:new_tab:' + item.getAttribute('data-url'));
            } else if (action === 'copy') {
                navigator.clipboard.writeText(item.getAttribute('data-text')).catch(()=>{});
            } else if (action === 'copy_page_url') {
                navigator.clipboard.writeText(location.href).catch(()=>{});
            } else if (action === 'back') {
                window.history.back();
            } else if (action === 'forward') {
                window.history.forward();
            } else if (action === 'reload') {
                location.reload();
            } else if (action === 'inspect') {
                window.ipc.postMessage('ctx_action:inspect');
            } else if (action === 'split_view') {
                window.ipc.postMessage('split:invoke_context_from_native');
            } else if (action === 'download_media') {
                const mediaUrl = item.getAttribute('data-url');
                window.ipc.postMessage('download_media:' + mediaUrl);
                let toast = document.getElementById('loha-ai-toast');
                if (!toast) {
                    toast = document.createElement('div');
                    toast.id = 'loha-ai-toast';
                    toast.style.cssText = 'position:fixed;bottom:24px;left:50%;transform:translateX(-50%);background:rgba(0,255,163,0.95);color:#000;padding:10px 20px;border-radius:10px;font-size:13px;font-weight:700;font-family:Inter,system-ui,sans-serif;z-index:2147483647;opacity:0;transition:opacity 0.3s;pointer-events:none;box-shadow:0 4px 16px rgba(0,0,0,0.3);';
                    document.body.appendChild(toast);
                }
                toast.textContent = '⬇️ Downloading...';
                toast.style.opacity = '1';
                setTimeout(() => { toast.style.opacity = '0'; }, 3000);
            } else if (action === 'ai_action') {
                // Step 1: Store prompt, show service picker
                const promptType = item.getAttribute('data-prompt');
                const pageText = document.body.innerText.substring(0, 15000);
                const title = document.title || 'Untitled Page';
                pendingAIPrompt = promptType + ' the following article titled "' + title + '":\n\n' + pageText;

                // Transform menu to show service choices
                menu.innerHTML = `
                    <div class="loha-ctx-back" data-action="ai_back">← Back</div>
                    <div class="loha-ctx-divider"></div>
                    <div class="loha-ctx-label">Send "${promptType}" to:</div>
                    <div class="loha-ctx-item" data-action="ai_send" data-svc="https://gemini.google.com"><span class="loha-ctx-icon">✨</span> Google Gemini</div>
                    <div class="loha-ctx-item" data-action="ai_send" data-svc="https://chatgpt.com"><span class="loha-ctx-icon">🧠</span> ChatGPT</div>
                `;
                // Re-fit to viewport
                const b2 = menu.getBoundingClientRect();
                if (parseFloat(menu.style.top) + b2.height > window.innerHeight) {
                    menu.style.top = Math.max(10, window.innerHeight - b2.height - 10) + 'px';
                }
                return; // Don't close menu yet

            } else if (action === 'ai_send') {
                // Step 2: Send to chosen service
                const svcUrl = item.getAttribute('data-svc');
                window.ipc.postMessage('ai:send_final:' + svcUrl + '|||' + pendingAIPrompt);
                // Toast
                let toast = document.getElementById('loha-ai-toast');
                if (!toast) {
                    toast = document.createElement('div');
                    toast.id = 'loha-ai-toast';
                    toast.style.cssText = 'position:fixed;bottom:24px;left:50%;transform:translateX(-50%);background:rgba(0,255,163,0.95);color:#000;padding:10px 20px;border-radius:10px;font-size:13px;font-weight:700;font-family:Inter,system-ui,sans-serif;z-index:2147483647;opacity:0;transition:opacity 0.3s;pointer-events:none;box-shadow:0 4px 16px rgba(0,0,0,0.3);';
                    document.body.appendChild(toast);
                }
                const svcName = item.textContent.trim();
                toast.textContent = '🤖 Sending to ' + svcName + '...';
                toast.style.opacity = '1';
                setTimeout(() => { toast.style.opacity = '0'; }, 3000);
            }
            
            removeMenu();
        });
    }, true); // capture phase: fire BEFORE page handlers
    
    // Zoom Handler (Ctrl+Scroll / Pinch-to-Zoom / Ctrl+/-)
    let currentZoom = 1;
    document.addEventListener('wheel', (e) => {
        if (e.ctrlKey) {
            e.preventDefault();
            if (e.deltaY < 0) currentZoom += 0.1;
            else currentZoom -= 0.1;
            currentZoom = Math.max(0.3, Math.min(currentZoom, 5.0));
            document.body.style.zoom = currentZoom;
        }
    }, {passive: false});
    
    document.addEventListener('keydown', (e) => {
        if (e.ctrlKey && (e.key === '=' || e.key === '+' || e.key === '-')) {
            e.preventDefault();
            if (e.key === '-' ) currentZoom -= 0.1;
            else currentZoom += 0.1;
            currentZoom = Math.max(0.3, Math.min(currentZoom, 5.0));
            document.body.style.zoom = currentZoom;
        }
        if (e.ctrlKey && e.key === '0') {
            e.preventDefault();
            currentZoom = 1;
            document.body.style.zoom = currentZoom;
        }
    });

    // --- SPLIT CONTEXT MENU ---
    window.showSplitContextMenu = function(tabsJson) {
        removeMenu();
        const menu = document.createElement('div');
        menu.id = 'loha-context-menu';
        let itemsHtml = `<div class="loha-ctx-label">🔳 Split With</div>`;
        
        let tabs = [];
        try { tabs = JSON.parse(tabsJson); } catch(e) {}
        
        itemsHtml += `<div class="loha-ctx-item" data-split-action="new"><span class="loha-ctx-icon">➕</span> Create New Side-by-Side Tab</div>`;
        itemsHtml += `<div class="loha-ctx-divider"></div>`;

        tabs.forEach(t => {
            const safeTitle = t.title.replace(/</g, "&lt;").substring(0, 40) + ((t.title.length > 40) ? '...' : '');
            itemsHtml += `<div class="loha-ctx-item" data-split-action="${t.id}"><span class="loha-ctx-icon">📄</span> ${safeTitle}</div>`;
        });

        itemsHtml += `<div class="loha-ctx-divider"></div>`;
        itemsHtml += `<div class="loha-ctx-item" data-split-action="off"><span class="loha-ctx-icon" style="color:#ff5252">❌</span> Exit Split View</div>`;

        menu.innerHTML = itemsHtml;
        document.body.appendChild(menu);
        currentMenu = menu;

        // Position menu squarely in the middle (just beneath top center relative to view)
        const bounds = menu.getBoundingClientRect();
        let left = (window.innerWidth / 2) - (bounds.width / 2);
        let top = 60; // Just below the toolbar
        menu.style.left = `${left}px`;
        menu.style.top = `${top}px`;
        
        requestAnimationFrame(() => menu.classList.add('ready'));

        menu.addEventListener('click', (ev) => {
            ev.stopPropagation();
            const item = ev.target.closest('.loha-ctx-item');
            if (!item) return;
            
            const action = item.getAttribute('data-split-action');
            if (action === 'new') {
                window.ipc.postMessage('split:toggle');
            } else if (action === 'off') {
                window.ipc.postMessage('split:off');
            } else {
                window.ipc.postMessage('split:toggle_with:' + action);
            }
            // Reset ratio slightly favoring primary screen initially
            if (action !== 'off') {
                window.ipc.postMessage('split:ratio:50');
            }
            removeMenu();
        });
    };

    // --- SPLIT DRAGGER OVERLAY ---
    let splitDragger = null;
    let isDraggingSplit = false;

    window.enableSplitDragger = function() {
        if (splitDragger) return;
        splitDragger = document.createElement('div');
        splitDragger.id = 'loha-split-dragger';
        splitDragger.style.cssText = `
            position: fixed; top: 0; right: 0; width: 12px; height: 100vh;
            cursor: col-resize; z-index: 2147483647; background: transparent;
            transition: background 0.2s;
        `;
        splitDragger.onmouseenter = () => splitDragger.style.background = 'rgba(0, 255, 163, 0.4)';
        splitDragger.onmouseleave = () => { if (!isDraggingSplit) splitDragger.style.background = 'transparent'; };
        
        splitDragger.addEventListener('mousedown', (e) => {
            e.preventDefault();
            isDraggingSplit = true;
            splitDragger.style.background = 'rgba(0, 255, 163, 0.8)';
            const initialCursor = document.body.style.cursor;
            document.body.style.cursor = 'col-resize';
            
            // Inject glass cover to prevent iframe capture during drag
            const glass = document.createElement('div');
            glass.id = 'loha-drag-glass';
            glass.style.cssText = 'position:fixed;top:0;left:0;width:100vw;height:100vh;z-index:2147483646;cursor:col-resize;';
            document.body.appendChild(glass);
            
            const onMove = (ev) => {
                if (!isDraggingSplit) return;
                let rawRatio = (ev.clientX / window.innerWidth) * 100;
                rawRatio = Math.max(10, Math.min(rawRatio, 90)); // Clamp between 10% and 90%
                window.ipc.postMessage('split:ratio:' + Math.round(rawRatio));
            };
            
            const onUp = () => {
                isDraggingSplit = false;
                splitDragger.style.background = 'transparent';
                document.body.style.cursor = initialCursor;
                const g = document.getElementById('loha-drag-glass');
                if (g) g.remove();
                document.removeEventListener('mousemove', onMove);
                document.removeEventListener('mouseup', onUp);
            };
            
            document.addEventListener('mousemove', onMove);
            document.addEventListener('mouseup', onUp);
        });
        document.body.appendChild(splitDragger);
    };

    window.disableSplitDragger = function() {
        if (splitDragger) {
            splitDragger.remove();
            splitDragger = null;
        }
    };

})();
"#;

fn sanitize_filename(name: &str) -> String {
    let invalid_chars = ['<', '>', ':', '"', '/', '\\', '|', '?', '*'];
    let clean: String = name.chars()
        .map(|c| if invalid_chars.contains(&c) || c.is_control() { '_' } else { c })
        .collect();
    let clean = clean.trim();
    if clean.is_empty() { "download".to_string() } else { clean.to_string() }
}

fn get_unique_path(dir: &std::path::Path, filename: &str) -> std::path::PathBuf {
    let mut path = dir.join(filename);
    if !path.exists() { return path; }

    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("download").to_string();
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_string();
    
    let mut counter = 1;
    loop {
        let new_name = if ext.is_empty() {
             format!("{} ({})", stem, counter)
        } else {
             format!("{} ({}).{}", stem, counter, ext)
        };
        path = dir.join(new_name);
        if !path.exists() { return path; }
        counter += 1;
    }
}

async fn perform_download(
    id: String,
    url: String,
    name: String,
    page_url: String,
    proxy: tao::event_loop::EventLoopProxy<BrowserMessage>,
    cancel: Arc<AtomicBool>,
    pause: Arc<AtomicBool>,
) {
    let _ = proxy.send_event(BrowserMessage::DownloadUpdate(
        format!(r#"{{"id":"{}","status":"Starting","percent":0,"current":0,"total":0,"filename":"{}","url":"{}","pageUrl":"{}"}}"#, 
            id, name, url.replace("\"", "\\\""), page_url.replace("\"", "\\\""))
    ));

    let client = reqwest::Client::new();
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36".parse().unwrap());
    if !page_url.is_empty() {
        if let Ok(val) = page_url.parse() {
            headers.insert("Referer", val);
        }
    }
    
    let head_res = client.head(&url).headers(headers.clone()).send().await;
    
    if let Ok(ref res) = head_res {
        if res.status() == 403 || res.status() == 401 {
             let _ = proxy.send_event(BrowserMessage::BrowserFetchFallback(id, url, name));
             return;
        }
    }

    let res = match client.get(&url).headers(headers).send().await {
        Ok(r) => {
             if r.status() == 403 || r.status() == 401 {
                 let _ = proxy.send_event(BrowserMessage::BrowserFetchFallback(id, url, name));
                 return;
             }
             if !r.status().is_success() {
                 let _ = proxy.send_event(BrowserMessage::DownloadUpdate(
                    format!(r#"{{"id":"{}","status":"Error: {}"}}"#, id, r.status())
                 ));
                 return;
             }
             r
        },
        Err(e) => {
             let _ = proxy.send_event(BrowserMessage::DownloadUpdate(
                format!(r#"{{"id":"{}","status":"Error: {}"}}"#, id, e)
             ));
             return;
        }
    };
    
    let total_size = res.content_length().unwrap_or(0);
    
    let mut download_dir = env::current_exe().unwrap_or_default().parent().unwrap().to_path_buf();
    download_dir.push("downloads");
    let _ = fs::create_dir_all(&download_dir);
    
    let mut clean_name = sanitize_filename(&name);
    
    // Auto-detect extension from Content-Type if missing
    if !clean_name.contains('.') {
        if let Some(ct) = res.headers().get("content-type").and_then(|v| v.to_str().ok()) {
            let ext = match ct {
                "image/jpeg" => "jpg",
                "image/png" => "png",
                "image/gif" => "gif",
                "image/webp" => "webp",
                "image/svg+xml" => "svg",
                "video/mp4" => "mp4",
                "video/webm" => "webm",
                "video/quicktime" => "mov",
                "application/pdf" => "pdf",
                _ => "",
            };
            if !ext.is_empty() {
                clean_name = format!("{}.{}", clean_name, ext);
            }
        }
    }

    let path = get_unique_path(&download_dir, &clean_name);
    let final_filename = path.file_name().and_then(|n| n.to_str()).unwrap_or(&clean_name).to_string();
    
    let mut file = match fs::File::create(&path) {
        Ok(f) => f,
        Err(_) => return,
    };
    
    use futures_util::StreamExt;
    use std::io::Write;
    
    let mut stream = res.bytes_stream();
    let mut downloaded: u64 = 0;
    let start_time = SystemTime::now();
    let mut last_update = SystemTime::now();
    
    while let Some(item) = stream.next().await {
        if cancel.load(Ordering::Relaxed) {
             let _ = proxy.send_event(BrowserMessage::DownloadUpdate(
                format!(r#"{{"id":"{}","status":"Cancelled"}}"#, id)
             ));
             let _ = fs::remove_file(&path);
             return;
        }
        
        let mut was_paused = false;
        while pause.load(Ordering::Relaxed) {
            if !was_paused {
                let percent = if total_size > 0 { (downloaded as f64 / total_size as f64) * 100.0 } else { 0.0 };
                let _ = proxy.send_event(BrowserMessage::DownloadUpdate(
                    format!(r#"{{"id":"{}","status":"Paused","percent":{:.1},"current":{},"total":{},"speed":0,"filename":"{}"}}"#, 
                        id, percent, downloaded, total_size, final_filename)
                ));
                was_paused = true;
            }
            if cancel.load(Ordering::Relaxed) {
                 let _ = proxy.send_event(BrowserMessage::DownloadUpdate(
                    format!(r#"{{"id":"{}","status":"Cancelled"}}"#, id)
                 ));
                 let _ = fs::remove_file(&path);
                 return;
            }
            tokio::time::sleep(tokio::time::Duration::from_millis(200)).await;
            last_update = SystemTime::now(); // Prevent large speed drops upon resume
        }
        
        match item {
            Ok(chunk) => {
                if file.write_all(&chunk).is_err() {
                     return;
                }
                downloaded += chunk.len() as u64;
                
                let now = SystemTime::now();
                if now.duration_since(last_update).unwrap_or_default().as_millis() > 500 {
                    let elapsed = now.duration_since(start_time).unwrap_or_default().as_secs_f64();
                    let speed = if elapsed > 0.0 { downloaded as f64 / elapsed } else { 0.0 };
                    
                    let percent = if total_size > 0 {
                        (downloaded as f64 / total_size as f64) * 100.0
                    } else {
                        0.0
                    };
                    
                    let _ = proxy.send_event(BrowserMessage::DownloadUpdate(
                        format!(r#"{{"id":"{}","status":"Downloading","percent":{:.1},"current":{},"total":{},"speed":{:.0},"filename":"{}"}}"#, 
                            id, percent, downloaded, total_size, speed, final_filename)
                    ));
                    last_update = now;
                }
            },
            Err(_) => {
                 let _ = proxy.send_event(BrowserMessage::DownloadUpdate(
                    format!(r#"{{"id":"{}","status":"Error"}}"#, id)
                 ));
                 return;
            }
        }
    }
    
    let _ = proxy.send_event(BrowserMessage::DownloadUpdate(
        format!(r#"{{"id":"{}","status":"Completed","percent":100,"current":{},"total":{},"speed":0,"filename":"{}"}}"#, 
            id, downloaded, total_size, final_filename)
    ));
}