## 2024-10-24 - Avoid creating `reqwest::Client` in a loop
**Learning:** Creating `reqwest::Client::new()` in an async loop or frequently invoked concurrent task (like a bulk download queue) is a major performance bottleneck. It prevents connection pooling (keep-alive) and multiplexing, forcing a new TCP handshake and TLS negotiation for every single request.
**Action:** Use a single, globally shared instance of `reqwest::Client` for the lifetime of the application. The easiest and safest way in Rust is utilizing `std::sync::OnceLock`.
