## 2026-03-01 - [Avoid Unicode overhead]
**Learning:** `url.to_lowercase()` does full Unicode lowercase mapping, which is significantly slower than `to_ascii_lowercase()` and causes heavier heap allocations on every URL checked in `is_scam_url`.
**Action:** Replace `to_lowercase()` with `to_ascii_lowercase()` for faster operations when scanning for ASCII scam keywords and TLDs.