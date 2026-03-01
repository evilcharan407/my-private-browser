// LoHA Browser - Private Vault Module
// Secure encrypted file storage with AES-256-GCM encryption

use aes_gcm::{
    aead::{Aead, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use pbkdf2::pbkdf2_hmac_array;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs;
use std::path::PathBuf;

const PBKDF2_ITERATIONS: u32 = 100_000;
const SALT_SIZE: usize = 32;
const NONCE_SIZE: usize = 12;
const KEY_SIZE: usize = 32;

/// Metadata for the entire vault
#[derive(Serialize, Deserialize)]
pub struct VaultMetadata {
    pub salt: String,         // Base64 encoded salt for key derivation
    pub passkey_hash: String, // Hash of passkey for verification
    pub version: u32,         // Vault version for future compatibility
}

/// Metadata for individual files in the vault
#[derive(Serialize, Deserialize, Clone)]
pub struct FileEntry {
    pub id: String,             // Unique file ID
    pub original_name: String,  // Original filename
    pub file_type: String,      // MIME type or extension
    pub encrypted_name: String, // Name of encrypted file on disk
    pub size: u64,              // Original file size
    pub added_at: u64,          // Timestamp when added
    #[serde(default)] // For backward compatibility
    pub folder_path: String, // Relative folder path (e.g. "Photos/2024")
}

/// File index stored in vault
#[derive(Serialize, Deserialize)]
pub struct VaultIndex {
    pub files: Vec<FileEntry>,
}

/// Result type for vault operations
pub type VaultResult<T> = Result<T, String>;

/// Get the vault directory path (hidden folder in user's home)
pub fn get_vault_path() -> VaultResult<PathBuf> {
    let home = dirs::home_dir().ok_or("Could not find home directory")?;
    let vault_path = home.join(".loha_vault");
    Ok(vault_path)
}

/// Get the files subdirectory path
fn get_files_path() -> VaultResult<PathBuf> {
    Ok(get_vault_path()?.join("files"))
}

/// Check if vault exists
pub fn vault_exists() -> bool {
    if let Ok(path) = get_vault_path() {
        path.join("vault.meta").exists()
    } else {
        false
    }
}

/// Derive encryption key from passkey using PBKDF2
fn derive_key(passkey: &str, salt: &[u8]) -> [u8; KEY_SIZE] {
    pbkdf2_hmac_array::<Sha256, KEY_SIZE>(passkey.as_bytes(), salt, PBKDF2_ITERATIONS)
}

/// Generate a random salt
fn generate_salt() -> [u8; SALT_SIZE] {
    let mut salt = [0u8; SALT_SIZE];
    OsRng.fill_bytes(&mut salt);
    salt
}

/// Generate a random nonce for AES-GCM
fn generate_nonce() -> [u8; NONCE_SIZE] {
    let mut nonce = [0u8; NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Hash passkey for verification (not for encryption)
fn hash_passkey(passkey: &str, salt: &[u8]) -> String {
    let hash = pbkdf2_hmac_array::<Sha256, 32>(
        format!("verify_{}", passkey).as_bytes(),
        salt,
        PBKDF2_ITERATIONS,
    );
    BASE64.encode(hash)
}

/// Initialize a new vault with the given passkey
pub fn init_vault(passkey: &str) -> VaultResult<()> {
    // Validate passkey length (6-8 characters for user convenience)
    if passkey.len() < 6 || passkey.len() > 8 {
        return Err("Passkey must be 6-8 characters".to_string());
    }

    let vault_path = get_vault_path()?;
    let files_path = get_files_path()?;

    // Create directories
    fs::create_dir_all(&vault_path).map_err(|e| format!("Failed to create vault: {}", e))?;
    fs::create_dir_all(&files_path).map_err(|e| format!("Failed to create files dir: {}", e))?;

    // Set hidden attribute on Windows
    #[cfg(windows)]
    {
        use std::process::Command;
        let _ = Command::new("attrib")
            .args(["+H", vault_path.to_str().unwrap_or("")])
            .output();
    }

    // Generate salt and create metadata
    let salt = generate_salt();
    let metadata = VaultMetadata {
        salt: BASE64.encode(salt),
        passkey_hash: hash_passkey(passkey, &salt),
        version: 1,
    };

    // Save metadata
    let meta_path = vault_path.join("vault.meta");
    let meta_json = serde_json::to_string_pretty(&metadata)
        .map_err(|e| format!("Failed to serialize metadata: {}", e))?;
    fs::write(&meta_path, meta_json).map_err(|e| format!("Failed to write metadata: {}", e))?;

    // Create empty file index
    let index = VaultIndex { files: vec![] };
    save_index(&index, passkey)?;

    Ok(())
}

/// Verify if the passkey is correct
pub fn verify_passkey(passkey: &str) -> VaultResult<bool> {
    let vault_path = get_vault_path()?;
    let meta_path = vault_path.join("vault.meta");

    let meta_content =
        fs::read_to_string(&meta_path).map_err(|e| format!("Failed to read metadata: {}", e))?;
    let metadata: VaultMetadata = serde_json::from_str(&meta_content)
        .map_err(|e| format!("Failed to parse metadata: {}", e))?;

    let salt = BASE64
        .decode(&metadata.salt)
        .map_err(|e| format!("Failed to decode salt: {}", e))?;
    let computed_hash = hash_passkey(passkey, &salt);

    Ok(computed_hash == metadata.passkey_hash)
}

/// Load vault metadata
fn load_metadata() -> VaultResult<VaultMetadata> {
    let vault_path = get_vault_path()?;
    let meta_path = vault_path.join("vault.meta");

    let meta_content =
        fs::read_to_string(&meta_path).map_err(|e| format!("Failed to read metadata: {}", e))?;
    serde_json::from_str(&meta_content).map_err(|e| format!("Failed to parse metadata: {}", e))
}

/// Get salt from metadata
fn get_salt() -> VaultResult<Vec<u8>> {
    let metadata = load_metadata()?;
    BASE64
        .decode(&metadata.salt)
        .map_err(|e| format!("Failed to decode salt: {}", e))
}

/// Encrypt data with AES-256-GCM
fn encrypt_data(data: &[u8], key: &[u8; KEY_SIZE]) -> VaultResult<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("Cipher error: {}", e))?;

    let nonce_bytes = generate_nonce();
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, data)
        .map_err(|e| format!("Encryption failed: {}", e))?;

    // Prepend nonce to ciphertext
    let mut result = nonce_bytes.to_vec();
    result.extend(ciphertext);
    Ok(result)
}

/// Decrypt data with AES-256-GCM
fn decrypt_data(encrypted: &[u8], key: &[u8; KEY_SIZE]) -> VaultResult<Vec<u8>> {
    if encrypted.len() < NONCE_SIZE {
        return Err("Invalid encrypted data".to_string());
    }

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("Cipher error: {}", e))?;

    let nonce = Nonce::from_slice(&encrypted[..NONCE_SIZE]);
    let ciphertext = &encrypted[NONCE_SIZE..];

    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| format!("Decryption failed: {}", e))
}

/// Load the file index
fn load_index(passkey: &str) -> VaultResult<VaultIndex> {
    let vault_path = get_vault_path()?;
    let index_path = vault_path.join("index.enc");

    if !index_path.exists() {
        return Ok(VaultIndex { files: vec![] });
    }

    let salt = get_salt()?;
    let key = derive_key(passkey, &salt);

    let encrypted = fs::read(&index_path).map_err(|e| format!("Failed to read index: {}", e))?;
    let decrypted = decrypt_data(&encrypted, &key)?;

    let json = String::from_utf8(decrypted).map_err(|e| format!("Invalid index data: {}", e))?;
    serde_json::from_str(&json).map_err(|e| format!("Failed to parse index: {}", e))
}

/// Save the file index
fn save_index(index: &VaultIndex, passkey: &str) -> VaultResult<()> {
    let vault_path = get_vault_path()?;
    let index_path = vault_path.join("index.enc");

    let salt = get_salt()?;
    let key = derive_key(passkey, &salt);

    let json =
        serde_json::to_string(index).map_err(|e| format!("Failed to serialize index: {}", e))?;
    let encrypted = encrypt_data(json.as_bytes(), &key)?;

    fs::write(&index_path, encrypted).map_err(|e| format!("Failed to write index: {}", e))
}

/// List all files in the vault
pub fn list_files(passkey: &str) -> VaultResult<Vec<FileEntry>> {
    if !verify_passkey(passkey)? {
        return Err("Invalid passkey".to_string());
    }
    let index = load_index(passkey)?;
    Ok(index.files)
}

/// Add a file to the vault
pub fn add_file(file_path: &str, passkey: &str) -> VaultResult<FileEntry> {
    if !verify_passkey(passkey)? {
        return Err("Invalid passkey".to_string());
    }

    let path = std::path::Path::new(file_path);
    if !path.exists() {
        return Err("File not found".to_string());
    }

    // Read file data
    let data = fs::read(path).map_err(|e| format!("Failed to read file: {}", e))?;
    let file_size = data.len() as u64;

    // Get filename and extension
    let original_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown")
        .to_string();
    let file_type = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("bin")
        .to_string();

    // Generate unique ID
    let mut id_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut id_bytes);
    let id = BASE64.encode(id_bytes).replace(['/', '+', '='], "");

    // Encrypt file data
    let salt = get_salt()?;
    let key = derive_key(passkey, &salt);
    let encrypted = encrypt_data(&data, &key)?;

    // Save encrypted file
    let encrypted_name = format!("{}.enc", id);
    let files_path = get_files_path()?;
    let encrypted_path = files_path.join(&encrypted_name);
    fs::write(&encrypted_path, encrypted).map_err(|e| format!("Failed to save file: {}", e))?;

    // Create file entry
    let entry = FileEntry {
        id: id.clone(),
        original_name,
        file_type,
        encrypted_name,
        size: file_size,
        added_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        folder_path: String::new(), // Empty for single file uploads
    };

    // Update index
    let mut index = load_index(passkey)?;
    index.files.push(entry.clone());
    save_index(&index, passkey)?;

    Ok(entry)
}

/// Add a file to the vault with a specific folder path
pub fn add_file_with_path(
    file_path: &str,
    passkey: &str,
    folder_path: &str,
) -> VaultResult<FileEntry> {
    if !verify_passkey(passkey)? {
        return Err("Invalid passkey".to_string());
    }

    let path = std::path::Path::new(file_path);
    if !path.exists() {
        return Err("File not found".to_string());
    }

    // Read file data
    let data = fs::read(path).map_err(|e| format!("Failed to read file: {}", e))?;
    let file_size = data.len() as u64;

    // Get filename and extension
    let original_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown")
        .to_string();
    let file_type = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("bin")
        .to_string();

    // Generate unique ID
    let mut id_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut id_bytes);
    let id = BASE64.encode(id_bytes).replace(['/', '+', '='], "");

    // Encrypt file data
    let salt = get_salt()?;
    let key = derive_key(passkey, &salt);
    let encrypted = encrypt_data(&data, &key)?;

    // Save encrypted file
    let encrypted_name = format!("{}.enc", id);
    let files_path = get_files_path()?;
    let encrypted_path = files_path.join(&encrypted_name);
    fs::write(&encrypted_path, encrypted).map_err(|e| format!("Failed to save file: {}", e))?;

    // Create file entry with folder path
    let entry = FileEntry {
        id: id.clone(),
        original_name,
        file_type,
        encrypted_name,
        size: file_size,
        added_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        folder_path: folder_path.to_string(),
    };

    // Update index
    let mut index = load_index(passkey)?;
    index.files.push(entry.clone());
    save_index(&index, passkey)?;

    Ok(entry)
}

/// Get decrypted file data
pub fn get_file(file_id: &str, passkey: &str) -> VaultResult<(FileEntry, Vec<u8>)> {
    if !verify_passkey(passkey)? {
        return Err("Invalid passkey".to_string());
    }

    let index = load_index(passkey)?;
    let entry = index
        .files
        .iter()
        .find(|f| f.id == file_id)
        .ok_or("File not found")?
        .clone();

    // Read encrypted file
    let files_path = get_files_path()?;
    let encrypted_path = files_path.join(&entry.encrypted_name);
    let encrypted = fs::read(&encrypted_path).map_err(|e| format!("Failed to read file: {}", e))?;

    // Decrypt
    let salt = get_salt()?;
    let key = derive_key(passkey, &salt);
    let data = decrypt_data(&encrypted, &key)?;

    Ok((entry, data))
}

/// Delete a file from the vault
pub fn delete_file(file_id: &str, passkey: &str) -> VaultResult<()> {
    if !verify_passkey(passkey)? {
        return Err("Invalid passkey".to_string());
    }

    let mut index = load_index(passkey)?;

    // Find and remove file entry
    let pos = index
        .files
        .iter()
        .position(|f| f.id == file_id)
        .ok_or("File not found")?;
    let entry = index.files.remove(pos);

    // Delete encrypted file
    let files_path = get_files_path()?;
    let encrypted_path = files_path.join(&entry.encrypted_name);
    let _ = fs::remove_file(encrypted_path);

    // Save updated index
    save_index(&index, passkey)?;

    Ok(())
}

/// Delete multiple files from the vault
pub fn delete_files(file_ids: &[String], passkey: &str) -> VaultResult<()> {
    if !verify_passkey(passkey)? {
        return Err("Invalid passkey".to_string());
    }

    let mut index = load_index(passkey)?;
    let files_path = get_files_path()?;

    let mut to_delete = Vec::new();

    // Filter out files to be retained
    index.files.retain(|f| {
        if file_ids.contains(&f.id) {
            to_delete.push(f.encrypted_name.clone());
            false // Remove from index
        } else {
            true // Keep in index
        }
    });

    save_index(&index, passkey)?;

    // Delete the physical files asynchronously / outside the locked iteration
    for encrypted_name in to_delete {
        let encrypted_path = files_path.join(&encrypted_name);
        let _ = fs::remove_file(encrypted_path);
    }

    Ok(())
}

/// Delete all files in the vault (Empty Vault)
pub fn empty_vault(passkey: &str) -> VaultResult<()> {
    if !verify_passkey(passkey)? {
        return Err("Invalid passkey".to_string());
    }

    let mut index = load_index(passkey)?;
    let files_path = get_files_path()?;

    // Delete all physical files
    for file in &index.files {
        let encrypted_path = files_path.join(&file.encrypted_name);
        let _ = fs::remove_file(encrypted_path);
    }

    // Clear index
    index.files.clear();
    save_index(&index, passkey)?;

    Ok(())
}

/// Get file list as JSON for IPC
pub fn list_files_json(passkey: &str) -> VaultResult<String> {
    let files = list_files(passkey)?;
    serde_json::to_string(&files).map_err(|e| format!("Failed to serialize: {}", e))
}
