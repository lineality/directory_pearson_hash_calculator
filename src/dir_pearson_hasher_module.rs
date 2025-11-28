//! # Directory Pearson Hash Calculator
//!
//! This module provides functionality to calculate a single deterministic Pearson hash
//! representing all file contents in a directory. This is designed for change detection,
//! not cryptographic security.
//!
//! ## Project Context
//!
//! Purpose: Detect if any file content in a directory has changed by comparing a single hash value.
//! Use case: Efficient change detection for directories containing multiple files where we need
//! to know "did anything change?" without tracking individual file hashes.
//!
//! ## Algorithm
//!
//! 1. Read directory, filter to regular files only (no subdirectories, symlinks, etc.)
//! 2. Sort files by filename (basename) for deterministic ordering
//! 3. Initialize 16 hash states (one per salt), each starting at 0
//! 4. For each file (in sorted order):
//!    - Stream file in 8KB chunks
//!    - Update all 16 hash states with each byte
//!    - After file completes, update each hash state with its salt bytes
//! 5. Convert final 16 hash states to 32-character hex string
//!
//! ## Memory Efficiency
//!
//! - Hash states: 16 bytes (constant)
//! - Chunk buffer: 8,192 bytes (constant)
//! - Total: ~8.2 KB regardless of directory size
//!
//! No accumulator is used. Hash states are updated incrementally, making this
//! suitable for directories with any number of files.
//!
//! ## Design Decisions
//!
//! - Streaming: Files read in 8KB chunks to handle large files efficiently
//! - Multiple salts: 16 salts provide 128-bit hash (better collision resistance than 8-bit)
//! - Non-cryptographic: Pearson hash is fast but not secure (suitable for change detection)
//! - Deterministic: Same directory contents always produce same hash (filename sorting)
//! - Exclusions: File paths, metadata, subdirectories NOT included in hash
//!
//! ## Example Usage
//!
//! ```rust,no_run
//! use std::path::Path;
//!
//! let directory = Path::new("/absolute/path/to/directory");
//! match calculate_flat_dir_directory_pearson_hash(directory) {
//!     Ok(hash_hex) => println!("Directory hash: {}", hash_hex),
//!     Err(e) => eprintln!("Error calculating hash: {}", e),
//! }
//! ```

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

// =============================================================================
// Constants
// =============================================================================

/// Chunk size for streaming file reads: 8KB
/// This is efficient for most filesystems and keeps memory usage bounded
const CHUNK_SIZE: usize = 8192;

/// Standard salt list for directory Pearson hashing
/// 16 distinct u128 salts provide 128-bit hash output (16 bytes = 32 hex chars)
/// These values are fixed for deterministic results across all invocations
const DIRECTORY_HASH_SALT_LIST: [u128; 16] = [
    0x0123456789ABCDEF_FEDCBA9876543210,
    0x13579BDF02468ACE_0F1E2D3C4B5A6978,
    0x2468ACE013579BDF_87654321FEDCBA09,
    0x369CF258BE047AD1_1032547698BADCFE,
    0x48D159E26AF037BC_23456789ABCDEF01,
    0x5AF048D159E26A37_3456789ABCDEF012,
    0x6C048D159E26AF37_456789ABCDEF0123,
    0x7D159E26AF048C37_56789ABCDEF01234,
    0x8E26AF048D159C37_6789ABCDEF012345,
    0x9F37BC048D159E26_789ABCDEF0123456,
    0xA048D159E26AF37B_89ABCDEF01234567,
    0xB159E26AF048D37C_9ABCDEF012345678,
    0xC26AF048D159E37B_ABCDEF0123456789,
    0xD37BC048D159E26A_BCDEF0123456789A,
    0xE048D159E26AF37C_CDEF0123456789AB,
    0xF159E26AF048D37B_DEF0123456789ABC,
];

/// Generate a permutation table using a non-linear transformation
/// This is computed at compile time for efficiency
///
/// The Pearson hash algorithm requires a permutation of values 0-255.
/// We generate this using a simple non-linear function rather than
/// a random permutation to ensure deterministic results.
const fn generate_pearson_permutation_table() -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        table[i] = ((i * 167 + 13) & 0xFF) as u8;
        i += 1;
    }
    table
}

/// The Pearson permutation table computed at compile time
const PERMUTATION_TABLE: [u8; 256] = generate_pearson_permutation_table();

// =============================================================================
// Error Types
// =============================================================================

/// Errors that can occur during directory Pearson hash calculation
///
/// These errors are production-safe and do not leak sensitive information
/// such as file paths, file contents, or system details.
#[derive(Debug)]
pub enum DirectoryHashError {
    /// Error reading or accessing the directory
    /// Contains a safe error description without exposing paths
    DirectoryAccess(String),

    /// Error with file I/O operations
    /// Contains a safe error description without exposing paths or contents
    FileOperation(String),

    /// Invalid input or state (e.g., empty directory)
    /// Contains a safe error description
    InvalidInput(String),
}

impl std::fmt::Display for DirectoryHashError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DirectoryHashError::DirectoryAccess(msg) => {
                write!(f, "DHA-DIR: {}", msg)
            }
            DirectoryHashError::FileOperation(msg) => {
                write!(f, "DHA-FILE: {}", msg)
            }
            DirectoryHashError::InvalidInput(msg) => {
                write!(f, "DHA-INPUT: {}", msg)
            }
        }
    }
}

impl std::error::Error for DirectoryHashError {}

impl From<io::Error> for DirectoryHashError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::NotFound => {
                DirectoryHashError::FileOperation("resource not found".to_string())
            }
            io::ErrorKind::PermissionDenied => {
                DirectoryHashError::FileOperation("permission denied".to_string())
            }
            io::ErrorKind::InvalidInput => {
                DirectoryHashError::InvalidInput("invalid input".to_string())
            }
            _ => DirectoryHashError::FileOperation("io error".to_string()),
        }
    }
}

// =============================================================================
// Helper Functions
// =============================================================================

/// Converts a byte array to a lowercase hexadecimal string
///
/// Each byte is formatted as two hex digits (e.g., 0x0F -> "0f").
///
/// # Project Context
///
/// Used to convert the final hash bytes to a human-readable hex string
/// for output. Lowercase hex is standard for hash representations.
///
/// # Arguments
///
/// * `bytes` - Byte array to convert
///
/// # Returns
///
/// * `String` - Hex string (2 chars per byte)
fn bytes_to_hex_string(bytes: &[u8]) -> String {
    bytes.iter().map(|&byte| format!("{:02x}", byte)).collect()
}

/// Filters directory entries to include only regular files
///
/// Excludes: directories, symlinks, special files (devices, pipes, sockets)
/// Includes: only regular files
///
/// # Project Context
///
/// Directory hashing should only include regular file contents, not
/// subdirectories, symlinks, or metadata. This function filters the
/// directory listing to meet that requirement.
///
/// # Arguments
///
/// * `entry` - Directory entry to check
///
/// # Returns
///
/// * `bool` - true if entry is a regular file, false otherwise
///
/// # Error Handling
///
/// If metadata cannot be read, returns false (skip entry safely)
fn is_regular_file(entry: &fs::DirEntry) -> bool {
    match entry.metadata() {
        Ok(metadata) => metadata.is_file(),
        Err(_) => false,
    }
}

// =============================================================================
// Main Directory Hash Function
// =============================================================================

/// FLAT Calculates a single Pearson hash representing all file contents in a directory
///
/// This is the main entry point for directory hashing. It processes all regular
/// files in a directory (non-recursive), streaming each file and updating hash
/// states incrementally to produce a single directory hash.
///
/// # Project Context
///
/// Purpose: Provide a single hash value that changes if any file content in the
/// directory changes. This enables efficient change detection without tracking
/// individual file hashes or timestamps.
///
/// Use cases:
/// - Detect if directory contents changed since last check
/// - Compare two directories for identical contents
/// - Trigger actions when directory changes
/// - Version control or backup systems
///
/// # Memory Efficiency
///
/// Uses constant memory regardless of directory size:
/// - Hash states: 16 bytes
/// - Chunk buffer: 8,192 bytes
/// - Total: ~8.2 KB for any directory size
///
/// # Arguments
///
/// * `directory_path` - Absolute path to directory to hash
///
/// # Returns
///
/// * `Result<String, DirectoryHashError>` - 32-character hex string (128-bit hash)
///
/// # Algorithm
///
/// 1. Read directory entries
/// 2. Filter to regular files only
/// 3. Sort by filename for deterministic ordering
/// 4. Initialize 16 hash states (one per salt) to 0
/// 5. For each file (sorted order):
///    - Stream file in 8KB chunks
///    - Update all hash states with each byte
///    - After file, update each hash state with its salt bytes
/// 6. Convert final hash states to hex string
///
/// # Error Handling
///
/// - Directory not found/readable: Returns error
/// - Empty directory or no regular files: Returns error
/// - Individual file read error: Skips file, continues
/// - File deleted between listing and hashing: Skips, continues
///
/// # Example
///
/// ```rust,no_run
/// use std::path::Path;
///
/// let dir = Path::new("/absolute/path/to/directory");
/// match calculate_flat_dir_directory_pearson_hash(dir) {
///     Ok(hash) => println!("Directory hash: {}", hash),
///     Err(e) => eprintln!("Error: {}", e),
/// }
/// ```
pub fn calculate_flat_dir_directory_pearson_hash(
    directory_path: &Path,
) -> Result<String, DirectoryHashError> {
    if directory_path.as_os_str().is_empty() {
        return Err(DirectoryHashError::InvalidInput(
            "CDPH: empty directory path".to_string(),
        ));
    }

    #[cfg(all(debug_assertions, not(test)))]
    debug_assert!(
        !directory_path.as_os_str().is_empty(),
        "Directory path must be non-empty"
    );

    let entries = fs::read_dir(directory_path).map_err(|_| {
        DirectoryHashError::DirectoryAccess("CDPH: cannot read directory".to_string())
    })?;

    let mut file_paths: Vec<PathBuf> = Vec::new();
    for entry_result in entries {
        match entry_result {
            Ok(entry) => {
                if is_regular_file(&entry) {
                    file_paths.push(entry.path());
                }
            }
            Err(_) => {
                continue;
            }
        }
    }

    if file_paths.is_empty() {
        return Err(DirectoryHashError::InvalidInput(
            "CDPH: no regular files found".to_string(),
        ));
    }

    file_paths.sort_by(|a, b| {
        let name_a = a.file_name().unwrap_or_default();
        let name_b = b.file_name().unwrap_or_default();
        name_a.cmp(name_b)
    });

    let mut hash_states = [0u8; 16];
    let mut buffer = [0u8; CHUNK_SIZE];

    for file_path in &file_paths {
        let mut file = match File::open(file_path) {
            Ok(f) => f,
            Err(_) => {
                continue;
            }
        };

        loop {
            let bytes_read = match file.read(&mut buffer) {
                Ok(n) => n,
                Err(_) => {
                    break;
                }
            };

            if bytes_read == 0 {
                break;
            }

            for hash_state in hash_states.iter_mut() {
                for &byte in &buffer[..bytes_read] {
                    *hash_state = PERMUTATION_TABLE[(*hash_state ^ byte) as usize];
                }
            }
        }

        for (salt_index, hash_state) in hash_states.iter_mut().enumerate() {
            let salt_bytes = DIRECTORY_HASH_SALT_LIST[salt_index].to_be_bytes();
            for &byte in &salt_bytes {
                *hash_state = PERMUTATION_TABLE[(*hash_state ^ byte) as usize];
            }
        }
    }

    let hash_hex = bytes_to_hex_string(&hash_states);

    Ok(hash_hex)
}

// /// Recursively collect all regular file paths in a directory
// ///
// /// Returns sorted list of all file paths (not directories) found recursively.
// /// Sorts by full path for deterministic ordering.
// fn collect_all_files_recursive(dir_path: &Path) -> Result<Vec<PathBuf>, DirectoryHashError> {
//     let mut files = Vec::new();

//     collect_files_helper(dir_path, &mut files)?;

//     // Sort by full path for deterministic ordering
//     files.sort();

//     Ok(files)
// }

// /// Helper function for recursive file collection
// fn collect_files_helper(
//     dir_path: &Path,
//     files: &mut Vec<PathBuf>,
// ) -> Result<(), DirectoryHashError> {
//     let entries = fs::read_dir(dir_path).map_err(|_| {
//         DirectoryHashError::DirectoryAccess("CFH: cannot read directory".to_string())
//     })?;

//     for entry_result in entries {
//         match entry_result {
//             Ok(entry) => {
//                 let path = entry.path();
//                 match entry.metadata() {
//                     Ok(metadata) => {
//                         if metadata.is_file() {
//                             // Regular file - add to list
//                             files.push(path);
//                         } else if metadata.is_dir() {
//                             // Directory - recurse into it
//                             collect_files_helper(&path, files)?;
//                         }
//                         // Ignore symlinks and other special files
//                     }
//                     Err(_) => {
//                         // Skip entries we can't read metadata for
//                         continue;
//                     }
//                 }
//             }
//             Err(_) => {
//                 // Skip entries we can't read
//                 continue;
//             }
//         }
//     }

//     Ok(())
// }

// ============================================================================
// RECURSIVE DIRECTORY HASHING
// ============================================================================

/// Helper function for recursive file collection
///
/// Walks directory tree depth-first, collecting all regular file paths.
/// Ignores directories, symlinks, and special files.
///
/// # Arguments
/// * `dir_path` - Directory to search
/// * `files` - Accumulator vector to collect file paths
///
/// # Returns
/// * `Ok(())` - Successfully collected files
/// * `Err(DirectoryHashError)` - Cannot read directory
fn collect_files_helper(
    dir_path: &Path,
    files: &mut Vec<PathBuf>,
) -> Result<(), DirectoryHashError> {
    // Read entries in this directory
    let entries = fs::read_dir(dir_path).map_err(|_| {
        DirectoryHashError::DirectoryAccess("CFH: cannot read directory".to_string())
    })?;

    // Process each entry
    for entry_result in entries {
        match entry_result {
            Ok(entry) => {
                let path = entry.path();

                // Get metadata to determine file type
                match entry.metadata() {
                    Ok(metadata) => {
                        if metadata.is_file() {
                            // Regular file - add to collection
                            files.push(path);
                        } else if metadata.is_dir() {
                            // Subdirectory - recurse into it
                            collect_files_helper(&path, files)?;
                        }
                        // Ignore symlinks and special files
                    }
                    Err(_) => {
                        // Skip entries we can't read metadata for
                        continue;
                    }
                }
            }
            Err(_) => {
                // Skip entries we can't read
                continue;
            }
        }
    }

    Ok(())
}

/// Recursively collect all regular file paths in a directory tree
///
/// # Project Context
/// Used for pad-level hashing where we need to hash all files across
/// multiple page subdirectories. Returns deterministically sorted list.
///
/// # Algorithm
/// 1. Recursively walk directory tree
/// 2. Collect all regular file paths (ignore dirs, symlinks)
/// 3. Sort by full path for deterministic ordering
///
/// # Arguments
/// * `dir_path` - Root directory to search recursively
///
/// # Returns
/// * `Ok(Vec<PathBuf>)` - Sorted list of all file paths found
/// * `Err(DirectoryHashError)` - Cannot access directory
///
/// # Example
/// Given structure:
/// ```
/// pad_000/
///   page_000/
///     line_000
///     line_001
///   page_001/
///     line_000
/// ```
/// Returns: `[pad_000/page_000/line_000, pad_000/page_000/line_001, pad_000/page_001/line_000]`
fn collect_all_files_recursive(dir_path: &Path) -> Result<Vec<PathBuf>, DirectoryHashError> {
    let mut files = Vec::new();

    // Recursively collect all files
    collect_files_helper(dir_path, &mut files)?;

    // Sort by full path for deterministic ordering
    // This ensures same directory contents always produce same hash
    files.sort();

    Ok(files)
}

/// Calculate Pearson hash of all file contents in a directory tree (RECURSIVE)
///
/// ## Project Context
/// Used for pad-level hashing where a pad directory contains multiple page
/// subdirectories. This function recursively finds all files and hashes their
/// contents to produce a single hash representing the entire tree.
///
/// ## Difference from Non-Recursive Version
/// - Non-recursive: Only hashes files directly in directory (for page-level)
/// - Recursive: Hashes all files in subdirectories too (for pad-level)
///
/// ## Memory Efficiency
/// Despite being recursive for directory walking, file reading uses constant memory:
/// - Hash states: 16 bytes
/// - Chunk buffer: 8,192 bytes
/// - File path list: grows with number of files (but paths are small)
/// - Total: ~8KB + (number_of_files × ~100 bytes for paths)
///
/// ## Algorithm
/// 1. Recursively collect all file paths in tree
/// 2. Sort paths for deterministic ordering
/// 3. Initialize 16 hash states (one per salt) to 0
/// 4. For each file (sorted order):
///    - Stream file in 8KB chunks
///    - Update all hash states with each byte
///    - After file completes, mix in salt bytes
/// 5. Convert final 16 hash states to hex string
///
/// ## Error Handling
/// - Directory not accessible: Returns error
/// - No files found (empty tree): Returns error
/// - Individual file read error: Skips file, continues
/// - File deleted during hashing: Skips, continues
///
/// # Arguments
/// * `directory_path` - Absolute path to root directory to hash
///
/// # Returns
/// * `Ok(String)` - 32-character hex string (128-bit hash)
/// * `Err(DirectoryHashError)` - Directory access failed or no files found
///
/// # Example
/// ```rust,no_run
/// use std::path::Path;
///
/// // Hash entire pad directory (includes all page subdirectories)
/// let pad_dir = Path::new("/path/to/pad_000");
/// match calculate_recursive_dir_directory_pearson_hash(pad_dir) {
///     Ok(hash) => println!("Pad hash: {}", hash),
///     Err(e) => eprintln!("Error: {}", e),
/// }
/// ```
pub fn calculate_recursive_dir_directory_pearson_hash(
    directory_path: &Path,
) -> Result<String, DirectoryHashError> {
    // ========================================
    // INPUT VALIDATION
    // ========================================

    if directory_path.as_os_str().is_empty() {
        return Err(DirectoryHashError::InvalidInput(
            "CRDPH: empty directory path".to_string(),
        ));
    }

    #[cfg(all(debug_assertions, not(test)))]
    debug_assert!(
        !directory_path.as_os_str().is_empty(),
        "Directory path must be non-empty"
    );

    // ========================================
    // COLLECT ALL FILES RECURSIVELY
    // ========================================

    // Walk directory tree and collect all file paths
    let file_paths = collect_all_files_recursive(directory_path)?;

    // Check that we found at least one file
    if file_paths.is_empty() {
        return Err(DirectoryHashError::InvalidInput(
            "CRDPH: no regular files found".to_string(),
        ));
    }

    // Note: file_paths are already sorted by collect_all_files_recursive
    // This ensures deterministic hash output for same directory contents

    // ========================================
    // INITIALIZE HASH STATES
    // ========================================

    // 16 hash states (one per salt) - provides 128-bit hash
    let mut hash_states = [0u8; 16];

    // Buffer for streaming file reads (constant 8KB)
    let mut buffer = [0u8; CHUNK_SIZE];

    // ========================================
    // PROCESS EACH FILE
    // ========================================

    for file_path in &file_paths {
        // Open file for reading
        let mut file = match File::open(file_path) {
            Ok(f) => f,
            Err(_) => {
                // File may have been deleted between collection and reading
                // Skip it and continue (other files still contribute to hash)
                continue;
            }
        };

        // Stream file contents in chunks
        loop {
            // Read one chunk (up to 8KB)
            let bytes_read = match file.read(&mut buffer) {
                Ok(n) => n,
                Err(_) => {
                    // Read error - skip rest of this file, continue with others
                    break;
                }
            };

            // Check for end of file
            if bytes_read == 0 {
                break; // Done with this file
            }

            // Update all 16 hash states with the bytes we read
            for hash_state in hash_states.iter_mut() {
                for &byte in &buffer[..bytes_read] {
                    // Pearson hash: XOR then permute
                    *hash_state = PERMUTATION_TABLE[(*hash_state ^ byte) as usize];
                }
            }
        }

        // After processing entire file, mix in salt for this hash state
        // This prevents identical sequences in different files from
        // producing same intermediate state
        for (salt_index, hash_state) in hash_states.iter_mut().enumerate() {
            let salt_bytes = DIRECTORY_HASH_SALT_LIST[salt_index].to_be_bytes();
            for &byte in &salt_bytes {
                *hash_state = PERMUTATION_TABLE[(*hash_state ^ byte) as usize];
            }
        }
    }

    // ========================================
    // CONVERT TO HEX STRING
    // ========================================

    // Convert 16 bytes to 32-character hex string
    let hash_hex = bytes_to_hex_string(&hash_states);

    Ok(hash_hex)
}

/// Helper function to write directory hash to standard output file
///
/// Creates file `pearson_hash_{directory_basename}` in the specified location
/// containing the hash as a hex string.
///
/// # Project Context
///
/// This is a convenience function to write the hash to a standard filename.
/// The caller can choose to use this or write the hash elsewhere.
///
/// # Arguments
///
/// * `hash_hex` - The hash hex string to write
/// * `output_directory` - Directory where output file should be created
/// * `directory_name` - Name to use in the output filename
///
/// # Returns
///
/// * `Result<PathBuf, DirectoryHashError>` - Path to created file on success
///
/// # Example
///
/// ```rust,no_run
/// use std::path::Path;
///
/// let dir = Path::new("/path/to/dir");
/// let hash = calculate_flat_dir_directory_pearson_hash(dir).unwrap();
///
/// write_directory_hash_file(&hash, dir, "mydir").unwrap();
/// ```
pub fn write_directory_hash_file(
    hash_hex: &str,
    output_directory: &Path,
    directory_name: &str,
) -> Result<PathBuf, DirectoryHashError> {
    if hash_hex.is_empty() {
        return Err(DirectoryHashError::InvalidInput(
            "WDHF: empty hash".to_string(),
        ));
    }
    if output_directory.as_os_str().is_empty() {
        return Err(DirectoryHashError::InvalidInput(
            "WDHF: empty output directory".to_string(),
        ));
    }
    if directory_name.is_empty() {
        return Err(DirectoryHashError::InvalidInput(
            "WDHF: empty directory name".to_string(),
        ));
    }

    let output_filename = format!("pearson_hash_{}", directory_name);
    let output_path = output_directory.join(output_filename);

    fs::write(&output_path, hash_hex).map_err(|_| {
        DirectoryHashError::FileOperation("WDHF: cannot write output file".to_string())
    })?;

    Ok(output_path)
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod dph_tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_bytes_to_hex_string() {
        let bytes = vec![0x0F, 0xFF, 0x00, 0xAB];
        let hex = bytes_to_hex_string(&bytes);
        assert_eq!(hex, "0fff00ab");
    }

    #[test]
    fn test_calculate_flat_dir_directory_pearson_hash_basic() {
        let temp_dir = std::env::temp_dir().join("test_dir_hash_basic");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir(&temp_dir).expect("Create temp dir");

        fs::write(temp_dir.join("file1.txt"), b"content1").expect("Write file1");
        fs::write(temp_dir.join("file2.txt"), b"content2").expect("Write file2");

        let result = calculate_flat_dir_directory_pearson_hash(&temp_dir);
        assert!(result.is_ok());

        let hash1 = result.unwrap();
        assert_eq!(hash1.len(), 32);

        let hash2 = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();
        assert_eq!(hash1, hash2);

        fs::remove_dir_all(&temp_dir).expect("Clean up");
    }

    #[test]
    fn test_calculate_flat_dir_directory_pearson_hash_content_change() {
        let temp_dir = std::env::temp_dir().join("test_dir_hash_change");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir(&temp_dir).expect("Create temp dir");

        fs::write(temp_dir.join("file.txt"), b"initial").expect("Write file");
        let hash1 = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();

        fs::write(temp_dir.join("file.txt"), b"modified").expect("Write file");
        let hash2 = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();

        assert_ne!(hash1, hash2);

        fs::remove_dir_all(&temp_dir).expect("Clean up");
    }

    #[test]
    fn test_calculate_flat_dir_directory_pearson_hash_empty_dir() {
        let temp_dir = std::env::temp_dir().join("test_dir_hash_empty");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir(&temp_dir).expect("Create temp dir");

        let result = calculate_flat_dir_directory_pearson_hash(&temp_dir);
        assert!(result.is_err());

        fs::remove_dir_all(&temp_dir).expect("Clean up");
    }

    #[test]
    fn test_calculate_flat_dir_directory_pearson_hash_ignores_subdirs() {
        let temp_dir = std::env::temp_dir().join("test_dir_hash_subdirs");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir(&temp_dir).expect("Create temp dir");

        fs::write(temp_dir.join("file.txt"), b"content").expect("Write file");
        let hash1 = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();

        let subdir = temp_dir.join("subdir");
        fs::create_dir(&subdir).expect("Create subdir");
        fs::write(subdir.join("subfile.txt"), b"subcontent").expect("Write subfile");

        let hash2 = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();
        assert_eq!(hash1, hash2);

        fs::remove_dir_all(&temp_dir).expect("Clean up");
    }

    #[test]
    fn test_hash_length_always_32_chars() {
        let temp_dir = std::env::temp_dir().join("test_hash_length");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir(&temp_dir).expect("Create temp dir");

        fs::write(temp_dir.join("file.txt"), b"content").expect("Write file");

        let hash = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();
        assert_eq!(hash.len(), 32);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));

        fs::remove_dir_all(&temp_dir).expect("Clean up");
    }

    #[test]
    fn test_file_ordering_matters() {
        let temp_dir = std::env::temp_dir().join("test_ordering");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir(&temp_dir).expect("Create temp dir");

        fs::write(temp_dir.join("a.txt"), b"content").expect("Write a");
        fs::write(temp_dir.join("b.txt"), b"content").expect("Write b");

        let hash1 = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();

        fs::remove_dir_all(&temp_dir).expect("Remove");
        fs::create_dir(&temp_dir).expect("Create temp dir");

        fs::write(temp_dir.join("b.txt"), b"content").expect("Write b");
        fs::write(temp_dir.join("a.txt"), b"content").expect("Write a");

        let hash2 = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();

        assert_eq!(hash1, hash2);

        fs::remove_dir_all(&temp_dir).expect("Clean up");
    }

    #[test]
    fn test_single_byte_difference_detected() {
        let temp_dir = std::env::temp_dir().join("test_single_byte");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir(&temp_dir).expect("Create temp dir");

        fs::write(temp_dir.join("file.txt"), b"content").expect("Write file");
        let hash1 = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();

        fs::write(temp_dir.join("file.txt"), b"Content").expect("Write file");
        let hash2 = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();

        assert_ne!(hash1, hash2);

        fs::remove_dir_all(&temp_dir).expect("Clean up");
    }

    #[test]
    fn test_large_file_streaming() {
        let temp_dir = std::env::temp_dir().join("test_large_file");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir(&temp_dir).expect("Create temp dir");

        let large_content = vec![0x42u8; 20000];
        fs::write(temp_dir.join("large.txt"), &large_content).expect("Write large file");

        let hash = calculate_flat_dir_directory_pearson_hash(&temp_dir);
        assert!(hash.is_ok());
        assert_eq!(hash.unwrap().len(), 32);

        fs::remove_dir_all(&temp_dir).expect("Clean up");
    }

    #[test]
    fn test_empty_file_handling() {
        let temp_dir = std::env::temp_dir().join("test_empty_file");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir(&temp_dir).expect("Create temp dir");

        fs::write(temp_dir.join("empty.txt"), b"").expect("Write empty file");

        let hash = calculate_flat_dir_directory_pearson_hash(&temp_dir);
        assert!(hash.is_ok());

        fs::remove_dir_all(&temp_dir).expect("Clean up");
    }

    #[test]
    fn test_binary_file_content() {
        let temp_dir = std::env::temp_dir().join("test_binary");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir(&temp_dir).expect("Create temp dir");

        let binary_data: Vec<u8> = (0..=255).collect();
        fs::write(temp_dir.join("binary.dat"), &binary_data).expect("Write binary file");

        let hash = calculate_flat_dir_directory_pearson_hash(&temp_dir);
        assert!(hash.is_ok());

        fs::remove_dir_all(&temp_dir).expect("Clean up");
    }

    #[test]
    fn test_multiple_files_consistent() {
        let temp_dir = std::env::temp_dir().join("test_multi_consistent");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir(&temp_dir).expect("Create temp dir");

        fs::write(temp_dir.join("file1.txt"), b"content1").expect("Write file1");
        fs::write(temp_dir.join("file2.txt"), b"content2").expect("Write file2");
        fs::write(temp_dir.join("file3.txt"), b"content3").expect("Write file3");

        let hash1 = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();
        let hash2 = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();
        let hash3 = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();

        assert_eq!(hash1, hash2);
        assert_eq!(hash2, hash3);

        fs::remove_dir_all(&temp_dir).expect("Clean up");
    }

    #[test]
    fn test_adding_file_changes_hash() {
        let temp_dir = std::env::temp_dir().join("test_add_file");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir(&temp_dir).expect("Create temp dir");

        fs::write(temp_dir.join("file1.txt"), b"content1").expect("Write file1");
        let hash1 = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();

        fs::write(temp_dir.join("file2.txt"), b"content2").expect("Write file2");
        let hash2 = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();

        assert_ne!(hash1, hash2);

        fs::remove_dir_all(&temp_dir).expect("Clean up");
    }

    #[test]
    fn test_removing_file_changes_hash() {
        let temp_dir = std::env::temp_dir().join("test_remove_file");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir(&temp_dir).expect("Create temp dir");

        fs::write(temp_dir.join("file1.txt"), b"content1").expect("Write file1");
        fs::write(temp_dir.join("file2.txt"), b"content2").expect("Write file2");
        let hash1 = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();

        fs::remove_file(temp_dir.join("file2.txt")).expect("Remove file");
        let hash2 = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();

        assert_ne!(hash1, hash2);

        fs::remove_dir_all(&temp_dir).expect("Clean up");
    }

    #[test]
    fn test_renaming_file_does_not_change_hash() {
        let temp_dir = std::env::temp_dir().join("test_rename");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir(&temp_dir).expect("Create temp dir");

        fs::write(temp_dir.join("old_name.txt"), b"content").expect("Write file");
        let hash1 = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();

        fs::rename(temp_dir.join("old_name.txt"), temp_dir.join("new_name.txt"))
            .expect("Rename file");
        let hash2 = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();

        assert_eq!(hash1, hash2);

        fs::remove_dir_all(&temp_dir).expect("Clean up");
    }

    #[test]
    fn test_filename_sorting_determinism() {
        let temp_dir1 = std::env::temp_dir().join("test_sort1");
        let temp_dir2 = std::env::temp_dir().join("test_sort2");
        let _ = fs::remove_dir_all(&temp_dir1);
        let _ = fs::remove_dir_all(&temp_dir2);
        fs::create_dir(&temp_dir1).expect("Create temp dir1");
        fs::create_dir(&temp_dir2).expect("Create temp dir2");

        fs::write(temp_dir1.join("a.txt"), b"content_a").expect("Write a");
        fs::write(temp_dir1.join("b.txt"), b"content_b").expect("Write b");
        fs::write(temp_dir1.join("c.txt"), b"content_c").expect("Write c");

        fs::write(temp_dir2.join("c.txt"), b"content_c").expect("Write c");
        fs::write(temp_dir2.join("a.txt"), b"content_a").expect("Write a");
        fs::write(temp_dir2.join("b.txt"), b"content_b").expect("Write b");

        let hash1 = calculate_flat_dir_directory_pearson_hash(&temp_dir1).unwrap();
        let hash2 = calculate_flat_dir_directory_pearson_hash(&temp_dir2).unwrap();

        assert_eq!(hash1, hash2);

        fs::remove_dir_all(&temp_dir1).expect("Clean up");
        fs::remove_dir_all(&temp_dir2).expect("Clean up");
    }

    #[test]
    fn test_special_characters_in_filenames() {
        let temp_dir = std::env::temp_dir().join("test_special_chars");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir(&temp_dir).expect("Create temp dir");

        fs::write(temp_dir.join("file with spaces.txt"), b"content1").expect("Write file");
        fs::write(temp_dir.join("file_emoji_🚀.txt"), b"content2").expect("Write file");
        fs::write(temp_dir.join("file-dash.txt"), b"content3").expect("Write file");

        let hash = calculate_flat_dir_directory_pearson_hash(&temp_dir);
        assert!(hash.is_ok());

        fs::remove_dir_all(&temp_dir).expect("Clean up");
    }

    #[test]
    fn test_write_directory_hash_file() {
        let temp_dir = std::env::temp_dir().join("test_write_hash");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir(&temp_dir).expect("Create temp dir");

        fs::write(temp_dir.join("file.txt"), b"content").expect("Write file");
        let hash = calculate_flat_dir_directory_pearson_hash(&temp_dir).unwrap();

        let output_path = write_directory_hash_file(&hash, &temp_dir, "test_write_hash")
            .expect("Write hash file");

        assert!(output_path.exists());
        let written_hash = fs::read_to_string(&output_path).expect("Read hash file");
        assert_eq!(written_hash, hash);

        fs::remove_dir_all(&temp_dir).expect("Clean up");
    }

    #[test]
    fn test_write_directory_hash_file_validation() {
        let temp_dir = std::env::temp_dir().join("test_write_validation");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir(&temp_dir).expect("Create temp dir");

        let result = write_directory_hash_file("", &temp_dir, "test");
        assert!(result.is_err());

        let result = write_directory_hash_file("abcd1234", &temp_dir, "");
        assert!(result.is_err());

        fs::remove_dir_all(&temp_dir).expect("Clean up");
    }

    #[test]
    fn test_many_small_files() {
        let temp_dir = std::env::temp_dir().join("test_many_files");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir(&temp_dir).expect("Create temp dir");

        for i in 0..100 {
            let filename = format!("file_{:03}.txt", i);
            let content = format!("content_{}", i);
            fs::write(temp_dir.join(filename), content.as_bytes()).expect("Write file");
        }

        let hash = calculate_flat_dir_directory_pearson_hash(&temp_dir);
        assert!(hash.is_ok());
        assert_eq!(hash.unwrap().len(), 32);

        fs::remove_dir_all(&temp_dir).expect("Clean up");
    }

    #[test]
    fn test_whitespace_file() {
        let temp_dir = std::env::temp_dir().join("test_whitespace");
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir(&temp_dir).expect("Create temp dir");

        fs::write(temp_dir.join("spaces.txt"), b"     ").expect("Write spaces");
        fs::write(temp_dir.join("newlines.txt"), b"\n\n\n\n").expect("Write newlines");
        fs::write(temp_dir.join("tabs.txt"), b"\t\t\t").expect("Write tabs");

        let hash = calculate_flat_dir_directory_pearson_hash(&temp_dir);
        assert!(hash.is_ok());

        fs::remove_dir_all(&temp_dir).expect("Clean up");
    }
}
