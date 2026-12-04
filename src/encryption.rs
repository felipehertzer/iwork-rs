//! Password-protected documents: opening one with its password.
//!
//! A protected package keeps two entries beside its streams. `.iwph` is the password hint, in
//! plain text. `.iwpv2` is the password verifier, 104 bytes: a version (2) and a format (1), each a
//! little-endian `u16`; a PBKDF2 iteration count, a `u32`; a 16-byte salt; a 16-byte IV; and 64
//! bytes encrypted with AES-128-CBC under the key, which hold 32 bytes and their SHA-256. The key
//! is PBKDF2-HMAC-SHA1 of the password's UTF-8 with that salt and count, 16 bytes. A password whose
//! key decrypts the 64 bytes into a hash that matches is the document's.
//!
//! Every `.iwa` stream is then encrypted on its own with that key: its first 16 bytes are the IV,
//! its last 20 are padding the app adds and reads past, and the rest is AES-128-CBC with PKCS#7
//! padding of 16 bytes the app puts first and skips, then the stream itself. Nothing else in the
//! package is encrypted.
//!
//! Derived from documents Numbers wrote, and from what `numbers-parser` reads of them.

use aes::cipher::block_padding::{NoPadding, Pkcs7};
use aes::cipher::{BlockDecryptMut, KeyIvInit};
use sha2::{Digest, Sha256};

use crate::package::Package;
use crate::Error;

/// The password verifier's entry.
pub const VERIFIER: &str = ".iwpv2";
/// The password hint's entry.
pub const HINT: &str = ".iwph";
const VERIFIER_LENGTH: usize = 104;
/// Numbers derives with 100,000 iterations. A verifier asking for far more is no document's: the
/// bound keeps a crafted one from making a password check an unbounded computation.
const MAX_ITERATIONS: u32 = 10_000_000;
const IV_LENGTH: usize = 16;
/// The padding after a stream's ciphertext.
const TRAILER_LENGTH: usize = 20;
/// The bytes before a stream, inside its ciphertext.
const HEADER_LENGTH: usize = 16;

type Aes128Cbc = cbc::Decryptor<aes::Aes128>;

/// The key a password derives, once it is checked against the package's verifier;
/// [`Error::WrongPassword`] when it isn't the document's.
fn key(package: &Package, verifier: &[u8], password: &str) -> Result<[u8; 16], Error> {
    let damaged = |reason: &str| Error::Format(format!("{VERIFIER}: {reason}"));
    if verifier.len() != VERIFIER_LENGTH {
        return Err(damaged(&format!(
            "{} bytes, not {VERIFIER_LENGTH}",
            verifier.len()
        )));
    }
    let version = u16::from_le_bytes([verifier[0], verifier[1]]);
    let format = u16::from_le_bytes([verifier[2], verifier[3]]);
    if (version, format) != (2, 1) {
        return Err(damaged(&format!("version {version}, format {format}")));
    }
    let iterations = u32::from_le_bytes([verifier[4], verifier[5], verifier[6], verifier[7]]);
    if iterations == 0 || iterations > MAX_ITERATIONS {
        return Err(damaged(&format!("{iterations} iterations")));
    }
    let (salt, iv, encrypted) = (&verifier[8..24], &verifier[24..40], &verifier[40..104]);
    let mut key = [0; 16];
    pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password.as_bytes(), salt, iterations, &mut key);
    let mut block = [0; 64];
    Aes128Cbc::new(&key.into(), iv.into())
        .decrypt_padded_b2b_mut::<NoPadding>(encrypted, &mut block)
        .map_err(|_| damaged("its block is not whole"))?;
    if Sha256::digest(&block[..32]).as_slice() != &block[32..] {
        return Err(Error::WrongPassword {
            hint: hint(package),
        });
    }
    Ok(key)
}

fn hint(package: &Package) -> Option<String> {
    package
        .get(HINT)
        .map(|raw| String::from_utf8_lossy(raw).into_owned())
}

/// One stream decrypted with the document's key (see the module).
fn decrypt_stream(name: &str, data: &[u8], key: &[u8; 16]) -> Result<Vec<u8>, Error> {
    let damaged = |reason: &str| Error::Format(format!("{name}: {reason}"));
    let ciphertext_length = data
        .len()
        .checked_sub(IV_LENGTH + TRAILER_LENGTH)
        .filter(|length| *length >= 16 && length % 16 == 0)
        .ok_or_else(|| damaged("too short to be an encrypted stream"))?;
    let (iv, rest) = data.split_at(IV_LENGTH);
    let ciphertext = &rest[..ciphertext_length];
    let mut plaintext = vec![0; ciphertext_length];
    let length = Aes128Cbc::new(key.into(), iv.into())
        .decrypt_padded_b2b_mut::<Pkcs7>(ciphertext, &mut plaintext)
        .map_err(|_| damaged("its padding does not decrypt"))?
        .len();
    if length < HEADER_LENGTH {
        return Err(damaged("shorter than its header"));
    }
    plaintext.truncate(length);
    Ok(plaintext.split_off(HEADER_LENGTH))
}

impl Package {
    /// Whether the package is password-protected: it carries a password verifier.
    pub fn is_encrypted(&self) -> bool {
        self.contains(VERIFIER)
    }

    /// Decrypt a password-protected package in place with its password, leaving the package a
    /// document with no password at all: every stream decrypted, the verifier and the hint gone.
    ///
    /// A package without a password is left as it is, whatever the password.
    /// [`Error::WrongPassword`] when the password is not the document's, before anything is
    /// changed; [`Error::Format`] when a stream does not decrypt.
    pub fn decrypt(&mut self, password: &str) -> Result<(), Error> {
        let Some(verifier) = self.get(VERIFIER) else {
            return Ok(());
        };
        let key = key(self, verifier, password)?;
        let mut decrypted = Vec::new();
        for (name, data) in &self.entries {
            if name.ends_with(".iwa") {
                decrypted.push((name.clone(), decrypt_stream(name, data, &key)?));
            }
        }
        for (name, data) in decrypted {
            self.set(&name, data);
        }
        self.remove(VERIFIER);
        self.remove(HINT);
        Ok(())
    }
}
