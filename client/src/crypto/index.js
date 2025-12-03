/**
 * Cryptography Module Index
 * Exports all cryptographic functions
 * 
 * Uses ONLY:
 * - Web Crypto API (SubtleCrypto) for all crypto operations
 * - No third-party crypto libraries
 */

// Key Generation
export { 
  generateUserKeyPairs,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  generateEphemeralKeyPair,
  exportPublicKey,
  importPublicKey,
  generateKeyFingerprint,
  getPublicKeysForServer
} from './keyGeneration';

// Key Storage (IndexedDB)
export {
  storeKeyPair,
  retrieveKeyPair,
  storeSessionKey,
  retrieveSessionKey,
  clearAllKeys,
  deleteSessionKey,
  hasStoredKeys,
  getAllSessionKeys
} from './keyStorage';

// Key Exchange (ECDH with signatures)
export {
  initiateKeyExchange,
  respondToKeyExchange,
  completeKeyExchange,
  verifyKeyConfirmation,
  generateNonce
} from './keyExchange';

// Digital Signatures (ECDSA)
export {
  signData,
  verifySignature,
  createSignedMessage,
  verifySignedMessage,
  signFileMetadata
} from './signatures';

// Message Encryption (AES-256-GCM)
export {
  encryptMessage,
  decryptMessage,
  encryptForRecipient,
  decryptFromSender,
  generateFileEncryptionKey,
  encryptFileChunk,
  decryptFileChunk,
  calculateHash
} from './encryption';

// File Encryption
export {
  encryptFile,
  decryptFile,
  decryptFileKey
} from './fileEncryption';

/**
 * Crypto module summary:
 * 
 * 1. Key Generation (keyGeneration.js)
 *    - ECC P-256 for both encryption (ECDH) and signing (ECDSA)
 *    - Key fingerprints for verification
 * 
 * 2. Key Storage (keyStorage.js)
 *    - IndexedDB for secure local storage
 *    - Private keys encrypted with password-derived key
 *    - Session keys stored with expiry
 * 
 * 3. Key Exchange (keyExchange.js)
 *    - Custom ECDH protocol with digital signatures
 *    - HKDF key derivation with SHA-256
 *    - Key confirmation for MITM prevention
 * 
 * 4. Signatures (signatures.js)
 *    - ECDSA with SHA-256
 *    - Message authentication
 *    - Replay attack prevention
 * 
 * 5. Encryption (encryption.js)
 *    - AES-256-GCM for all encryption
 *    - Fresh random IV per message
 *    - Authentication tags for integrity
 * 
 * 6. File Encryption (fileEncryption.js)
 *    - Chunked file encryption
 *    - Per-recipient key encryption
 *    - Integrity verification
 */

