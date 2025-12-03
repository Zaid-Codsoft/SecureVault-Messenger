/**
 * File Encryption Module
 * Client-side file encryption with chunking
 * 
 * Features:
 * - Files are split into chunks (1MB default)
 * - Each chunk is encrypted with AES-256-GCM
 * - File key is encrypted for each recipient
 * - Metadata (filename, type) is also encrypted
 */

import { 
  generateFileEncryptionKey, 
  encryptFileChunk, 
  decryptFileChunk,
  calculateHash,
  encryptMessage,
  decryptMessage
} from './encryption';
import { signData } from './signatures';
import { exportPublicKey, importPublicKey } from './keyGeneration';

const CHUNK_SIZE = 1024 * 1024; // 1MB chunks

/**
 * Encrypt a file for sharing
 * Returns encrypted chunks, encrypted metadata, and encrypted keys for recipients
 */
export async function encryptFile(file, recipients, senderKeys) {
  console.log(`🔐 Encrypting file: ${file.name} (${formatFileSize(file.size)})`);
  
  // Generate random file encryption key
  const fileKey = await generateFileEncryptionKey();
  
  // Calculate original file hash (for integrity verification)
  const fileBuffer = await file.arrayBuffer();
  const originalFileHash = await calculateHash(fileBuffer);
  console.log(`📝 File hash: ${originalFileHash.substring(0, 16)}...`);
  
  // Encrypt file metadata
  const metadata = {
    filename: file.name,
    mimeType: file.type || 'application/octet-stream',
    size: file.size
  };
  
  const encryptedMetadata = await encryptMessage(JSON.stringify(metadata), fileKey);
  
  // Split file into chunks and encrypt each
  const chunks = [];
  const totalChunks = Math.ceil(file.size / CHUNK_SIZE);
  
  for (let i = 0; i < totalChunks; i++) {
    const start = i * CHUNK_SIZE;
    const end = Math.min(start + CHUNK_SIZE, file.size);
    const chunkBuffer = fileBuffer.slice(start, end);
    
    const encryptedChunk = await encryptFileChunk(new Uint8Array(chunkBuffer), fileKey);
    
    chunks.push({
      chunkIndex: i,
      ...encryptedChunk
    });
    
    console.log(`  Encrypted chunk ${i + 1}/${totalChunks}`);
  }
  
  // Export file key for encryption to recipients
  const fileKeyBytes = await crypto.subtle.exportKey('raw', fileKey);
  const fileKeyBase64 = arrayBufferToBase64(fileKeyBytes);
  
  // Encrypt file key for each recipient
  const recipientKeys = [];
  for (const recipient of recipients) {
    const encryptedFileKey = await encryptFileKeyForRecipient(
      fileKeyBase64,
      recipient.publicKey,
      senderKeys.encryptionPrivateKey
    );
    
    recipientKeys.push({
      userId: recipient.userId,
      encryptedFileKey
    });
  }
  
  // Sign the file
  const signatureData = {
    originalFileHash,
    totalChunks,
    timestamp: Date.now()
  };
  const signature = await signData(JSON.stringify(signatureData), senderKeys.signingPrivateKey);
  
  console.log(`✅ File encrypted successfully (${chunks.length} chunks)`);
  
  return {
    encryptedMetadata: {
      encryptedFilename: encryptedMetadata.ciphertext,
      encryptedMimeType: metadata.mimeType, // Store encrypted in production
      iv: encryptedMetadata.iv,
      authTag: encryptedMetadata.authTag
    },
    chunks,
    originalFileHash,
    signature,
    recipients: recipientKeys
  };
}

/**
 * Decrypt a file
 */
export async function decryptFile(encryptedFile, fileKey, senderPublicKey) {
  console.log('🔓 Decrypting file...');
  
  // Import file key if it's in raw format
  let key = fileKey;
  if (!(fileKey instanceof CryptoKey)) {
    const keyBytes = base64ToArrayBuffer(fileKey);
    key = await crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'AES-GCM', length: 256 },
      true,
      ['decrypt']
    );
  }
  
  // Decrypt metadata
  const decryptedMetadataJson = await decryptMessage({
    ciphertext: encryptedFile.encryptedMetadata.encryptedFilename,
    iv: encryptedFile.encryptedMetadata.iv,
    authTag: encryptedFile.encryptedMetadata.authTag
  }, key);
  
  const metadata = JSON.parse(decryptedMetadataJson);
  console.log(`📄 File: ${metadata.filename}`);
  
  // Decrypt all chunks and combine
  const decryptedChunks = [];
  for (const chunk of encryptedFile.chunks.sort((a, b) => a.chunkIndex - b.chunkIndex)) {
    const decryptedChunk = await decryptFileChunk(chunk, key);
    decryptedChunks.push(new Uint8Array(decryptedChunk));
    console.log(`  Decrypted chunk ${chunk.chunkIndex + 1}/${encryptedFile.chunks.length}`);
  }
  
  // Combine chunks
  const totalSize = decryptedChunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const fileData = new Uint8Array(totalSize);
  let offset = 0;
  for (const chunk of decryptedChunks) {
    fileData.set(chunk, offset);
    offset += chunk.length;
  }
  
  // Verify hash
  const decryptedHash = await calculateHash(fileData);
  if (decryptedHash !== encryptedFile.originalFileHash) {
    throw new Error('File integrity check failed - file may have been tampered with!');
  }
  console.log('✅ File integrity verified');
  
  // Create blob for download
  const blob = new Blob([fileData], { type: metadata.mimeType });
  
  return {
    blob,
    filename: metadata.filename,
    mimeType: metadata.mimeType,
    size: metadata.size
  };
}

/**
 * Encrypt file key for a specific recipient
 */
async function encryptFileKeyForRecipient(fileKeyBase64, recipientPublicKeyJwk, senderPrivateKey) {
  // Import recipient's public key
  const recipientPublicKey = await importPublicKey(recipientPublicKeyJwk, 'ECDH');
  
  // Derive shared secret
  const sharedSecret = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: recipientPublicKey },
    senderPrivateKey,
    256
  );
  
  // Derive encryption key from shared secret
  const sharedSecretKey = await crypto.subtle.importKey(
    'raw',
    sharedSecret,
    'HKDF',
    false,
    ['deriveKey']
  );
  
  const encryptionKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new TextEncoder().encode('SecureVault-FileKey-v1'),
      info: new TextEncoder().encode('file-key-encryption')
    },
    sharedSecretKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  
  // Encrypt file key
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const fileKeyBytes = base64ToArrayBuffer(fileKeyBase64);
  
  const encryptedKey = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: 128 },
    encryptionKey,
    fileKeyBytes
  );
  
  return {
    encryptedKey: arrayBufferToBase64(encryptedKey),
    iv: arrayBufferToBase64(iv)
  };
}

/**
 * Decrypt file key received from sender
 */
export async function decryptFileKey(encryptedFileKey, senderPublicKeyJwk, recipientPrivateKey) {
  // Import sender's public key
  const senderPublicKey = await importPublicKey(senderPublicKeyJwk, 'ECDH');
  
  // Derive shared secret
  const sharedSecret = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: senderPublicKey },
    recipientPrivateKey,
    256
  );
  
  // Derive encryption key from shared secret
  const sharedSecretKey = await crypto.subtle.importKey(
    'raw',
    sharedSecret,
    'HKDF',
    false,
    ['deriveKey']
  );
  
  const encryptionKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new TextEncoder().encode('SecureVault-FileKey-v1'),
      info: new TextEncoder().encode('file-key-encryption')
    },
    sharedSecretKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  
  // Decrypt file key
  const iv = base64ToArrayBuffer(encryptedFileKey.iv);
  const encryptedData = base64ToArrayBuffer(encryptedFileKey.encryptedKey);
  
  const decryptedKey = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: new Uint8Array(iv), tagLength: 128 },
    encryptionKey,
    encryptedData
  );
  
  return arrayBufferToBase64(decryptedKey);
}

// Helper functions
function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToArrayBuffer(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function formatFileSize(bytes) {
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
  if (bytes < 1024 * 1024 * 1024) return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
  return (bytes / (1024 * 1024 * 1024)).toFixed(1) + ' GB';
}

