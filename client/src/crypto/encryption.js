/**
 * Message Encryption Module
 * AES-256-GCM encryption for messages and files
 * 
 * Requirements fulfilled:
 * - AES-256-GCM (authenticated encryption)
 * - Fresh random IV per message (12 bytes for GCM)
 * - Authentication tag (MAC) for integrity
 * - All encryption happens client-side
 */

/**
 * Encrypt a message with AES-256-GCM
 * Returns { ciphertext, iv, authTag } - all Base64 encoded
 */
export async function encryptMessage(plaintext, sessionKey) {
  const encoder = new TextEncoder();
  const plaintextBuffer = encoder.encode(plaintext);
  
  // Generate fresh random IV (12 bytes for GCM - NIST recommendation)
  const iv = crypto.getRandomValues(new Uint8Array(12));
  
  // Encrypt with AES-256-GCM
  const encryptedBuffer = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv,
      tagLength: 128 // 128-bit auth tag
    },
    sessionKey,
    plaintextBuffer
  );
  
  // In AES-GCM, the auth tag is appended to the ciphertext
  // Last 16 bytes are the auth tag
  const encryptedArray = new Uint8Array(encryptedBuffer);
  const ciphertext = encryptedArray.slice(0, encryptedArray.length - 16);
  const authTag = encryptedArray.slice(encryptedArray.length - 16);
  
  return {
    ciphertext: arrayBufferToBase64(ciphertext),
    iv: arrayBufferToBase64(iv),
    authTag: arrayBufferToBase64(authTag)
  };
}

/**
 * Decrypt a message with AES-256-GCM
 * Returns plaintext string
 */
export async function decryptMessage(encryptedData, sessionKey) {
  const { ciphertext, iv, authTag } = encryptedData;
  
  const ciphertextBuffer = base64ToArrayBuffer(ciphertext);
  const ivBuffer = base64ToArrayBuffer(iv);
  const authTagBuffer = base64ToArrayBuffer(authTag);
  
  // Reconstruct the encrypted data (ciphertext + auth tag)
  const encryptedBuffer = new Uint8Array([
    ...new Uint8Array(ciphertextBuffer),
    ...new Uint8Array(authTagBuffer)
  ]);
  
  try {
    const decryptedBuffer = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: new Uint8Array(ivBuffer),
        tagLength: 128
      },
      sessionKey,
      encryptedBuffer
    );
    
    const decoder = new TextDecoder();
    return decoder.decode(decryptedBuffer);
  } catch (error) {
    // Decryption failed - likely tampered message or wrong key
    console.error('Decryption failed:', error);
    throw new Error('Message decryption failed - message may have been tampered with!');
  }
}

/**
 * Encrypt data for a specific recipient using their public key (ECIES-like)
 * Used for encrypting session keys
 */
export async function encryptForRecipient(data, recipientPublicKey, senderPrivateKey) {
  // Derive a shared secret using ECDH
  const sharedSecret = await crypto.subtle.deriveBits(
    {
      name: 'ECDH',
      public: recipientPublicKey
    },
    senderPrivateKey,
    256
  );
  
  // Derive an encryption key from the shared secret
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
      salt: new Uint8Array(32), // Could use a random salt
      info: new TextEncoder().encode('SecureVault-KeyEncryption-v1')
    },
    sharedSecretKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  
  // Encrypt the data
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoder = new TextEncoder();
  const dataBuffer = encoder.encode(typeof data === 'string' ? data : JSON.stringify(data));
  
  const encryptedBuffer = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: 128 },
    encryptionKey,
    dataBuffer
  );
  
  return {
    encryptedData: arrayBufferToBase64(encryptedBuffer),
    iv: arrayBufferToBase64(iv)
  };
}

/**
 * Decrypt data encrypted for us
 */
export async function decryptFromSender(encryptedPackage, senderPublicKey, recipientPrivateKey) {
  // Derive the same shared secret using ECDH
  const sharedSecret = await crypto.subtle.deriveBits(
    {
      name: 'ECDH',
      public: senderPublicKey
    },
    recipientPrivateKey,
    256
  );
  
  // Derive the encryption key from the shared secret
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
      salt: new Uint8Array(32),
      info: new TextEncoder().encode('SecureVault-KeyEncryption-v1')
    },
    sharedSecretKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  
  // Decrypt the data
  const iv = base64ToArrayBuffer(encryptedPackage.iv);
  const encryptedData = base64ToArrayBuffer(encryptedPackage.encryptedData);
  
  const decryptedBuffer = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: new Uint8Array(iv), tagLength: 128 },
    encryptionKey,
    encryptedData
  );
  
  const decoder = new TextDecoder();
  return decoder.decode(decryptedBuffer);
}

/**
 * Generate a random AES-256 key for file encryption
 */
export async function generateFileEncryptionKey() {
  return crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true, // extractable
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypt a file chunk with AES-256-GCM
 */
export async function encryptFileChunk(chunk, fileKey) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  
  const encryptedBuffer = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: 128 },
    fileKey,
    chunk
  );
  
  // Separate ciphertext and auth tag
  const encryptedArray = new Uint8Array(encryptedBuffer);
  const ciphertext = encryptedArray.slice(0, encryptedArray.length - 16);
  const authTag = encryptedArray.slice(encryptedArray.length - 16);
  
  return {
    encryptedData: arrayBufferToBase64(ciphertext.buffer),
    iv: arrayBufferToBase64(iv),
    authTag: arrayBufferToBase64(authTag)
  };
}

/**
 * Decrypt a file chunk
 */
export async function decryptFileChunk(encryptedChunk, fileKey) {
  const ciphertext = base64ToArrayBuffer(encryptedChunk.encryptedData);
  const iv = base64ToArrayBuffer(encryptedChunk.iv);
  const authTag = base64ToArrayBuffer(encryptedChunk.authTag);
  
  // Reconstruct encrypted data
  const encryptedBuffer = new Uint8Array([
    ...new Uint8Array(ciphertext),
    ...new Uint8Array(authTag)
  ]);
  
  const decryptedBuffer = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: new Uint8Array(iv), tagLength: 128 },
    fileKey,
    encryptedBuffer
  );
  
  return decryptedBuffer;
}

/**
 * Calculate SHA-256 hash of data
 */
export async function calculateHash(data) {
  let buffer;
  if (data instanceof ArrayBuffer) {
    buffer = data;
  } else if (data instanceof Uint8Array) {
    buffer = data.buffer;
  } else if (typeof data === 'string') {
    buffer = new TextEncoder().encode(data);
  } else {
    throw new Error('Unsupported data type for hashing');
  }
  
  const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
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

