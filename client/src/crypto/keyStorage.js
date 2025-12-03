/**
 * Secure Key Storage using IndexedDB
 * Private keys are stored ONLY on the client device
 * Keys are encrypted before storage using a key derived from user password
 * 
 * IMPORTANT: Private keys NEVER leave the client
 */

import { openDB } from 'idb';

const DB_NAME = 'SecureVaultKeys';
const DB_VERSION = 1;
const KEY_STORE = 'cryptoKeys';
const SESSION_STORE = 'sessionKeys';

// Initialize IndexedDB
async function initDB() {
  return openDB(DB_NAME, DB_VERSION, {
    upgrade(db) {
      // Store for long-term keys (encrypted)
      if (!db.objectStoreNames.contains(KEY_STORE)) {
        db.createObjectStore(KEY_STORE, { keyPath: 'id' });
      }
      // Store for session keys (per-conversation)
      if (!db.objectStoreNames.contains(SESSION_STORE)) {
        const sessionStore = db.createObjectStore(SESSION_STORE, { keyPath: 'id' });
        sessionStore.createIndex('byUser', 'participantId');
      }
    }
  });
}

/**
 * Derive a storage encryption key from user password
 * This protects stored private keys at rest
 */
async function deriveStorageKey(password, salt) {
  const encoder = new TextEncoder();
  const passwordKey = await crypto.subtle.importKey(
    'raw',
    encoder.encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt,
      iterations: 100000,
      hash: 'SHA-256'
    },
    passwordKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypt private key before storing
 */
async function encryptPrivateKey(privateKeyData, storageKey) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoder = new TextEncoder();
  
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    storageKey,
    encoder.encode(JSON.stringify(privateKeyData))
  );

  return {
    iv: Array.from(iv),
    data: Array.from(new Uint8Array(encrypted))
  };
}

/**
 * Decrypt private key after retrieval
 */
async function decryptPrivateKey(encryptedData, storageKey) {
  const iv = new Uint8Array(encryptedData.iv);
  const data = new Uint8Array(encryptedData.data);
  
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    storageKey,
    data
  );

  const decoder = new TextDecoder();
  return JSON.parse(decoder.decode(decrypted));
}

/**
 * Store user's key pair (encrypted with storage key)
 */
export async function storeKeyPair(userId, keyPair, password) {
  const db = await initDB();
  
  // Generate salt for key derivation
  const salt = crypto.getRandomValues(new Uint8Array(32));
  
  // Derive storage encryption key
  const storageKey = await deriveStorageKey(password, salt);
  
  // Export private keys to storable format
  const encryptionPrivateKey = await crypto.subtle.exportKey('jwk', keyPair.encryptionKeyPair.privateKey);
  const signingPrivateKey = await crypto.subtle.exportKey('jwk', keyPair.signingKeyPair.privateKey);
  
  // Encrypt private keys
  const encryptedEncryptionKey = await encryptPrivateKey(encryptionPrivateKey, storageKey);
  const encryptedSigningKey = await encryptPrivateKey(signingPrivateKey, storageKey);
  
  // Store in IndexedDB
  await db.put(KEY_STORE, {
    id: userId,
    salt: Array.from(salt),
    encryptionKey: encryptedEncryptionKey,
    signingKey: encryptedSigningKey,
    createdAt: Date.now()
  });

  console.log('🔐 Private keys securely stored in IndexedDB');
}

/**
 * Retrieve and decrypt user's key pair
 */
export async function retrieveKeyPair(userId, password) {
  const db = await initDB();
  
  const storedKeys = await db.get(KEY_STORE, userId);
  
  if (!storedKeys) {
    throw new Error('No keys found for this user');
  }
  
  // Derive storage key
  const salt = new Uint8Array(storedKeys.salt);
  const storageKey = await deriveStorageKey(password, salt);
  
  try {
    // Decrypt private keys
    const encryptionPrivateKeyJwk = await decryptPrivateKey(storedKeys.encryptionKey, storageKey);
    const signingPrivateKeyJwk = await decryptPrivateKey(storedKeys.signingKey, storageKey);
    
    // Import private keys back to CryptoKey objects
    const encryptionPrivateKey = await crypto.subtle.importKey(
      'jwk',
      encryptionPrivateKeyJwk,
      { name: 'ECDH', namedCurve: 'P-256' },
      true,
      ['deriveKey', 'deriveBits']
    );
    
    const signingPrivateKey = await crypto.subtle.importKey(
      'jwk',
      signingPrivateKeyJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign']
    );

    return {
      encryptionPrivateKey,
      signingPrivateKey
    };
  } catch (error) {
    console.error('Failed to decrypt keys:', error);
    throw new Error('Invalid password or corrupted keys');
  }
}

/**
 * Store a session key for a specific conversation
 */
export async function storeSessionKey(conversationId, participantId, sessionKey, metadata = {}) {
  const db = await initDB();
  
  // Export session key
  const exportedKey = await crypto.subtle.exportKey('raw', sessionKey);
  
  await db.put(SESSION_STORE, {
    id: conversationId,
    participantId,
    key: Array.from(new Uint8Array(exportedKey)),
    createdAt: Date.now(),
    expiresAt: Date.now() + (24 * 60 * 60 * 1000), // 24 hours
    ...metadata
  });

  console.log('🔑 Session key stored for conversation');
}

/**
 * Retrieve session key for a conversation
 */
export async function retrieveSessionKey(conversationId) {
  const db = await initDB();
  
  const storedSession = await db.get(SESSION_STORE, conversationId);
  
  if (!storedSession) {
    return null;
  }
  
  // Check expiry
  if (storedSession.expiresAt < Date.now()) {
    await db.delete(SESSION_STORE, conversationId);
    return null;
  }
  
  // Import session key
  const keyData = new Uint8Array(storedSession.key);
  const sessionKey = await crypto.subtle.importKey(
    'raw',
    keyData,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );

  return {
    key: sessionKey,
    participantId: storedSession.participantId,
    createdAt: storedSession.createdAt
  };
}

/**
 * Delete all stored keys (for logout or account deletion)
 */
export async function clearAllKeys() {
  const db = await initDB();
  await db.clear(KEY_STORE);
  await db.clear(SESSION_STORE);
  console.log('🗑️ All stored keys cleared');
}

/**
 * Delete specific session key
 */
export async function deleteSessionKey(conversationId) {
  const db = await initDB();
  await db.delete(SESSION_STORE, conversationId);
}

/**
 * Check if user has stored keys
 */
export async function hasStoredKeys(userId) {
  const db = await initDB();
  const keys = await db.get(KEY_STORE, userId);
  return !!keys;
}

/**
 * Get all session keys for a user (for key rotation)
 */
export async function getAllSessionKeys() {
  const db = await initDB();
  return db.getAll(SESSION_STORE);
}

