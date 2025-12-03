/**
 * Key Exchange Protocol
 * Custom ECDH key exchange with digital signatures
 * 
 * Protocol Flow:
 * 1. Initiator generates ephemeral ECDH key pair
 * 2. Initiator signs ephemeral public key with their signing key
 * 3. Server relays { ephemeralPubKey, signature } to responder
 * 4. Responder verifies signature using initiator's public signing key
 * 5. Responder generates their ephemeral ECDH key pair
 * 6. Responder signs their ephemeral public key
 * 7. Both parties derive shared secret using ECDH
 * 8. Session key derived using HKDF with SHA-256
 * 9. Key confirmation message exchanged (hash of derived key)
 * 
 * This prevents MITM attacks because:
 * - Ephemeral keys are signed with verified identity keys
 * - Without the private signing key, attacker cannot forge signatures
 * - Key confirmation verifies both parties derived the same key
 */

import { generateEphemeralKeyPair, exportPublicKey, importPublicKey } from './keyGeneration';
import { signData, verifySignature } from './signatures';

/**
 * Generate a random nonce for replay protection
 */
export function generateNonce() {
  const nonce = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(nonce).map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Initiator: Start key exchange
 * Generates ephemeral key pair and signs it
 */
export async function initiateKeyExchange(signingPrivateKey) {
  // Generate ephemeral ECDH key pair for this exchange
  const ephemeralKeyPair = await generateEphemeralKeyPair();
  
  // Export public key for sending
  const ephemeralPublicKeyJwk = await exportPublicKey(ephemeralKeyPair.publicKey);
  
  // Generate nonce for replay protection
  const nonce = generateNonce();
  const timestamp = Date.now();
  
  // Create data to sign (public key + nonce + timestamp)
  const dataToSign = JSON.stringify({
    ephemeralPublicKey: ephemeralPublicKeyJwk,
    nonce,
    timestamp,
    type: 'key_exchange_init'
  });
  
  // Sign with our signing key
  const signature = await signData(dataToSign, signingPrivateKey);
  
  return {
    ephemeralKeyPair, // Keep private key locally
    ephemeralPublicKey: ephemeralPublicKeyJwk,
    signature,
    nonce,
    timestamp
  };
}

/**
 * Responder: Respond to key exchange
 * Verifies initiator's signature, generates own ephemeral key, derives shared secret
 */
export async function respondToKeyExchange(
  initiatorData,
  initiatorSigningPublicKey,
  ownSigningPrivateKey
) {
  // Verify initiator's signature
  const dataToVerify = JSON.stringify({
    ephemeralPublicKey: initiatorData.ephemeralPublicKey,
    nonce: initiatorData.nonce,
    timestamp: initiatorData.timestamp,
    type: 'key_exchange_init'
  });
  
  const isValid = await verifySignature(dataToVerify, initiatorData.signature, initiatorSigningPublicKey);
  
  if (!isValid) {
    throw new Error('Invalid signature from initiator - possible MITM attack!');
  }
  
  // Verify timestamp is within acceptable range (5 minutes)
  const TIMESTAMP_TOLERANCE = 5 * 60 * 1000;
  if (Math.abs(Date.now() - initiatorData.timestamp) > TIMESTAMP_TOLERANCE) {
    throw new Error('Key exchange timestamp is too old - possible replay attack!');
  }
  
  // Generate our ephemeral key pair
  const ephemeralKeyPair = await generateEphemeralKeyPair();
  const ephemeralPublicKeyJwk = await exportPublicKey(ephemeralKeyPair.publicKey);
  
  // Generate our nonce
  const nonce = generateNonce();
  const timestamp = Date.now();
  
  // Sign our ephemeral public key
  const dataToSign = JSON.stringify({
    ephemeralPublicKey: ephemeralPublicKeyJwk,
    initiatorNonce: initiatorData.nonce,
    responderNonce: nonce,
    timestamp,
    type: 'key_exchange_response'
  });
  
  const signature = await signData(dataToSign, ownSigningPrivateKey);
  
  // Derive shared secret using ECDH
  const initiatorPublicKey = await importPublicKey(initiatorData.ephemeralPublicKey, 'ECDH');
  const sharedSecret = await deriveSharedSecret(ephemeralKeyPair.privateKey, initiatorPublicKey);
  
  // Derive session key using HKDF
  const sessionKey = await deriveSessionKey(
    sharedSecret,
    initiatorData.nonce,
    nonce
  );
  
  // Generate key confirmation hash
  const keyConfirmationHash = await generateKeyConfirmation(sessionKey, initiatorData.nonce, nonce);
  
  return {
    ephemeralPublicKey: ephemeralPublicKeyJwk,
    signature,
    nonce,
    timestamp,
    sessionKey,
    keyConfirmationHash
  };
}

/**
 * Initiator: Complete key exchange after receiving responder's data
 */
export async function completeKeyExchange(
  ownEphemeralPrivateKey,
  responderData,
  responderSigningPublicKey,
  initiatorNonce
) {
  // Verify responder's signature
  const dataToVerify = JSON.stringify({
    ephemeralPublicKey: responderData.ephemeralPublicKey,
    initiatorNonce: initiatorNonce,
    responderNonce: responderData.nonce,
    timestamp: responderData.timestamp,
    type: 'key_exchange_response'
  });
  
  const isValid = await verifySignature(dataToVerify, responderData.signature, responderSigningPublicKey);
  
  if (!isValid) {
    throw new Error('Invalid signature from responder - possible MITM attack!');
  }
  
  // Verify timestamp
  const TIMESTAMP_TOLERANCE = 5 * 60 * 1000;
  if (Math.abs(Date.now() - responderData.timestamp) > TIMESTAMP_TOLERANCE) {
    throw new Error('Key exchange response timestamp is too old - possible replay attack!');
  }
  
  // Derive shared secret using ECDH
  const responderPublicKey = await importPublicKey(responderData.ephemeralPublicKey, 'ECDH');
  const sharedSecret = await deriveSharedSecret(ownEphemeralPrivateKey, responderPublicKey);
  
  // Derive session key using HKDF
  const sessionKey = await deriveSessionKey(
    sharedSecret,
    initiatorNonce,
    responderData.nonce
  );
  
  // Generate key confirmation hash
  const keyConfirmationHash = await generateKeyConfirmation(sessionKey, initiatorNonce, responderData.nonce);
  
  return {
    sessionKey,
    keyConfirmationHash
  };
}

/**
 * Derive shared secret using ECDH
 */
async function deriveSharedSecret(privateKey, publicKey) {
  return crypto.subtle.deriveBits(
    {
      name: 'ECDH',
      public: publicKey
    },
    privateKey,
    256 // 256 bits = 32 bytes
  );
}

/**
 * Derive session key from shared secret using HKDF
 */
async function deriveSessionKey(sharedSecret, initiatorNonce, responderNonce) {
  // Import shared secret as a key for HKDF
  const sharedSecretKey = await crypto.subtle.importKey(
    'raw',
    sharedSecret,
    'HKDF',
    false,
    ['deriveKey']
  );
  
  // Combine nonces for salt
  const encoder = new TextEncoder();
  const salt = encoder.encode(initiatorNonce + responderNonce);
  const info = encoder.encode('SecureVault-SessionKey-v1');
  
  // Derive AES-256-GCM key using HKDF with SHA-256
  const sessionKey = await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: salt,
      info: info
    },
    sharedSecretKey,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
  
  console.log('🔐 Session key derived using HKDF with SHA-256');
  return sessionKey;
}

/**
 * Generate key confirmation hash
 * Both parties should get the same hash if they derived the same key
 */
async function generateKeyConfirmation(sessionKey, initiatorNonce, responderNonce) {
  // Export key to raw bytes
  const keyBytes = await crypto.subtle.exportKey('raw', sessionKey);
  
  // Create confirmation data
  const encoder = new TextEncoder();
  const confirmationData = new Uint8Array([
    ...new Uint8Array(keyBytes),
    ...encoder.encode(initiatorNonce),
    ...encoder.encode(responderNonce),
    ...encoder.encode('KEY_CONFIRMATION')
  ]);
  
  // Hash it
  const hashBuffer = await crypto.subtle.digest('SHA-256', confirmationData);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Verify key confirmation hashes match
 */
export function verifyKeyConfirmation(ownHash, otherHash) {
  if (ownHash !== otherHash) {
    throw new Error('Key confirmation failed - session keys do not match! Possible MITM attack!');
  }
  console.log('✅ Key confirmation successful - secure channel established');
  return true;
}

