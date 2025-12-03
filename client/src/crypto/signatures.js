/**
 * Digital Signatures Module
 * ECDSA signatures for message authentication and MITM prevention
 * 
 * Every message and key exchange is signed to prove:
 * 1. The message came from the claimed sender
 * 2. The message hasn't been tampered with
 * 3. The sender cannot deny sending the message (non-repudiation)
 */

import { importPublicKey } from './keyGeneration';

/**
 * Sign data with ECDSA private key
 * Returns Base64-encoded signature
 */
export async function signData(data, privateKey) {
  const encoder = new TextEncoder();
  const dataBuffer = encoder.encode(typeof data === 'string' ? data : JSON.stringify(data));
  
  const signature = await crypto.subtle.sign(
    {
      name: 'ECDSA',
      hash: { name: 'SHA-256' }
    },
    privateKey,
    dataBuffer
  );
  
  return arrayBufferToBase64(signature);
}

/**
 * Verify ECDSA signature
 * Returns true if signature is valid
 */
export async function verifySignature(data, signatureBase64, publicKey) {
  try {
    const encoder = new TextEncoder();
    const dataBuffer = encoder.encode(typeof data === 'string' ? data : JSON.stringify(data));
    const signature = base64ToArrayBuffer(signatureBase64);
    
    // If publicKey is a string (JWK), import it first
    let key = publicKey;
    if (typeof publicKey === 'string') {
      key = await importPublicKey(publicKey, 'ECDSA');
    }
    
    const isValid = await crypto.subtle.verify(
      {
        name: 'ECDSA',
        hash: { name: 'SHA-256' }
      },
      key,
      signature,
      dataBuffer
    );
    
    return isValid;
  } catch (error) {
    console.error('Signature verification failed:', error);
    return false;
  }
}

/**
 * Create a signed message package
 * Includes message, timestamp, nonce, and signature
 */
export async function createSignedMessage(message, signingPrivateKey, sequenceNumber) {
  const messageId = generateMessageId();
  const nonce = generateNonce();
  const timestamp = Date.now();
  
  // Create message package to sign
  const messagePackage = {
    content: message,
    messageId,
    nonce,
    timestamp,
    sequenceNumber
  };
  
  // Sign the message package
  const signature = await signData(messagePackage, signingPrivateKey);
  
  return {
    ...messagePackage,
    signature
  };
}

/**
 * Verify a signed message
 * Checks signature, timestamp, and nonce
 */
export async function verifySignedMessage(signedMessage, senderPublicKey, processedNonces = new Set()) {
  const { signature, ...messageData } = signedMessage;
  
  // Verify signature
  const isSignatureValid = await verifySignature(messageData, signature, senderPublicKey);
  
  if (!isSignatureValid) {
    return {
      valid: false,
      error: 'INVALID_SIGNATURE',
      message: 'Signature verification failed - message may have been tampered with!'
    };
  }
  
  // Check timestamp (reject messages older than 5 minutes)
  const TIMESTAMP_TOLERANCE = 5 * 60 * 1000;
  if (Math.abs(Date.now() - signedMessage.timestamp) > TIMESTAMP_TOLERANCE) {
    return {
      valid: false,
      error: 'INVALID_TIMESTAMP',
      message: 'Message timestamp is outside acceptable range - possible replay attack!'
    };
  }
  
  // Check for replay (duplicate nonce)
  if (processedNonces.has(signedMessage.nonce)) {
    return {
      valid: false,
      error: 'REPLAY_DETECTED',
      message: 'Duplicate nonce detected - replay attack!'
    };
  }
  
  return {
    valid: true,
    messageData
  };
}

/**
 * Sign file metadata
 */
export async function signFileMetadata(fileHash, fileName, fileSize, signingPrivateKey) {
  const metadata = {
    fileHash,
    fileName,
    fileSize,
    timestamp: Date.now()
  };
  
  const signature = await signData(metadata, signingPrivateKey);
  
  return {
    ...metadata,
    signature
  };
}

// Helper functions
function generateMessageId() {
  const timestamp = Date.now().toString(36);
  const randomPart = crypto.getRandomValues(new Uint8Array(8));
  const randomHex = Array.from(randomPart).map(b => b.toString(16).padStart(2, '0')).join('');
  return `msg_${timestamp}_${randomHex}`;
}

function generateNonce() {
  const nonce = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(nonce).map(b => b.toString(16).padStart(2, '0')).join('');
}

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

