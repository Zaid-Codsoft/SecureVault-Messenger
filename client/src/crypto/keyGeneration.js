/**
 * Key Generation Module
 * Generates ECC P-256 key pairs for encryption (ECDH) and signing (ECDSA)
 * 
 * Uses Web Crypto API (SubtleCrypto) as required
 * Private keys NEVER leave the client device
 */

/**
 * Generate ECC P-256 key pair for ECDH key exchange
 * Used to derive shared secrets for message encryption
 */
export async function generateEncryptionKeyPair() {
  const keyPair = await crypto.subtle.generateKey(
    {
      name: 'ECDH',
      namedCurve: 'P-256' // NIST P-256 curve as required
    },
    true, // extractable (needed for export)
    ['deriveKey', 'deriveBits']
  );

  console.log('🔑 Generated ECDH key pair for encryption');
  return keyPair;
}

/**
 * Generate ECC P-256 key pair for ECDSA digital signatures
 * Used to authenticate messages and prevent MITM attacks
 */
export async function generateSigningKeyPair() {
  const keyPair = await crypto.subtle.generateKey(
    {
      name: 'ECDSA',
      namedCurve: 'P-256' // NIST P-256 curve as required
    },
    true, // extractable
    ['sign', 'verify']
  );

  console.log('🔏 Generated ECDSA key pair for signing');
  return keyPair;
}

/**
 * Generate both key pairs for a new user
 */
export async function generateUserKeyPairs() {
  const encryptionKeyPair = await generateEncryptionKeyPair();
  const signingKeyPair = await generateSigningKeyPair();

  return {
    encryptionKeyPair,
    signingKeyPair
  };
}

/**
 * Export public key to JWK format for sharing with server
 */
export async function exportPublicKey(publicKey) {
  const jwk = await crypto.subtle.exportKey('jwk', publicKey);
  return JSON.stringify(jwk);
}

/**
 * Import public key from JWK format (received from server)
 */
export async function importPublicKey(jwkString, keyType = 'ECDH') {
  const jwk = JSON.parse(jwkString);
  
  if (keyType === 'ECDH') {
    return crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'ECDH', namedCurve: 'P-256' },
      true,
      []
    );
  } else if (keyType === 'ECDSA') {
    return crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['verify']
    );
  }
  
  throw new Error('Unknown key type');
}

/**
 * Generate a key fingerprint for verification
 * Users can compare fingerprints to verify identity
 */
export async function generateKeyFingerprint(publicKey) {
  const jwk = await crypto.subtle.exportKey('jwk', publicKey);
  const keyData = JSON.stringify(jwk);
  const encoder = new TextEncoder();
  
  const hashBuffer = await crypto.subtle.digest('SHA-256', encoder.encode(keyData));
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  
  // Format as hex string in groups of 4
  const hexString = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
  const formatted = hexString.match(/.{1,4}/g).join(' ').toUpperCase();
  
  return formatted;
}

/**
 * Generate ephemeral ECDH key pair for key exchange
 * These are single-use keys for forward secrecy
 */
export async function generateEphemeralKeyPair() {
  return crypto.subtle.generateKey(
    {
      name: 'ECDH',
      namedCurve: 'P-256'
    },
    true,
    ['deriveKey', 'deriveBits']
  );
}

/**
 * Get public keys formatted for server storage
 */
export async function getPublicKeysForServer(keyPairs) {
  const encryptionPubKey = await exportPublicKey(keyPairs.encryptionKeyPair.publicKey);
  const signingPubKey = await exportPublicKey(keyPairs.signingKeyPair.publicKey);
  const fingerprint = await generateKeyFingerprint(keyPairs.signingKeyPair.publicKey);

  return {
    publicKeys: {
      encryptionKey: encryptionPubKey,
      signingKey: signingPubKey
    },
    keyFingerprint: fingerprint
  };
}

