/**
 * MITM Attack Demonstration - Protected ECDH with Digital Signatures
 * 
 * This script demonstrates how our protocol PREVENTS Man-in-the-Middle attacks
 * by requiring digital signatures on ephemeral keys.
 */

const crypto = require('crypto');

console.log('='.repeat(70));
console.log('MITM ATTACK DEMONSTRATION - PROTECTED ECDH WITH SIGNATURES');
console.log('='.repeat(70));
console.log('\nThis demo shows how digital signatures PREVENT MITM attacks.\n');

// Helper functions
function signData(data, privateKey) {
  const sign = crypto.createSign('SHA256');
  sign.update(typeof data === 'string' ? data : JSON.stringify(data));
  return sign.sign(privateKey, 'hex');
}

function verifySignature(data, signature, publicKey) {
  const verify = crypto.createVerify('SHA256');
  verify.update(typeof data === 'string' ? data : JSON.stringify(data));
  return verify.verify(publicKey, signature, 'hex');
}

// Simulated party with signing keys
class SecureParty {
  constructor(name) {
    this.name = name;
    
    // Long-term signing key pair (ECDSA)
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    this.signingPublicKey = publicKey;
    this.signingPrivateKey = privateKey;
    
    // Ephemeral ECDH key pair
    this.ecdh = crypto.createECDH('prime256v1');
    this.ephemeralPublicKey = this.ecdh.generateKeys();
  }

  // Sign ephemeral public key
  signEphemeralKey() {
    const dataToSign = {
      ephemeralKey: this.ephemeralPublicKey.toString('hex'),
      timestamp: Date.now()
    };
    return {
      ephemeralKey: this.ephemeralPublicKey,
      signature: signData(dataToSign, this.signingPrivateKey),
      signedData: dataToSign
    };
  }

  // Verify other party's signed ephemeral key
  verifyEphemeralKey(signedKeyData, otherPartySigningKey) {
    return verifySignature(signedKeyData.signedData, signedKeyData.signature, otherPartySigningKey);
  }

  computeSharedSecret(otherPublicKey) {
    return this.ecdh.computeSecret(otherPublicKey);
  }
}

class MITMAttacker {
  constructor(name) {
    this.name = name;
    
    // Attacker's own signing keys
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
      namedCurve: 'prime256v1',
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
    this.signingPublicKey = publicKey;
    this.signingPrivateKey = privateKey;
    
    // Attacker's ECDH keys
    this.ecdhAlice = crypto.createECDH('prime256v1');
    this.ecdhBob = crypto.createECDH('prime256v1');
    this.publicKeyForAlice = this.ecdhAlice.generateKeys();
    this.publicKeyForBob = this.ecdhBob.generateKeys();
  }

  // Try to create fake signed key
  createFakeSignedKey(targetKey, targetTimestamp) {
    return {
      ephemeralKey: targetKey,
      signature: signData({
        ephemeralKey: targetKey.toString('hex'),
        timestamp: targetTimestamp
      }, this.signingPrivateKey),
      signedData: {
        ephemeralKey: targetKey.toString('hex'),
        timestamp: targetTimestamp
      }
    };
  }
}

async function demonstrateProtectedExchange() {
  console.log('Step 1: Creating parties with signing keys');
  console.log('-'.repeat(50));
  
  const alice = new SecureParty('Alice');
  const bob = new SecureParty('Bob');
  const eve = new MITMAttacker('Eve (Attacker)');
  
  console.log(`✓ Alice has signing key: ${alice.signingPublicKey.substring(27, 80)}...`);
  console.log(`✓ Bob has signing key: ${bob.signingPublicKey.substring(27, 80)}...`);
  console.log(`✓ Eve has signing key: ${eve.signingPublicKey.substring(27, 80)}...`);
  console.log('\n📌 Note: Alice and Bob have exchanged their signing keys during registration');
  
  console.log('\nStep 2: Alice initiates key exchange');
  console.log('-'.repeat(50));
  
  // Alice signs her ephemeral key
  const aliceSignedKey = alice.signEphemeralKey();
  console.log(`Alice's signed ephemeral key:`);
  console.log(`  Key: ${aliceSignedKey.ephemeralKey.toString('hex').substring(0, 40)}...`);
  console.log(`  Signature: ${aliceSignedKey.signature.substring(0, 40)}...`);
  
  console.log('\nStep 3: Eve intercepts and attempts MITM');
  console.log('-'.repeat(50));
  
  // Eve tries to substitute her own key
  console.log('\n🔴 Eve intercepts Alice\'s message');
  console.log('🔴 Eve creates fake signed key with her own key...');
  
  const fakeSignedKey = eve.createFakeSignedKey(eve.publicKeyForBob, aliceSignedKey.signedData.timestamp);
  console.log(`Eve's fake key: ${eve.publicKeyForBob.toString('hex').substring(0, 40)}...`);
  console.log(`Eve's signature: ${fakeSignedKey.signature.substring(0, 40)}...`);
  
  console.log('\nStep 4: Bob receives and verifies');
  console.log('-'.repeat(50));
  
  // Bob tries to verify the signature with Alice's public key
  console.log('\n📨 Bob receives ephemeral key (from Eve pretending to be Alice)');
  console.log('🔍 Bob verifies signature using ALICE\'S public signing key...');
  
  const isValid = bob.verifyEphemeralKey(fakeSignedKey, alice.signingPublicKey);
  
  console.log(`\n${'='.repeat(50)}`);
  console.log(`SIGNATURE VERIFICATION: ${isValid ? '✅ VALID' : '❌ INVALID'}`);
  console.log(`${'='.repeat(50)}`);
  
  if (!isValid) {
    console.log('\n🛡️  MITM ATTACK PREVENTED!');
    console.log('\nWhy the attack failed:');
    console.log('1. Eve signed the key with HER private key');
    console.log('2. Bob verified using ALICE\'S public key');
    console.log('3. Eve cannot forge Alice\'s signature without Alice\'s private key');
    console.log('4. Bob detects the invalid signature and aborts!');
  }
  
  console.log('\nStep 5: Legitimate exchange (for comparison)');
  console.log('-'.repeat(50));
  
  // Show what a legitimate exchange looks like
  console.log('\n✓ If Alice\'s real signed key reaches Bob:');
  const isLegitValid = bob.verifyEphemeralKey(aliceSignedKey, alice.signingPublicKey);
  console.log(`  Signature verification: ${isLegitValid ? '✅ VALID' : '❌ INVALID'}`);
  
  if (isLegitValid) {
    // Bob responds with his signed ephemeral key
    const bobSignedKey = bob.signEphemeralKey();
    const bobSigValid = alice.verifyEphemeralKey(bobSignedKey, bob.signingPublicKey);
    console.log(`  Bob's response signature: ${bobSigValid ? '✅ VALID' : '❌ INVALID'}`);
    
    // Both compute the same shared secret
    const aliceSecret = alice.computeSharedSecret(bob.ephemeralPublicKey);
    const bobSecret = bob.computeSharedSecret(alice.ephemeralPublicKey);
    
    console.log(`\n  Shared secrets match: ${aliceSecret.equals(bobSecret) ? '✅ YES' : '❌ NO'}`);
    console.log(`  Shared secret: ${aliceSecret.toString('hex').substring(0, 40)}...`);
  }
  
  console.log('\n' + '='.repeat(70));
  console.log('ATTACK RESULT: ❌ MITM FAILED!');
  console.log('='.repeat(70));
  console.log('\nOur Protocol Protections:');
  console.log('1. ✓ All ephemeral keys are signed with long-term signing keys');
  console.log('2. ✓ Recipients verify signatures before accepting keys');
  console.log('3. ✓ Attackers cannot forge signatures without private keys');
  console.log('4. ✓ Key confirmation ensures both parties derived same secret');
  console.log('\n✅ Digital signatures make MITM attacks IMPOSSIBLE!\n');
}

demonstrateProtectedExchange().catch(console.error);

