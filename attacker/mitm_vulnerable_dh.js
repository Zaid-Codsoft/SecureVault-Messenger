/**
 * MITM Attack Demonstration - Vulnerable Diffie-Hellman
 * 
 * This script demonstrates how a Man-in-the-Middle attack succeeds
 * when Diffie-Hellman key exchange is done WITHOUT digital signatures.
 * 
 * WARNING: This is for educational purposes only!
 */

const crypto = require('crypto');

console.log('='.repeat(70));
console.log('MITM ATTACK DEMONSTRATION - VULNERABLE DIFFIE-HELLMAN');
console.log('='.repeat(70));
console.log('\nThis demo shows how MITM attacks succeed without digital signatures.\n');

// Simulated parties
class Party {
  constructor(name) {
    this.name = name;
    this.ecdh = crypto.createECDH('prime256v1');
    this.publicKey = this.ecdh.generateKeys();
  }

  computeSharedSecret(otherPublicKey) {
    return this.ecdh.computeSecret(otherPublicKey);
  }
}

class Attacker {
  constructor(name) {
    this.name = name;
    // Attacker creates TWO key pairs - one for each victim
    this.ecdhAlice = crypto.createECDH('prime256v1');
    this.ecdhBob = crypto.createECDH('prime256v1');
    this.publicKeyForAlice = this.ecdhAlice.generateKeys();
    this.publicKeyForBob = this.ecdhBob.generateKeys();
  }
}

// Run the demonstration
async function demonstrateMITM() {
  console.log('Step 1: Creating parties');
  console.log('-'.repeat(50));
  
  const alice = new Party('Alice');
  const bob = new Party('Bob');
  const eve = new Attacker('Eve (Attacker)');
  
  console.log(`✓ Alice generated public key: ${alice.publicKey.toString('hex').substring(0, 32)}...`);
  console.log(`✓ Bob generated public key: ${bob.publicKey.toString('hex').substring(0, 32)}...`);
  console.log(`✓ Eve generated key for Alice: ${eve.publicKeyForAlice.toString('hex').substring(0, 32)}...`);
  console.log(`✓ Eve generated key for Bob: ${eve.publicKeyForBob.toString('hex').substring(0, 32)}...`);

  console.log('\nStep 2: Key Exchange (Eve intercepts!)');
  console.log('-'.repeat(50));
  
  // Normal flow would be:
  // Alice -> Bob: Alice's public key
  // Bob -> Alice: Bob's public key
  
  // MITM flow:
  console.log('\n🔴 Alice sends her public key to "Bob" (intercepted by Eve)');
  console.log('   Alice ---[PK_Alice]---> Eve (intercepts) ---[PK_Eve1]---> Bob');
  
  console.log('\n🔴 Bob sends his public key to "Alice" (intercepted by Eve)');
  console.log('   Bob ---[PK_Bob]---> Eve (intercepts) ---[PK_Eve2]---> Alice');
  
  // Eve intercepts Alice's key and sends her own to Bob
  // Eve intercepts Bob's key and sends her own to Alice
  
  console.log('\nStep 3: Computing Shared Secrets');
  console.log('-'.repeat(50));
  
  // Alice computes secret with Eve's key (thinking it's Bob)
  const aliceSecret = alice.computeSharedSecret(eve.publicKeyForAlice);
  console.log(`Alice's "shared secret" (with Eve): ${aliceSecret.toString('hex').substring(0, 32)}...`);
  
  // Bob computes secret with Eve's key (thinking it's Alice)
  const bobSecret = bob.computeSharedSecret(eve.publicKeyForBob);
  console.log(`Bob's "shared secret" (with Eve): ${bobSecret.toString('hex').substring(0, 32)}...`);
  
  // Eve computes BOTH secrets
  const eveSecretWithAlice = eve.ecdhAlice.computeSecret(alice.publicKey);
  const eveSecretWithBob = eve.ecdhBob.computeSecret(bob.publicKey);
  
  console.log(`\nEve's secret with Alice: ${eveSecretWithAlice.toString('hex').substring(0, 32)}...`);
  console.log(`Eve's secret with Bob: ${eveSecretWithBob.toString('hex').substring(0, 32)}...`);
  
  console.log('\nStep 4: Verifying MITM Success');
  console.log('-'.repeat(50));
  
  // Verify Eve has the same secrets
  const eveHasAliceSecret = aliceSecret.equals(eveSecretWithAlice);
  const eveHasBobSecret = bobSecret.equals(eveSecretWithBob);
  
  console.log(`\n✅ Eve's secret matches Alice's: ${eveHasAliceSecret ? 'YES!' : 'No'}`);
  console.log(`✅ Eve's secret matches Bob's: ${eveHasBobSecret ? 'YES!' : 'No'}`);
  
  console.log('\nStep 5: Demonstrating Message Interception');
  console.log('-'.repeat(50));
  
  // Alice encrypts a message for "Bob" (actually using key shared with Eve)
  const message = 'Hello Bob! This is a secret message.';
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', aliceSecret.slice(0, 32), iv);
  let encrypted = cipher.update(message, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const authTag = cipher.getAuthTag();
  
  console.log(`\n📨 Alice's message: "${message}"`);
  console.log(`📨 Encrypted: ${encrypted.substring(0, 40)}...`);
  
  // Eve decrypts Alice's message
  const decipher = crypto.createDecipheriv('aes-256-gcm', eveSecretWithAlice.slice(0, 32), iv);
  decipher.setAuthTag(authTag);
  let decrypted = decipher.update(encrypted, 'hex', 'utf8');
  decrypted += decipher.final('utf8');
  
  console.log(`\n🔴 EVE DECRYPTED: "${decrypted}"`);
  
  // Eve can modify the message
  const modifiedMessage = 'Hello Bob! Send me $1000. - Alice';
  const modifiedIv = crypto.randomBytes(12);
  const modifiedCipher = crypto.createCipheriv('aes-256-gcm', eveSecretWithBob.slice(0, 32), modifiedIv);
  let modifiedEncrypted = modifiedCipher.update(modifiedMessage, 'utf8', 'hex');
  modifiedEncrypted += modifiedCipher.final('hex');
  const modifiedAuthTag = modifiedCipher.getAuthTag();
  
  console.log(`\n🔴 Eve modifies message to: "${modifiedMessage}"`);
  
  // Bob decrypts Eve's modified message (thinking it's from Alice)
  const bobDecipher = crypto.createDecipheriv('aes-256-gcm', bobSecret.slice(0, 32), modifiedIv);
  bobDecipher.setAuthTag(modifiedAuthTag);
  let bobDecrypted = bobDecipher.update(modifiedEncrypted, 'hex', 'utf8');
  bobDecrypted += bobDecipher.final('utf8');
  
  console.log(`📨 Bob receives: "${bobDecrypted}"`);
  
  console.log('\n' + '='.repeat(70));
  console.log('ATTACK RESULT: ✅ MITM SUCCESSFUL!');
  console.log('='.repeat(70));
  console.log('\nSummary:');
  console.log('- Eve successfully intercepted the key exchange');
  console.log('- Eve established separate shared secrets with Alice and Bob');
  console.log('- Eve can read ALL messages between Alice and Bob');
  console.log('- Eve can MODIFY messages without detection');
  console.log('\n⚠️  This is why DIGITAL SIGNATURES are required!\n');
}

demonstrateMITM().catch(console.error);

