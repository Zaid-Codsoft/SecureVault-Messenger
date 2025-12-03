/**
 * Replay Attack Demonstration
 * 
 * This script demonstrates replay attack attempts and how our protocol
 * detects and prevents them using nonces, timestamps, and sequence numbers.
 */

const crypto = require('crypto');

console.log('='.repeat(70));
console.log('REPLAY ATTACK DEMONSTRATION');
console.log('='.repeat(70));
console.log('\nThis demo shows how our protocol detects and prevents replay attacks.\n');

// Simulated message database (like our server)
class MessageStore {
  constructor() {
    this.processedMessageIds = new Set();
    this.processedNonces = new Set();
    this.lastSequenceByUser = {};
    this.TIMESTAMP_TOLERANCE = 5 * 60 * 1000; // 5 minutes
  }

  validateMessage(message) {
    const errors = [];

    // Check 1: Message ID uniqueness
    if (this.processedMessageIds.has(message.messageId)) {
      errors.push('REPLAY_DETECTED: Duplicate message ID');
    }

    // Check 2: Nonce uniqueness
    if (this.processedNonces.has(message.nonce)) {
      errors.push('REPLAY_DETECTED: Duplicate nonce');
    }

    // Check 3: Timestamp freshness
    const timeDiff = Date.now() - message.timestamp;
    if (Math.abs(timeDiff) > this.TIMESTAMP_TOLERANCE) {
      errors.push(`INVALID_TIMESTAMP: Message is ${Math.abs(timeDiff / 1000).toFixed(0)}s ${timeDiff > 0 ? 'old' : 'in future'}`);
    }

    // Check 4: Sequence number (detect out-of-order/replay)
    const lastSeq = this.lastSequenceByUser[message.senderId] || 0;
    if (message.sequenceNumber <= lastSeq) {
      errors.push(`SEQUENCE_ERROR: Expected > ${lastSeq}, got ${message.sequenceNumber}`);
    }

    return {
      valid: errors.length === 0,
      errors
    };
  }

  processMessage(message) {
    const validation = this.validateMessage(message);
    
    if (validation.valid) {
      this.processedMessageIds.add(message.messageId);
      this.processedNonces.add(message.nonce);
      this.lastSequenceByUser[message.senderId] = message.sequenceNumber;
    }

    return validation;
  }
}

// Generate a valid message
function createMessage(senderId, content, sequenceNumber) {
  return {
    messageId: `msg_${Date.now().toString(36)}_${crypto.randomBytes(8).toString('hex')}`,
    nonce: crypto.randomBytes(16).toString('hex'),
    timestamp: Date.now(),
    sequenceNumber,
    senderId,
    content
  };
}

async function demonstrateReplayAttacks() {
  const store = new MessageStore();
  const senderId = 'user_alice';

  console.log('Step 1: Sending legitimate messages');
  console.log('-'.repeat(50));

  // Send legitimate messages
  const msg1 = createMessage(senderId, 'Hello!', 1);
  const result1 = store.processMessage(msg1);
  console.log(`\n✅ Message 1: "${msg1.content}"`);
  console.log(`   ID: ${msg1.messageId.substring(0, 30)}...`);
  console.log(`   Nonce: ${msg1.nonce.substring(0, 20)}...`);
  console.log(`   Timestamp: ${new Date(msg1.timestamp).toISOString()}`);
  console.log(`   Sequence: ${msg1.sequenceNumber}`);
  console.log(`   Result: ${result1.valid ? '✅ Accepted' : '❌ Rejected'}`);

  await new Promise(r => setTimeout(r, 100));

  const msg2 = createMessage(senderId, 'How are you?', 2);
  const result2 = store.processMessage(msg2);
  console.log(`\n✅ Message 2: "${msg2.content}"`);
  console.log(`   ID: ${msg2.messageId.substring(0, 30)}...`);
  console.log(`   Sequence: ${msg2.sequenceNumber}`);
  console.log(`   Result: ${result2.valid ? '✅ Accepted' : '❌ Rejected'}`);

  console.log('\n\nStep 2: Attacker captures and replays messages');
  console.log('-'.repeat(50));

  // Attack 1: Exact replay of message
  console.log('\n🔴 ATTACK 1: Exact replay of captured message');
  console.log('   Attacker resends msg1 exactly as captured...');
  const replay1 = store.processMessage(msg1);
  console.log(`   Result: ${replay1.valid ? '✅ Accepted' : '❌ REJECTED'}`);
  if (!replay1.valid) {
    replay1.errors.forEach(e => console.log(`   ⚠️  ${e}`));
  }

  // Attack 2: Replay with same nonce but different message ID
  console.log('\n🔴 ATTACK 2: New message ID but same nonce');
  const attackMsg2 = {
    ...msg1,
    messageId: `msg_${Date.now().toString(36)}_${crypto.randomBytes(8).toString('hex')}`,
    content: 'Transfer $1000 to attacker'
  };
  console.log('   Attacker creates new ID but reuses nonce...');
  const replay2 = store.processMessage(attackMsg2);
  console.log(`   Result: ${replay2.valid ? '✅ Accepted' : '❌ REJECTED'}`);
  if (!replay2.valid) {
    replay2.errors.forEach(e => console.log(`   ⚠️  ${e}`));
  }

  // Attack 3: Old timestamp
  console.log('\n🔴 ATTACK 3: Message with old timestamp');
  const attackMsg3 = {
    messageId: `msg_${Date.now().toString(36)}_${crypto.randomBytes(8).toString('hex')}`,
    nonce: crypto.randomBytes(16).toString('hex'),
    timestamp: Date.now() - (10 * 60 * 1000), // 10 minutes ago
    sequenceNumber: 3,
    senderId,
    content: 'Delete all files'
  };
  console.log('   Attacker sends message with 10-minute-old timestamp...');
  const replay3 = store.processMessage(attackMsg3);
  console.log(`   Result: ${replay3.valid ? '✅ Accepted' : '❌ REJECTED'}`);
  if (!replay3.valid) {
    replay3.errors.forEach(e => console.log(`   ⚠️  ${e}`));
  }

  // Attack 4: Out of sequence
  console.log('\n🔴 ATTACK 4: Out-of-sequence message');
  const attackMsg4 = {
    messageId: `msg_${Date.now().toString(36)}_${crypto.randomBytes(8).toString('hex')}`,
    nonce: crypto.randomBytes(16).toString('hex'),
    timestamp: Date.now(),
    sequenceNumber: 1, // Should be 3
    senderId,
    content: 'Malicious command'
  };
  console.log('   Attacker sends message with sequence=1 (last accepted was 2)...');
  const replay4 = store.processMessage(attackMsg4);
  console.log(`   Result: ${replay4.valid ? '✅ Accepted' : '❌ REJECTED'}`);
  if (!replay4.valid) {
    replay4.errors.forEach(e => console.log(`   ⚠️  ${e}`));
  }

  // Attack 5: Future timestamp
  console.log('\n🔴 ATTACK 5: Message with future timestamp');
  const attackMsg5 = {
    messageId: `msg_${Date.now().toString(36)}_${crypto.randomBytes(8).toString('hex')}`,
    nonce: crypto.randomBytes(16).toString('hex'),
    timestamp: Date.now() + (10 * 60 * 1000), // 10 minutes in future
    sequenceNumber: 3,
    senderId,
    content: 'Scheduled attack'
  };
  console.log('   Attacker sends message with future timestamp...');
  const replay5 = store.processMessage(attackMsg5);
  console.log(`   Result: ${replay5.valid ? '✅ Accepted' : '❌ REJECTED'}`);
  if (!replay5.valid) {
    replay5.errors.forEach(e => console.log(`   ⚠️  ${e}`));
  }

  console.log('\n\nStep 3: Legitimate message after attacks');
  console.log('-'.repeat(50));

  const msg3 = createMessage(senderId, 'I am fine, thanks!', 3);
  const result3 = store.processMessage(msg3);
  console.log(`\n✅ Message 3: "${msg3.content}"`);
  console.log(`   Sequence: ${msg3.sequenceNumber}`);
  console.log(`   Result: ${result3.valid ? '✅ Accepted' : '❌ Rejected'}`);

  console.log('\n' + '='.repeat(70));
  console.log('REPLAY ATTACK RESULTS SUMMARY');
  console.log('='.repeat(70));
  console.log('\n| Attack Type              | Result    | Detection Method         |');
  console.log('|--------------------------|-----------|--------------------------|');
  console.log('| Exact message replay     | BLOCKED   | Duplicate message ID     |');
  console.log('| Reused nonce             | BLOCKED   | Duplicate nonce          |');
  console.log('| Old timestamp            | BLOCKED   | Timestamp validation     |');
  console.log('| Out-of-sequence          | BLOCKED   | Sequence number check    |');
  console.log('| Future timestamp         | BLOCKED   | Timestamp validation     |');
  console.log('\n✅ All replay attacks were successfully detected and blocked!\n');

  console.log('Our Protocol Protections:');
  console.log('1. ✓ Unique message IDs (cryptographically random)');
  console.log('2. ✓ Random nonces that cannot be reused');
  console.log('3. ✓ Timestamp validation (5-minute tolerance)');
  console.log('4. ✓ Sequence numbers to detect replay/reorder');
  console.log('5. ✓ Server-side tracking of processed messages\n');
}

demonstrateReplayAttacks().catch(console.error);

