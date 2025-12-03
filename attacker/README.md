# MITM Attack Demonstration

This directory contains scripts to demonstrate Man-in-the-Middle (MITM) attacks and how the SecureVault system prevents them.

## Overview

The demonstrations show:
1. **Vulnerable DH Key Exchange** - MITM succeeds without digital signatures
2. **Secure ECDH with Signatures** - MITM fails due to signature verification
3. **Replay Attack** - Attempting to replay captured messages
4. **How Our Protocol Prevents These Attacks**

## Scripts

### 1. `mitm_vulnerable_dh.js`
Demonstrates MITM attack on basic Diffie-Hellman without signatures.

### 2. `mitm_protected_ecdh.js`
Shows how digital signatures prevent MITM in our protocol.

### 3. `replay_attack_demo.js`
Demonstrates replay attack detection using nonces and timestamps.

### 4. `intercept_demo.js`
Simulates network interception using a proxy.

## Running the Demonstrations

```bash
# Install dependencies
npm install

# Run vulnerable DH demo (MITM succeeds)
node mitm_vulnerable_dh.js

# Run protected ECDH demo (MITM fails)
node mitm_protected_ecdh.js

# Run replay attack demo
node replay_attack_demo.js
```

## Attack Scenarios

### Scenario 1: MITM on Unsigned DH
```
Alice ----[g^a]----> Eve (Attacker) ----[g^e1]----> Bob
Alice <---[g^e2]---- Eve (Attacker) <----[g^b]---- Bob

Eve computes: K1 = (g^a)^e1 with Alice
              K2 = (g^b)^e2 with Bob

Eve can now decrypt messages from both parties!
```

### Scenario 2: MITM Prevention with Signatures
```
Alice ----[g^a, sign_A(g^a)]----> Eve ----[g^e, sign_E(g^e)]----> Bob
                                         ↓
                              Bob verifies sign_E(g^e)
                              Expected: sign_A(g^e)
                              VERIFICATION FAILS! ❌
```

## Security Analysis

### Why MITM Fails in Our System:

1. **Digital Signatures**: All ephemeral keys are signed with the sender's long-term signing key
2. **Key Verification**: Recipients verify signatures before accepting ephemeral keys
3. **Key Confirmation**: Both parties compute and compare key confirmation hashes
4. **Public Key Distribution**: Public signing keys are registered during account creation

### Replay Attack Prevention:

1. **Unique Message IDs**: Each message has a cryptographically random ID
2. **Nonces**: Random nonces prevent message reuse
3. **Timestamps**: Messages are rejected if too old (>5 minutes)
4. **Sequence Numbers**: Detect out-of-order or missing messages

## Tools Used

- **Node.js crypto module**: For cryptographic operations
- **Custom scripts**: To simulate attacker behavior
- **BurpSuite** (optional): For HTTP/WebSocket interception

## Expected Results

| Attack Type | Without Protection | With Our Protocol |
|-------------|-------------------|-------------------|
| MITM on Key Exchange | ✅ Succeeds | ❌ Fails (signature invalid) |
| Replay Attack | ✅ Succeeds | ❌ Fails (duplicate nonce/ID) |
| Message Tampering | ✅ Succeeds | ❌ Fails (auth tag invalid) |
| Impersonation | ✅ Succeeds | ❌ Fails (wrong signing key) |

