# SecureVault - End-to-End Encrypted Messaging & File Sharing

A comprehensive secure communication system implementing end-to-end encryption (E2EE) for text messaging and file sharing. Built as an Information Security semester project.

## 🔐 Security Features

- **End-to-End Encryption**: Messages encrypted with AES-256-GCM
- **Zero-Knowledge Server**: Server cannot decrypt any user content
- **Hybrid Cryptography**: RSA/ECC asymmetric + AES symmetric encryption
- **Custom Key Exchange Protocol**: ECDH with digital signatures
- **MITM Prevention**: Digital signatures on all key exchanges
- **Replay Attack Protection**: Nonces, timestamps, sequence numbers
- **Secure Key Storage**: Private keys stored client-side only (IndexedDB)

## 📋 Table of Contents

1. [Architecture Overview](#architecture-overview)
2. [Cryptographic Components](#cryptographic-components)
3. [Key Exchange Protocol](#key-exchange-protocol)
4. [Security Analysis](#security-analysis)
5. [Installation](#installation)
6. [Usage](#usage)
7. [Attack Demonstrations](#attack-demonstrations)
8. [Threat Modeling (STRIDE)](#threat-modeling-stride)

---

## 🏗️ Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────┐
│                        HIGH-LEVEL ARCHITECTURE                       │
├─────────────────────────────────────────────────────────────────────┤
│                                                                      │
│  ┌──────────────────┐           ┌──────────────────┐                │
│  │   Client A       │           │   Client B       │                │
│  │  (React.js)      │           │  (React.js)      │                │
│  │                  │           │                  │                │
│  │ ┌──────────────┐ │           │ ┌──────────────┐ │                │
│  │ │ Private Keys │ │           │ │ Private Keys │ │                │
│  │ │ (IndexedDB)  │ │           │ │ (IndexedDB)  │ │                │
│  │ └──────────────┘ │           │ └──────────────┘ │                │
│  │                  │           │                  │                │
│  │ ┌──────────────┐ │           │ ┌──────────────┐ │                │
│  │ │ Web Crypto   │ │           │ │ Web Crypto   │ │                │
│  │ │ API          │ │           │ │ API          │ │                │
│  │ └──────────────┘ │           │ └──────────────┘ │                │
│  └────────┬─────────┘           └────────┬─────────┘                │
│           │                              │                           │
│           │  HTTPS / WSS                 │                           │
│           │  (Encrypted Transport)       │                           │
│           ▼                              ▼                           │
│  ┌─────────────────────────────────────────────────────────────┐    │
│  │                         SERVER                               │    │
│  │                    (Node.js + Express)                       │    │
│  │                                                              │    │
│  │  ┌────────────────┐  ┌────────────────┐  ┌───────────────┐  │    │
│  │  │ Authentication │  │ Message Relay  │  │ File Storage  │  │    │
│  │  │ (bcrypt)       │  │ (Ciphertext)   │  │ (Encrypted)   │  │    │
│  │  └────────────────┘  └────────────────┘  └───────────────┘  │    │
│  │                                                              │    │
│  │  ┌────────────────┐  ┌────────────────┐                     │    │
│  │  │ Public Key     │  │ Security       │                     │    │
│  │  │ Directory      │  │ Logging        │                     │    │
│  │  └────────────────┘  └────────────────┘                     │    │
│  │                              │                               │    │
│  │                              ▼                               │    │
│  │                    ┌────────────────┐                        │    │
│  │                    │    MongoDB     │                        │    │
│  │                    │  (Metadata +   │                        │    │
│  │                    │  Ciphertext)   │                        │    │
│  │                    └────────────────┘                        │    │
│  └─────────────────────────────────────────────────────────────┘    │
│                                                                      │
│  ⚠️  SERVER NEVER SEES: Plaintext messages, Private keys, Session keys│
└─────────────────────────────────────────────────────────────────────┘
```

### Client-Side Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                    CLIENT ARCHITECTURE                        │
├──────────────────────────────────────────────────────────────┤
│                                                               │
│  ┌─────────────────────────────────────────────────────────┐ │
│  │                    React.js Frontend                     │ │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────────┐  │ │
│  │  │ Login/      │  │ Chat        │  │ File Manager    │  │ │
│  │  │ Register    │  │ Interface   │  │                 │  │ │
│  │  └─────────────┘  └─────────────┘  └─────────────────┘  │ │
│  └─────────────────────────────────────────────────────────┘ │
│                              │                                │
│                              ▼                                │
│  ┌─────────────────────────────────────────────────────────┐ │
│  │                 Cryptography Layer                       │ │
│  │  ┌───────────────┐ ┌───────────────┐ ┌───────────────┐  │ │
│  │  │ Key           │ │ Encryption    │ │ Signatures    │  │ │
│  │  │ Generation    │ │ (AES-GCM)     │ │ (ECDSA)       │  │ │
│  │  │ (ECC P-256)   │ │               │ │               │  │ │
│  │  └───────────────┘ └───────────────┘ └───────────────┘  │ │
│  │  ┌───────────────┐ ┌───────────────┐ ┌───────────────┐  │ │
│  │  │ Key Exchange  │ │ File          │ │ Key Storage   │  │ │
│  │  │ (ECDH)        │ │ Encryption    │ │ (IndexedDB)   │  │ │
│  │  └───────────────┘ └───────────────┘ └───────────────┘  │ │
│  └─────────────────────────────────────────────────────────┘ │
│                              │                                │
│                              ▼                                │
│  ┌─────────────────────────────────────────────────────────┐ │
│  │                   Web Crypto API                         │ │
│  │              (SubtleCrypto Interface)                    │ │
│  │                                                          │ │
│  │   • generateKey()    • encrypt()/decrypt()               │ │
│  │   • deriveKey()      • sign()/verify()                   │ │
│  │   • deriveBits()     • importKey()/exportKey()           │ │
│  └─────────────────────────────────────────────────────────┘ │
│                              │                                │
│                              ▼                                │
│  ┌─────────────────────────────────────────────────────────┐ │
│  │                     IndexedDB                            │ │
│  │  ┌─────────────────────────────────────────────────┐    │ │
│  │  │ Private Keys (Encrypted with password-derived key)│   │ │
│  │  │ Session Keys (Per-conversation, with expiry)     │    │ │
│  │  └─────────────────────────────────────────────────┘    │ │
│  └─────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────┘
```

---

## 🔑 Cryptographic Components

### Algorithms Used

| Component | Algorithm | Parameters |
|-----------|-----------|------------|
| Asymmetric Encryption | ECC P-256 | NIST curve |
| Key Exchange | ECDH | P-256 |
| Digital Signatures | ECDSA | P-256 + SHA-256 |
| Symmetric Encryption | AES-256-GCM | 256-bit key, 12-byte IV |
| Key Derivation | HKDF | SHA-256 |
| Password Hashing | bcrypt | 12 rounds |
| Hashing | SHA-256 | 256-bit output |

### Key Generation Flow

```
┌───────────────────────────────────────────────────────────────┐
│                    KEY GENERATION FLOW                         │
├───────────────────────────────────────────────────────────────┤
│                                                                │
│  User Registration                                             │
│        │                                                       │
│        ▼                                                       │
│  ┌─────────────────────────────────────────────────────────┐  │
│  │              Generate Key Pairs (Client-Side)            │  │
│  │                                                          │  │
│  │   ┌──────────────────┐    ┌──────────────────┐          │  │
│  │   │ Encryption Keys  │    │ Signing Keys     │          │  │
│  │   │ (ECDH P-256)     │    │ (ECDSA P-256)    │          │  │
│  │   │                  │    │                  │          │  │
│  │   │ • Private Key    │    │ • Private Key    │          │  │
│  │   │ • Public Key     │    │ • Public Key     │          │  │
│  │   └──────────────────┘    └──────────────────┘          │  │
│  └─────────────────────────────────────────────────────────┘  │
│        │                              │                        │
│        ▼                              ▼                        │
│  ┌──────────────────┐       ┌──────────────────┐              │
│  │ Store Private    │       │ Send Public Keys │              │
│  │ Keys in IndexedDB│       │ to Server        │              │
│  │ (Encrypted)      │       │                  │              │
│  └──────────────────┘       └──────────────────┘              │
│        │                              │                        │
│        │    Password-derived key      │                        │
│        │    (PBKDF2)                  │                        │
│        ▼                              ▼                        │
│  ┌──────────────────┐       ┌──────────────────┐              │
│  │ Local Storage    │       │ Server Database  │              │
│  │ • Salt           │       │ • Public Keys    │              │
│  │ • Encrypted Priv │       │ • Key Fingerprint│              │
│  └──────────────────┘       └──────────────────┘              │
│                                                                │
│  ⚠️  PRIVATE KEYS NEVER LEAVE THE CLIENT!                      │
└───────────────────────────────────────────────────────────────┘
```

---

## 🔄 Key Exchange Protocol

### Custom ECDH Protocol with Digital Signatures

```
┌─────────────────────────────────────────────────────────────────────┐
│              KEY EXCHANGE PROTOCOL (ECDH + ECDSA)                    │
├─────────────────────────────────────────────────────────────────────┤
│                                                                      │
│   ALICE (Initiator)              SERVER              BOB (Responder) │
│         │                          │                        │        │
│   1. Generate ephemeral            │                        │        │
│      ECDH key pair                 │                        │        │
│      (a, g^a)                      │                        │        │
│         │                          │                        │        │
│   2. Sign ephemeral key            │                        │        │
│      sig_A = ECDSA(SK_A, g^a||N||T)│                        │        │
│         │                          │                        │        │
│         │──── {g^a, sig_A, N, T} ──│──────────────────────▶│        │
│         │                          │                        │        │
│         │                          │    3. Verify sig_A     │        │
│         │                          │       using PK_A       │        │
│         │                          │       ✓ Valid?         │        │
│         │                          │                        │        │
│         │                          │    4. Generate ephemeral│       │
│         │                          │       ECDH key pair    │        │
│         │                          │       (b, g^b)         │        │
│         │                          │                        │        │
│         │                          │    5. Sign ephemeral   │        │
│         │                          │       sig_B = ECDSA(   │        │
│         │                          │       SK_B, g^b||N'||T')│       │
│         │                          │                        │        │
│         │◀────────────────────────│── {g^b, sig_B, N', T'} │        │
│         │                          │                        │        │
│   6. Verify sig_B                  │                        │        │
│      using PK_B                    │                        │        │
│      ✓ Valid?                      │                        │        │
│         │                          │                        │        │
│   7. Compute shared secret         │    7. Compute shared   │        │
│      S = (g^b)^a                   │       S = (g^a)^b      │        │
│         │                          │                        │        │
│   8. Derive session key            │    8. Derive session   │        │
│      K = HKDF(S, N||N', info)      │       K = HKDF(S,      │        │
│                                    │       N||N', info)     │        │
│         │                          │                        │        │
│   9. Key Confirmation              │    9. Key Confirmation │        │
│      H_A = SHA256(K||N||N'||"KC")  │       H_B = SHA256(K|| │        │
│         │                          │       N||N'||"KC")     │        │
│         │                          │                        │        │
│         │──────── {H_A} ───────────│────────────────────────│        │
│         │◀───────────────────────│────────── {H_B} ────────│        │
│         │                          │                        │        │
│   10. Verify H_A == H_B            │   10. Verify H_A == H_B│        │
│       ✓ Secure channel established!│       ✓ Secure!        │        │
│                                                                      │
│   Legend:                                                            │
│   • SK_A, SK_B: Long-term signing private keys                       │
│   • PK_A, PK_B: Long-term signing public keys                        │
│   • N, N': Random nonces                                             │
│   • T, T': Timestamps                                                │
│   • K: Derived session key (AES-256)                                 │
└─────────────────────────────────────────────────────────────────────┘
```

### Why This Prevents MITM

```
┌─────────────────────────────────────────────────────────────────────┐
│                    MITM ATTACK PREVENTION                            │
├─────────────────────────────────────────────────────────────────────┤
│                                                                      │
│   Without Signatures (VULNERABLE):                                   │
│   ─────────────────────────────────                                  │
│   Alice ──[g^a]──▶ Eve ──[g^e1]──▶ Bob                              │
│   Alice ◀──[g^e2]── Eve ◀──[g^b]── Bob                              │
│                                                                      │
│   Eve computes: K1 = (g^a)^e1 with Alice                            │
│                 K2 = (g^b)^e2 with Bob                               │
│   Eve can decrypt ALL messages!                                      │
│                                                                      │
│   With Signatures (PROTECTED):                                       │
│   ──────────────────────────────                                     │
│   Alice ──[g^a, sig_A(g^a)]──▶ Eve ──[g^e, sig_E(g^e)]──▶ Bob       │
│                                            │                         │
│                                            ▼                         │
│                                  Bob verifies signature              │
│                                  Expected: sig_A(g^e)                │
│                                  Got: sig_E(g^e)                     │
│                                  VERIFICATION FAILS! ❌               │
│                                                                      │
│   Eve cannot forge Alice's signature without Alice's private key!    │
└─────────────────────────────────────────────────────────────────────┘
```

---

## 🔒 Security Analysis

### Message Encryption Flow

```
┌─────────────────────────────────────────────────────────────────────┐
│                    MESSAGE ENCRYPTION FLOW                           │
├─────────────────────────────────────────────────────────────────────┤
│                                                                      │
│  SENDER (Alice)                                                      │
│  ─────────────                                                       │
│  1. Plaintext Message: "Hello Bob!"                                  │
│         │                                                            │
│         ▼                                                            │
│  2. Generate fresh random IV (12 bytes)                              │
│     IV = crypto.getRandomValues(12)                                  │
│         │                                                            │
│         ▼                                                            │
│  3. Encrypt with AES-256-GCM                                         │
│     ┌─────────────────────────────────────────┐                      │
│     │  ciphertext = AES-GCM(K, IV, plaintext) │                      │
│     │  authTag = GCM authentication tag       │                      │
│     └─────────────────────────────────────────┘                      │
│         │                                                            │
│         ▼                                                            │
│  4. Create message package                                           │
│     ┌─────────────────────────────────────────┐                      │
│     │  messageId: unique random ID            │                      │
│     │  nonce: random 16 bytes                 │                      │
│     │  timestamp: current time                │                      │
│     │  sequenceNumber: incrementing counter   │                      │
│     │  ciphertext: encrypted message          │                      │
│     │  iv: initialization vector              │                      │
│     │  authTag: GCM authentication tag        │                      │
│     └─────────────────────────────────────────┘                      │
│         │                                                            │
│         ▼                                                            │
│  5. Sign the package                                                 │
│     signature = ECDSA(SK_sender, package)                            │
│         │                                                            │
│         ▼                                                            │
│  6. Send to server                                                   │
│     {encryptedContent, signature, messageId, nonce, timestamp, seq}  │
│                                                                      │
│  SERVER                                                              │
│  ──────                                                              │
│  7. Validate:                                                        │
│     • Timestamp within 5 minutes? ✓                                  │
│     • MessageId unique? ✓                                            │
│     • Nonce unique? ✓                                                │
│     • Store and relay (CIPHERTEXT ONLY)                              │
│                                                                      │
│  RECEIVER (Bob)                                                      │
│  ─────────────                                                       │
│  8. Receive encrypted package                                        │
│         │                                                            │
│         ▼                                                            │
│  9. Verify signature using Alice's public key                        │
│     ECDSA.verify(PK_alice, signature, package) == true?              │
│         │                                                            │
│         ▼                                                            │
│  10. Check replay protection:                                        │
│      • MessageId not seen before?                                    │
│      • Nonce not seen before?                                        │
│      • Timestamp fresh?                                              │
│      • Sequence number valid?                                        │
│         │                                                            │
│         ▼                                                            │
│  11. Decrypt with AES-256-GCM                                        │
│      plaintext = AES-GCM.decrypt(K, IV, ciphertext, authTag)         │
│         │                                                            │
│         ▼                                                            │
│  12. Display: "Hello Bob!"                                           │
└─────────────────────────────────────────────────────────────────────┘
```

### Replay Attack Protection

| Protection | Method | Implementation |
|------------|--------|----------------|
| Message ID | Unique random ID per message | Server rejects duplicates |
| Nonce | 16-byte random value | Server tracks used nonces |
| Timestamp | Unix timestamp | Reject if >5 min difference |
| Sequence | Incrementing counter | Detect gaps/replays |

---

## 💻 Installation

### Prerequisites

- Node.js 18+ 
- MongoDB 6+
- npm or yarn

### Setup

```bash
# Clone the repository
cd secure-messenger

# Install dependencies
npm install
cd client && npm install
cd ../server && npm install

# Configure environment
cp server/.env.example server/.env
# Edit .env with your MongoDB URI and JWT secret

# Start MongoDB (if local)
mongod

# Start the server
cd server && npm run dev

# Start the client (new terminal)
cd client && npm start
```

### Environment Variables

```env
# Server Configuration
PORT=5000
NODE_ENV=development

# MongoDB
MONGODB_URI=mongodb://localhost:27017/secure-messenger

# JWT
JWT_SECRET=your-secure-random-secret
JWT_EXPIRES_IN=7d

# Security
BCRYPT_ROUNDS=12
```

---

## 📱 Usage

1. **Register**: Create an account - keys are generated automatically
2. **Login**: Enter credentials to unlock your private keys
3. **Search**: Find other users by username
4. **Key Exchange**: Automatically performed when starting a conversation
5. **Message**: Send encrypted messages
6. **Files**: Share encrypted files

---

## ⚔️ Attack Demonstrations

### Running Attack Demos

```bash
cd attacker

# Demonstrate MITM on vulnerable DH (attack succeeds)
node mitm_vulnerable_dh.js

# Demonstrate MITM on protected ECDH (attack fails)
node mitm_protected_ecdh.js

# Demonstrate replay attack detection
node replay_attack_demo.js
```

### Expected Results

| Demo | Expected Outcome |
|------|------------------|
| `mitm_vulnerable_dh.js` | MITM succeeds - Eve reads all messages |
| `mitm_protected_ecdh.js` | MITM fails - Signature verification fails |
| `replay_attack_demo.js` | All replay attacks detected and blocked |

---

## 🛡️ Threat Modeling (STRIDE)

### Threat Analysis

| Threat | Category | Component | Mitigation |
|--------|----------|-----------|------------|
| Impersonation | **S**poofing | Authentication | bcrypt passwords, JWT tokens |
| Message modification | **T**ampering | Messages | AES-GCM auth tags, ECDSA signatures |
| Deny sending message | **R**epudiation | Messages | Digital signatures, audit logs |
| Read messages | **I**nformation Disclosure | Messages | E2EE, server never sees plaintext |
| Server DoS | **D**enial of Service | Server | Rate limiting, input validation |
| Bypass auth | **E**levation of Privilege | Auth system | JWT verification, session management |

### Detailed Threats and Countermeasures

```
┌─────────────────────────────────────────────────────────────────────┐
│                      STRIDE THREAT MODEL                             │
├─────────────────────────────────────────────────────────────────────┤
│                                                                      │
│  SPOOFING (Identity)                                                 │
│  ───────────────────                                                 │
│  Threat: Attacker impersonates another user                          │
│  Components: Authentication, Key Exchange                            │
│  Countermeasures:                                                    │
│    ✓ Passwords hashed with bcrypt (12 rounds)                        │
│    ✓ Digital signatures on all key exchanges                         │
│    ✓ Public key fingerprints for verification                        │
│    ✓ JWT tokens with expiration                                      │
│                                                                      │
│  TAMPERING (Data Integrity)                                          │
│  ─────────────────────────                                           │
│  Threat: Attacker modifies messages in transit                       │
│  Components: Messages, Files                                         │
│  Countermeasures:                                                    │
│    ✓ AES-GCM provides authenticated encryption                       │
│    ✓ ECDSA signatures on message packages                            │
│    ✓ File hash verification                                          │
│    ✓ Auth tags detect any modification                               │
│                                                                      │
│  REPUDIATION (Non-repudiation)                                       │
│  ────────────────────────────                                        │
│  Threat: User denies sending a message                               │
│  Components: Messages                                                │
│  Countermeasures:                                                    │
│    ✓ Digital signatures with user's private key                      │
│    ✓ Comprehensive security audit logs                               │
│    ✓ Timestamps on all messages                                      │
│                                                                      │
│  INFORMATION DISCLOSURE (Confidentiality)                            │
│  ────────────────────────────────────────                            │
│  Threat: Attacker reads message contents                             │
│  Components: Messages, Files, Keys                                   │
│  Countermeasures:                                                    │
│    ✓ End-to-end encryption (AES-256-GCM)                             │
│    ✓ Private keys never leave client                                 │
│    ✓ Server only stores ciphertext                                   │
│    ✓ HTTPS for transport security                                    │
│    ✓ IndexedDB encryption for key storage                            │
│                                                                      │
│  DENIAL OF SERVICE (Availability)                                    │
│  ────────────────────────────────                                    │
│  Threat: Attacker disrupts service                                   │
│  Components: Server, Database                                        │
│  Countermeasures:                                                    │
│    ✓ Rate limiting on API endpoints                                  │
│    ✓ Input validation and sanitization                               │
│    ✓ Connection limits                                               │
│    ✓ Request size limits                                             │
│                                                                      │
│  ELEVATION OF PRIVILEGE                                              │
│  ──────────────────────                                              │
│  Threat: Attacker gains unauthorized access                          │
│  Components: Authentication, Authorization                           │
│  Countermeasures:                                                    │
│    ✓ JWT token verification on all routes                            │
│    ✓ User can only access own messages                               │
│    ✓ File access control                                             │
│    ✓ API endpoint authorization                                      │
└─────────────────────────────────────────────────────────────────────┘
```

---

## 📊 Security Logs

The system maintains comprehensive logs for:

- Authentication attempts (success/failure)
- Key exchange events
- Failed decryption attempts
- Detected replay attacks
- Invalid signature detections
- File access events

Access logs at: `/security` route in the application.

---

## 📁 Project Structure

```
secure-messenger/
├── client/                 # React.js frontend
│   ├── src/
│   │   ├── components/    # React components
│   │   ├── context/       # Auth & Messaging context
│   │   ├── crypto/        # All cryptographic operations
│   │   │   ├── keyGeneration.js
│   │   │   ├── keyStorage.js
│   │   │   ├── keyExchange.js
│   │   │   ├── encryption.js
│   │   │   ├── signatures.js
│   │   │   └── fileEncryption.js
│   │   ├── services/      # API & Socket services
│   │   └── pages/         # Page components
│   └── public/
├── server/                 # Node.js + Express backend
│   ├── models/            # MongoDB schemas
│   ├── routes/            # API routes
│   ├── middleware/        # Auth & logging
│   └── sockets/           # Socket.io handlers
├── attacker/              # Attack demonstration scripts
│   ├── mitm_vulnerable_dh.js
│   ├── mitm_protected_ecdh.js
│   └── replay_attack_demo.js
└── README.md
```

---

## 🔧 Technologies Used

### Frontend
- React.js 18
- Web Crypto API (SubtleCrypto)
- IndexedDB (via idb library)
- Socket.io Client
- Axios

### Backend
- Node.js
- Express.js
- MongoDB + Mongoose
- Socket.io
- bcrypt
- JWT

### Cryptography
- **Only allowed sources used:**
  - Browser's Web Crypto API (client-side)
  - Node's crypto module (server-side signatures)
  - No third-party crypto libraries

---

## 📜 License

This project is for educational purposes as part of an Information Security course.

---

## 👥 Contributors

- [Your Name] - Developer

---

## 📚 References

- NIST SP 800-56A: Recommendation for Pair-Wise Key-Establishment Schemes
- NIST SP 800-38D: Recommendation for Block Cipher Modes of Operation: GCM
- RFC 7748: Elliptic Curves for Security
- Web Crypto API Specification (W3C)

