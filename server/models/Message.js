/**
 * Message Model
 * Stores ONLY encrypted messages - server cannot decrypt
 * 
 * Message structure:
 * - ciphertext: AES-256-GCM encrypted message
 * - iv: Initialization vector (unique per message)
 * - authTag: GCM authentication tag for integrity
 * - No plaintext is ever stored
 */

const mongoose = require('mongoose');

const messageSchema = new mongoose.Schema({
  // Sender and receiver
  sender: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User',
    required: true
  },
  receiver: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User',
    required: true
  },
  
  // Encrypted content - server CANNOT decrypt this
  encryptedContent: {
    // Base64 encoded AES-256-GCM ciphertext
    ciphertext: {
      type: String,
      required: true
    },
    // Base64 encoded IV (12 bytes for GCM)
    iv: {
      type: String,
      required: true
    },
    // Base64 encoded authentication tag
    authTag: {
      type: String,
      required: true
    }
  },
  
  // Encrypted session key for this message
  // Encrypted with receiver's public key (ECIES)
  encryptedSessionKey: {
    type: String,
    required: true
  },
  
  // Digital signature of the message (ECDSA)
  signature: {
    type: String,
    required: true
  },
  
  // Replay attack protection
  messageId: {
    type: String,
    required: true,
    unique: true
  },
  nonce: {
    type: String,
    required: true
  },
  timestamp: {
    type: Number, // Unix timestamp in milliseconds
    required: true
  },
  sequenceNumber: {
    type: Number,
    required: true
  },
  
  // Message type
  messageType: {
    type: String,
    enum: ['text', 'file', 'key_exchange', 'key_confirmation'],
    default: 'text'
  },
  
  // Read status
  isRead: {
    type: Boolean,
    default: false
  },
  readAt: {
    type: Date
  },
  
  // For file messages - reference to encrypted file
  fileReference: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'EncryptedFile'
  }
}, {
  timestamps: true
});

// Index for faster queries
// Note: messageId already has unique: true which creates an index
messageSchema.index({ sender: 1, receiver: 1 });
messageSchema.index({ timestamp: 1 });
messageSchema.index({ createdAt: -1 });

// Validate timestamp is within acceptable range (prevent replay with old timestamps)
messageSchema.methods.isTimestampValid = function(toleranceMs = 300000) { // 5 minutes
  const now = Date.now();
  const messageTime = this.timestamp;
  return Math.abs(now - messageTime) <= toleranceMs;
};

const Message = mongoose.model('Message', messageSchema);

module.exports = Message;

