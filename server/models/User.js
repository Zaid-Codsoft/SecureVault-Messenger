/**
 * User Model
 * Stores user credentials and public keys
 * Private keys are NEVER stored on the server
 */

const mongoose = require('mongoose');
const bcrypt = require('bcrypt');

const userSchema = new mongoose.Schema({
  username: {
    type: String,
    required: true,
    unique: true,
    trim: true,
    minlength: 3,
    maxlength: 30
  },
  email: {
    type: String,
    required: true,
    unique: true,
    trim: true,
    lowercase: true
  },
  passwordHash: {
    type: String,
    required: true
  },
  // Public keys - private keys are stored client-side only
  publicKeys: {
    // ECC P-256 public key for encryption (ECDH key exchange)
    encryptionKey: {
      type: String,
      required: true
    },
    // ECC P-256 public key for signing (ECDSA)
    signingKey: {
      type: String,
      required: true
    }
  },
  // Key metadata
  keyFingerprint: {
    type: String,
    required: true
  },
  keyCreatedAt: {
    type: Date,
    default: Date.now
  },
  // Account status
  isActive: {
    type: Boolean,
    default: true
  },
  lastLogin: {
    type: Date
  },
  // For replay attack protection - track received message IDs
  processedMessageIds: [{
    type: String
  }],
  // Sequence number for sent messages
  messageSequence: {
    type: Number,
    default: 0
  }
}, {
  timestamps: true
});

// Hash password before saving
userSchema.pre('save', async function(next) {
  if (!this.isModified('passwordHash')) {
    return next();
  }
  
  try {
    const rounds = parseInt(process.env.BCRYPT_ROUNDS) || 12;
    // The password comes pre-hashed from client, we add server-side salt
    const salt = await bcrypt.genSalt(rounds);
    this.passwordHash = await bcrypt.hash(this.passwordHash, salt);
    next();
  } catch (error) {
    next(error);
  }
});

// Verify password
userSchema.methods.verifyPassword = async function(password) {
  return bcrypt.compare(password, this.passwordHash);
};

// Get public profile (safe to share)
userSchema.methods.getPublicProfile = function() {
  return {
    id: this._id,
    username: this.username,
    publicKeys: this.publicKeys,
    keyFingerprint: this.keyFingerprint,
    keyCreatedAt: this.keyCreatedAt
  };
};

// Clean old processed message IDs (keep last 1000)
userSchema.methods.cleanOldMessageIds = async function() {
  if (this.processedMessageIds.length > 1000) {
    this.processedMessageIds = this.processedMessageIds.slice(-1000);
    await this.save();
  }
};

// Check if message ID was already processed (replay attack detection)
userSchema.methods.isMessageProcessed = function(messageId) {
  return this.processedMessageIds.includes(messageId);
};

// Mark message as processed
userSchema.methods.markMessageProcessed = async function(messageId) {
  if (!this.processedMessageIds.includes(messageId)) {
    this.processedMessageIds.push(messageId);
    await this.cleanOldMessageIds();
    await this.save();
  }
};

// Increment and get next sequence number
userSchema.methods.getNextSequence = async function() {
  this.messageSequence += 1;
  await this.save();
  return this.messageSequence;
};

const User = mongoose.model('User', userSchema);

module.exports = User;

