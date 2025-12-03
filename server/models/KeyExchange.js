/**
 * Key Exchange Session Model
 * Tracks ECDH key exchange sessions between users
 * 
 * Protocol Flow:
 * 1. Initiator sends public ECDH key + signature
 * 2. Responder verifies signature, sends their ECDH key + signature
 * 3. Both derive shared secret using ECDH
 * 4. Session key derived using HKDF
 * 5. Key confirmation message exchanged
 */

const mongoose = require('mongoose');

const keyExchangeSchema = new mongoose.Schema({
  // Initiator of the key exchange
  initiator: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User',
    required: true
  },
  
  // Responder
  responder: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User',
    required: true
  },
  
  // Initiator's ephemeral ECDH public key
  initiatorEphemeralKey: {
    type: String,
    required: true
  },
  
  // Initiator's signature on their ephemeral key
  initiatorSignature: {
    type: String,
    required: true
  },
  
  // Responder's ephemeral ECDH public key
  responderEphemeralKey: {
    type: String
  },
  
  // Responder's signature on their ephemeral key
  responderSignature: {
    type: String
  },
  
  // Session status
  status: {
    type: String,
    enum: ['pending', 'responded', 'confirmed', 'failed', 'expired'],
    default: 'pending'
  },
  
  // Key confirmation data
  keyConfirmation: {
    initiatorConfirmed: {
      type: Boolean,
      default: false
    },
    responderConfirmed: {
      type: Boolean,
      default: false
    },
    // Hash of derived key for verification
    keyHash: {
      type: String
    }
  },
  
  // Nonce for replay protection
  nonce: {
    type: String,
    required: true,
    unique: true
  },
  
  // Timestamps for the protocol steps
  timestamps: {
    initiated: {
      type: Date,
      default: Date.now
    },
    responded: {
      type: Date
    },
    confirmed: {
      type: Date
    }
  },
  
  // Session expiry (key exchanges must complete within 5 minutes)
  expiresAt: {
    type: Date,
    required: true,
    default: () => new Date(Date.now() + 5 * 60 * 1000)
  }
}, {
  timestamps: true
});

// Index for faster queries
keyExchangeSchema.index({ initiator: 1, responder: 1 });
keyExchangeSchema.index({ status: 1 });
keyExchangeSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

// Check if session is expired
keyExchangeSchema.methods.isExpired = function() {
  return new Date() > this.expiresAt;
};

// Update status
keyExchangeSchema.methods.updateStatus = async function(newStatus) {
  this.status = newStatus;
  if (newStatus === 'responded') {
    this.timestamps.responded = new Date();
  } else if (newStatus === 'confirmed') {
    this.timestamps.confirmed = new Date();
  }
  await this.save();
};

const KeyExchange = mongoose.model('KeyExchange', keyExchangeSchema);

module.exports = KeyExchange;

