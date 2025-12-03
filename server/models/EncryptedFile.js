/**
 * Encrypted File Model
 * Stores ONLY encrypted file data - server cannot decrypt
 * 
 * Files are encrypted client-side before upload
 * Each chunk is encrypted with AES-256-GCM
 */

const mongoose = require('mongoose');

// Schema for encrypted file chunks
const chunkSchema = new mongoose.Schema({
  chunkIndex: {
    type: Number,
    required: true
  },
  // Base64 encoded encrypted chunk data
  encryptedData: {
    type: String,
    required: true
  },
  // IV for this chunk
  iv: {
    type: String,
    required: true
  },
  // Auth tag for this chunk
  authTag: {
    type: String,
    required: true
  }
}, { _id: false });

const encryptedFileSchema = new mongoose.Schema({
  // Owner of the file
  owner: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User',
    required: true
  },
  
  // Recipients who can access this file
  recipients: [{
    user: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'User'
    },
    // Encrypted file key for this recipient (encrypted with their public key)
    encryptedFileKey: {
      type: String,
      required: true
    }
  }],
  
  // Encrypted file metadata
  encryptedMetadata: {
    // Encrypted original filename
    encryptedFilename: {
      type: String,
      required: true
    },
    // Encrypted MIME type
    encryptedMimeType: {
      type: String,
      required: true
    },
    // IV for metadata encryption
    iv: {
      type: String,
      required: true
    },
    authTag: {
      type: String,
      required: true
    }
  },
  
  // File size (encrypted size, not original)
  encryptedSize: {
    type: Number,
    required: true
  },
  
  // Original file hash (for integrity verification by recipient)
  originalFileHash: {
    type: String,
    required: true
  },
  
  // Encrypted chunks
  chunks: [chunkSchema],
  
  // Total number of chunks
  totalChunks: {
    type: Number,
    required: true
  },
  
  // Chunk size used
  chunkSize: {
    type: Number,
    default: 1024 * 1024 // 1MB default chunk size
  },
  
  // Digital signature of the file
  signature: {
    type: String,
    required: true
  },
  
  // Expiry (optional)
  expiresAt: {
    type: Date
  },
  
  // Download count
  downloadCount: {
    type: Number,
    default: 0
  }
}, {
  timestamps: true
});

// Index for faster queries
encryptedFileSchema.index({ owner: 1 });
encryptedFileSchema.index({ 'recipients.user': 1 });
encryptedFileSchema.index({ createdAt: -1 });

// Check if user has access
encryptedFileSchema.methods.hasAccess = function(userId) {
  if (this.owner.toString() === userId.toString()) {
    return true;
  }
  return this.recipients.some(r => r.user.toString() === userId.toString());
};

// Get encrypted key for user
encryptedFileSchema.methods.getEncryptedKeyForUser = function(userId) {
  if (this.owner.toString() === userId.toString()) {
    return this.recipients[0]?.encryptedFileKey; // Owner's key is first
  }
  const recipient = this.recipients.find(r => r.user.toString() === userId.toString());
  return recipient?.encryptedFileKey;
};

const EncryptedFile = mongoose.model('EncryptedFile', encryptedFileSchema);

module.exports = EncryptedFile;

