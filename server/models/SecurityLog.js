/**
 * Security Log Model
 * Comprehensive logging for security auditing
 * 
 * Logs:
 * - Authentication attempts (success/failure)
 * - Key exchange attempts
 * - Failed message decryptions (reported by client)
 * - Detected replay attacks
 * - Invalid signatures
 * - Server-side metadata access
 */

const mongoose = require('mongoose');

const securityLogSchema = new mongoose.Schema({
  // Event type
  eventType: {
    type: String,
    required: true,
    enum: [
      // Authentication events
      'AUTH_LOGIN_SUCCESS',
      'AUTH_LOGIN_FAILURE',
      'AUTH_REGISTER_SUCCESS',
      'AUTH_REGISTER_FAILURE',
      'AUTH_LOGOUT',
      'AUTH_TOKEN_INVALID',
      'AUTH_TOKEN_EXPIRED',
      
      // Key exchange events
      'KEY_EXCHANGE_INITIATED',
      'KEY_EXCHANGE_COMPLETED',
      'KEY_EXCHANGE_FAILED',
      'KEY_CONFIRMATION_SUCCESS',
      'KEY_CONFIRMATION_FAILURE',
      
      // Message events
      'MESSAGE_SENT',
      'MESSAGE_RECEIVED',
      'MESSAGE_DECRYPTION_FAILED',
      
      // Attack detection
      'REPLAY_ATTACK_DETECTED',
      'INVALID_SIGNATURE_DETECTED',
      'INVALID_TIMESTAMP_DETECTED',
      'INVALID_NONCE_DETECTED',
      'MITM_ATTEMPT_DETECTED',
      
      // File events
      'FILE_UPLOAD_SUCCESS',
      'FILE_UPLOAD_FAILURE',
      'FILE_DOWNLOAD_SUCCESS',
      'FILE_DOWNLOAD_FAILURE',
      'FILE_ACCESS_DENIED',
      
      // Server events
      'SERVER_ERROR',
      'RATE_LIMIT_EXCEEDED',
      'SUSPICIOUS_ACTIVITY'
    ]
  },
  
  // Severity level
  severity: {
    type: String,
    enum: ['info', 'warning', 'error', 'critical'],
    default: 'info'
  },
  
  // User involved (if applicable)
  userId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User'
  },
  username: {
    type: String
  },
  
  // Target user (for messaging/file sharing)
  targetUserId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User'
  },
  
  // Event details
  details: {
    type: mongoose.Schema.Types.Mixed
  },
  
  // Request metadata
  ipAddress: {
    type: String
  },
  userAgent: {
    type: String
  },
  
  // Message/file reference
  messageId: {
    type: String
  },
  fileId: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'EncryptedFile'
  },
  
  // Timestamp
  timestamp: {
    type: Date,
    default: Date.now
  }
}, {
  timestamps: false // We use our own timestamp field
});

// Indexes for faster queries
securityLogSchema.index({ eventType: 1 });
securityLogSchema.index({ severity: 1 });
securityLogSchema.index({ userId: 1 });
securityLogSchema.index({ timestamp: -1 });
securityLogSchema.index({ ipAddress: 1 });

// Static method to log security event
securityLogSchema.statics.logEvent = async function(eventData) {
  try {
    const log = new this({
      eventType: eventData.eventType,
      severity: eventData.severity || 'info',
      userId: eventData.userId,
      username: eventData.username,
      targetUserId: eventData.targetUserId,
      details: eventData.details,
      ipAddress: eventData.ipAddress,
      userAgent: eventData.userAgent,
      messageId: eventData.messageId,
      fileId: eventData.fileId,
      timestamp: new Date()
    });
    
    await log.save();
    
    // Console log for critical events
    if (eventData.severity === 'critical' || eventData.severity === 'error') {
      console.error(`[SECURITY ${eventData.severity.toUpperCase()}] ${eventData.eventType}:`, eventData.details);
    }
    
    return log;
  } catch (error) {
    console.error('Failed to log security event:', error);
  }
};

// Clean old logs (keep last 30 days)
securityLogSchema.statics.cleanOldLogs = async function() {
  const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
  await this.deleteMany({ timestamp: { $lt: thirtyDaysAgo } });
};

const SecurityLog = mongoose.model('SecurityLog', securityLogSchema);

module.exports = SecurityLog;

