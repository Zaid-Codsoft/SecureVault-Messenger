/**
 * Message Routes
 * Handles encrypted message storage and retrieval
 * 
 * IMPORTANT: Server NEVER sees plaintext messages
 * - All encryption/decryption happens client-side
 * - Server only stores ciphertext, IV, auth tags, and metadata
 */

const express = require('express');
const router = express.Router();
const Message = require('../models/Message');
const User = require('../models/User');
const SecurityLog = require('../models/SecurityLog');

/**
 * POST /api/messages
 * Send an encrypted message
 */
router.post('/', async (req, res) => {
  try {
    const {
      receiverId,
      encryptedContent, // { ciphertext, iv, authTag }
      encryptedSessionKey,
      signature,
      messageId,
      nonce,
      timestamp,
      sequenceNumber,
      messageType = 'text'
    } = req.body;

    // Validate required fields
    if (!receiverId || !encryptedContent || !encryptedSessionKey || !signature || !messageId || !nonce || !timestamp || sequenceNumber === undefined) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    // Validate encrypted content structure
    if (!encryptedContent.ciphertext || !encryptedContent.iv || !encryptedContent.authTag) {
      return res.status(400).json({ error: 'Invalid encrypted content structure' });
    }

    // Check if receiver exists
    const receiver = await User.findById(receiverId);
    if (!receiver) {
      return res.status(404).json({ error: 'Receiver not found' });
    }

    // Replay attack protection - check timestamp
    const TIMESTAMP_TOLERANCE = 5 * 60 * 1000; // 5 minutes
    const now = Date.now();
    if (Math.abs(now - timestamp) > TIMESTAMP_TOLERANCE) {
      await SecurityLog.logEvent({
        eventType: 'INVALID_TIMESTAMP_DETECTED',
        severity: 'warning',
        userId: req.userId,
        targetUserId: receiverId,
        messageId,
        details: {
          messageTimestamp: timestamp,
          serverTimestamp: now,
          difference: Math.abs(now - timestamp)
        },
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
      return res.status(400).json({ error: 'Message timestamp is too old or too far in future' });
    }

    // Replay attack protection - check if messageId was already used
    const existingMessage = await Message.findOne({ messageId });
    if (existingMessage) {
      await SecurityLog.logEvent({
        eventType: 'REPLAY_ATTACK_DETECTED',
        severity: 'critical',
        userId: req.userId,
        targetUserId: receiverId,
        messageId,
        details: {
          originalTimestamp: existingMessage.timestamp,
          replayTimestamp: timestamp
        },
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
      return res.status(400).json({ error: 'Replay attack detected: duplicate message ID' });
    }

    // Replay attack protection - check if nonce was already used
    const existingNonce = await Message.findOne({ nonce, sender: req.userId });
    if (existingNonce) {
      await SecurityLog.logEvent({
        eventType: 'INVALID_NONCE_DETECTED',
        severity: 'critical',
        userId: req.userId,
        targetUserId: receiverId,
        messageId,
        details: { nonce },
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
      return res.status(400).json({ error: 'Replay attack detected: duplicate nonce' });
    }

    // Create message (encrypted content only)
    const message = new Message({
      sender: req.userId,
      receiver: receiverId,
      encryptedContent,
      encryptedSessionKey,
      signature,
      messageId,
      nonce,
      timestamp,
      sequenceNumber,
      messageType
    });

    await message.save();

    // Log message sent (metadata only, no plaintext)
    await SecurityLog.logEvent({
      eventType: 'MESSAGE_SENT',
      severity: 'info',
      userId: req.userId,
      targetUserId: receiverId,
      messageId,
      details: {
        messageType,
        sequenceNumber,
        ciphertextLength: encryptedContent.ciphertext.length
      },
      ipAddress: req.ip,
      userAgent: req.get('User-Agent')
    });

    res.status(201).json({
      message: 'Message sent',
      messageId: message._id,
      timestamp: message.createdAt
    });

  } catch (error) {
    console.error('Send message error:', error);
    res.status(500).json({ error: 'Failed to send message' });
  }
});

/**
 * GET /api/messages/:userId
 * Get messages between current user and another user
 */
router.get('/:userId', async (req, res) => {
  try {
    const { userId } = req.params;
    const { limit = 50, before } = req.query;

    // Build query
    const query = {
      $or: [
        { sender: req.userId, receiver: userId },
        { sender: userId, receiver: req.userId }
      ]
    };

    // Pagination - get messages before a certain timestamp
    if (before) {
      query.createdAt = { $lt: new Date(before) };
    }

    const messages = await Message.find(query)
      .sort({ createdAt: -1 })
      .limit(parseInt(limit))
      .populate('sender', 'username publicKeys keyFingerprint')
      .populate('receiver', 'username publicKeys keyFingerprint');

    // Mark messages as read
    await Message.updateMany(
      {
        sender: userId,
        receiver: req.userId,
        isRead: false
      },
      {
        isRead: true,
        readAt: new Date()
      }
    );

    res.json(messages.reverse()); // Return in chronological order

  } catch (error) {
    console.error('Get messages error:', error);
    res.status(500).json({ error: 'Failed to get messages' });
  }
});

/**
 * GET /api/messages/unread/count
 * Get count of unread messages
 */
router.get('/unread/count', async (req, res) => {
  try {
    const count = await Message.countDocuments({
      receiver: req.userId,
      isRead: false
    });

    res.json({ count });

  } catch (error) {
    console.error('Get unread count error:', error);
    res.status(500).json({ error: 'Failed to get unread count' });
  }
});

/**
 * POST /api/messages/report-decryption-failure
 * Client reports a decryption failure (for security logging)
 */
router.post('/report-decryption-failure', async (req, res) => {
  try {
    const { messageId, reason } = req.body;

    await SecurityLog.logEvent({
      eventType: 'MESSAGE_DECRYPTION_FAILED',
      severity: 'warning',
      userId: req.userId,
      messageId,
      details: { reason },
      ipAddress: req.ip,
      userAgent: req.get('User-Agent')
    });

    res.json({ logged: true });

  } catch (error) {
    console.error('Report decryption failure error:', error);
    res.status(500).json({ error: 'Failed to report' });
  }
});

/**
 * POST /api/messages/report-invalid-signature
 * Client reports an invalid signature (for security logging)
 */
router.post('/report-invalid-signature', async (req, res) => {
  try {
    const { messageId, senderId, reason } = req.body;

    await SecurityLog.logEvent({
      eventType: 'INVALID_SIGNATURE_DETECTED',
      severity: 'critical',
      userId: req.userId,
      targetUserId: senderId,
      messageId,
      details: { reason },
      ipAddress: req.ip,
      userAgent: req.get('User-Agent')
    });

    res.json({ logged: true });

  } catch (error) {
    console.error('Report invalid signature error:', error);
    res.status(500).json({ error: 'Failed to report' });
  }
});

/**
 * DELETE /api/messages/:messageId
 * Delete a message (soft delete - just marks as deleted)
 */
router.delete('/:messageId', async (req, res) => {
  try {
    const { messageId } = req.params;

    const message = await Message.findOne({
      _id: messageId,
      $or: [{ sender: req.userId }, { receiver: req.userId }]
    });

    if (!message) {
      return res.status(404).json({ error: 'Message not found' });
    }

    // Only allow sender to delete
    if (message.sender.toString() !== req.userId.toString()) {
      return res.status(403).json({ error: 'Not authorized to delete this message' });
    }

    await Message.deleteOne({ _id: messageId });

    res.json({ message: 'Message deleted' });

  } catch (error) {
    console.error('Delete message error:', error);
    res.status(500).json({ error: 'Failed to delete message' });
  }
});

module.exports = router;

