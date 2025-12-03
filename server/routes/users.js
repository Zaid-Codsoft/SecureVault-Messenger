/**
 * User Routes
 * User profile and public key management
 */

const express = require('express');
const router = express.Router();
const User = require('../models/User');
const SecurityLog = require('../models/SecurityLog');

/**
 * GET /api/users/search
 * Search for users by username
 */
router.get('/search', async (req, res) => {
  try {
    const { query } = req.query;

    if (!query || query.length < 2) {
      return res.status(400).json({ error: 'Search query must be at least 2 characters' });
    }

    // Search for users (excluding current user)
    const users = await User.find({
      username: { $regex: query, $options: 'i' },
      _id: { $ne: req.userId },
      isActive: true
    })
    .select('username publicKeys keyFingerprint')
    .limit(10);

    res.json(users.map(u => u.getPublicProfile()));

  } catch (error) {
    console.error('User search error:', error);
    res.status(500).json({ error: 'Search failed' });
  }
});

/**
 * GET /api/users/:userId
 * Get user public profile and keys
 */
router.get('/:userId', async (req, res) => {
  try {
    const { userId } = req.params;

    const user = await User.findById(userId).select('username publicKeys keyFingerprint keyCreatedAt');

    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    res.json(user.getPublicProfile());

  } catch (error) {
    console.error('Get user error:', error);
    res.status(500).json({ error: 'Failed to get user' });
  }
});

/**
 * GET /api/users/:userId/public-keys
 * Get user's public keys (for encryption)
 */
router.get('/:userId/public-keys', async (req, res) => {
  try {
    const { userId } = req.params;

    const user = await User.findById(userId).select('username publicKeys keyFingerprint keyCreatedAt');

    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    // Log key access for auditing
    await SecurityLog.logEvent({
      eventType: 'KEY_EXCHANGE_INITIATED',
      severity: 'info',
      userId: req.userId,
      targetUserId: userId,
      details: {
        action: 'public_key_fetch',
        keyFingerprint: user.keyFingerprint
      },
      ipAddress: req.ip,
      userAgent: req.get('User-Agent')
    });

    res.json({
      userId: user._id,
      username: user.username,
      publicKeys: user.publicKeys,
      keyFingerprint: user.keyFingerprint,
      keyCreatedAt: user.keyCreatedAt
    });

  } catch (error) {
    console.error('Get public keys error:', error);
    res.status(500).json({ error: 'Failed to get public keys' });
  }
});

/**
 * PUT /api/users/profile
 * Update user profile
 */
router.put('/profile', async (req, res) => {
  try {
    const { email } = req.body;

    const user = await User.findById(req.userId);

    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    if (email) {
      // Check if email is already taken
      const existingUser = await User.findOne({ email, _id: { $ne: req.userId } });
      if (existingUser) {
        return res.status(409).json({ error: 'Email already in use' });
      }
      user.email = email;
    }

    await user.save();

    res.json({
      message: 'Profile updated',
      user: user.getPublicProfile()
    });

  } catch (error) {
    console.error('Update profile error:', error);
    res.status(500).json({ error: 'Failed to update profile' });
  }
});

/**
 * PUT /api/users/keys
 * Update user's public keys (key rotation)
 */
router.put('/keys', async (req, res) => {
  try {
    const { publicKeys, keyFingerprint } = req.body;

    if (!publicKeys || !publicKeys.encryptionKey || !publicKeys.signingKey || !keyFingerprint) {
      return res.status(400).json({ error: 'Invalid public keys' });
    }

    const user = await User.findById(req.userId);

    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    // Log key rotation
    await SecurityLog.logEvent({
      eventType: 'KEY_EXCHANGE_COMPLETED',
      severity: 'info',
      userId: req.userId,
      details: {
        action: 'key_rotation',
        oldFingerprint: user.keyFingerprint,
        newFingerprint: keyFingerprint
      },
      ipAddress: req.ip,
      userAgent: req.get('User-Agent')
    });

    user.publicKeys = publicKeys;
    user.keyFingerprint = keyFingerprint;
    user.keyCreatedAt = new Date();

    await user.save();

    res.json({
      message: 'Keys updated successfully',
      user: user.getPublicProfile()
    });

  } catch (error) {
    console.error('Update keys error:', error);
    res.status(500).json({ error: 'Failed to update keys' });
  }
});

/**
 * GET /api/users/me/contacts
 * Get list of users the current user has chatted with
 */
router.get('/me/contacts', async (req, res) => {
  try {
    const Message = require('../models/Message');
    
    // Find all unique users the current user has messaged with
    const sentMessages = await Message.distinct('receiver', { sender: req.userId });
    const receivedMessages = await Message.distinct('sender', { receiver: req.userId });
    
    const contactIds = [...new Set([...sentMessages, ...receivedMessages])];
    
    const contacts = await User.find({
      _id: { $in: contactIds },
      isActive: true
    }).select('username publicKeys keyFingerprint');

    res.json(contacts.map(u => u.getPublicProfile()));

  } catch (error) {
    console.error('Get contacts error:', error);
    res.status(500).json({ error: 'Failed to get contacts' });
  }
});

module.exports = router;

