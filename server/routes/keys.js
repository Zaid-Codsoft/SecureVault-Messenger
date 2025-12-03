/**
 * Key Exchange Routes
 * Handles ECDH key exchange protocol with digital signatures
 * 
 * Protocol Flow:
 * 1. Initiator creates ephemeral ECDH key pair
 * 2. Initiator signs their ephemeral public key with their signing key
 * 3. Initiator sends { ephemeralPublicKey, signature } to server
 * 4. Responder receives, verifies signature, creates their own ephemeral key pair
 * 5. Responder signs their ephemeral public key
 * 6. Both derive shared secret using ECDH
 * 7. Session key derived using HKDF/SHA-256
 * 8. Key confirmation message exchanged
 */

const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const KeyExchange = require('../models/KeyExchange');
const User = require('../models/User');
const SecurityLog = require('../models/SecurityLog');

/**
 * POST /api/keys/initiate
 * Initiate key exchange with another user
 */
router.post('/initiate', async (req, res) => {
  try {
    const {
      responderId,
      ephemeralPublicKey,
      signature,
      nonce
    } = req.body;

    // Validate required fields
    if (!responderId || !ephemeralPublicKey || !signature || !nonce) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    // Check if responder exists
    const responder = await User.findById(responderId);
    if (!responder) {
      return res.status(404).json({ error: 'Responder not found' });
    }

    // Check for existing pending key exchange
    const existingExchange = await KeyExchange.findOne({
      initiator: req.userId,
      responder: responderId,
      status: 'pending'
    });

    if (existingExchange) {
      // Cancel old exchange
      existingExchange.status = 'expired';
      await existingExchange.save();
    }

    // Check for duplicate nonce
    const duplicateNonce = await KeyExchange.findOne({ nonce });
    if (duplicateNonce) {
      await SecurityLog.logEvent({
        eventType: 'REPLAY_ATTACK_DETECTED',
        severity: 'critical',
        userId: req.userId,
        targetUserId: responderId,
        details: { nonce, action: 'key_exchange_initiate' },
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
      return res.status(400).json({ error: 'Replay attack detected: duplicate nonce' });
    }

    // Create key exchange session
    const keyExchange = new KeyExchange({
      initiator: req.userId,
      responder: responderId,
      initiatorEphemeralKey: ephemeralPublicKey,
      initiatorSignature: signature,
      nonce,
      status: 'pending'
    });

    await keyExchange.save();

    // Log key exchange initiation
    await SecurityLog.logEvent({
      eventType: 'KEY_EXCHANGE_INITIATED',
      severity: 'info',
      userId: req.userId,
      targetUserId: responderId,
      details: {
        keyExchangeId: keyExchange._id,
        nonce
      },
      ipAddress: req.ip,
      userAgent: req.get('User-Agent')
    });

    res.status(201).json({
      message: 'Key exchange initiated',
      keyExchangeId: keyExchange._id,
      initiatorPublicKeys: req.user.publicKeys,
      responderPublicKeys: responder.publicKeys
    });

  } catch (error) {
    console.error('Key exchange initiation error:', error);
    
    await SecurityLog.logEvent({
      eventType: 'KEY_EXCHANGE_FAILED',
      severity: 'error',
      userId: req.userId,
      details: { error: error.message, action: 'initiate' },
      ipAddress: req.ip,
      userAgent: req.get('User-Agent')
    });

    res.status(500).json({ error: 'Failed to initiate key exchange' });
  }
});

/**
 * POST /api/keys/respond/:keyExchangeId
 * Respond to a key exchange request
 */
router.post('/respond/:keyExchangeId', async (req, res) => {
  try {
    const { keyExchangeId } = req.params;
    const { ephemeralPublicKey, signature } = req.body;

    if (!ephemeralPublicKey || !signature) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    // Find key exchange
    const keyExchange = await KeyExchange.findById(keyExchangeId);

    if (!keyExchange) {
      return res.status(404).json({ error: 'Key exchange not found' });
    }

    // Verify responder is the intended recipient
    if (keyExchange.responder.toString() !== req.userId.toString()) {
      await SecurityLog.logEvent({
        eventType: 'MITM_ATTEMPT_DETECTED',
        severity: 'critical',
        userId: req.userId,
        details: {
          keyExchangeId,
          expectedResponder: keyExchange.responder,
          actualResponder: req.userId
        },
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
      return res.status(403).json({ error: 'Not authorized to respond to this key exchange' });
    }

    // Check if expired
    if (keyExchange.isExpired()) {
      keyExchange.status = 'expired';
      await keyExchange.save();
      return res.status(400).json({ error: 'Key exchange has expired' });
    }

    // Check status
    if (keyExchange.status !== 'pending') {
      return res.status(400).json({ error: `Key exchange is ${keyExchange.status}` });
    }

    // Update key exchange
    keyExchange.responderEphemeralKey = ephemeralPublicKey;
    keyExchange.responderSignature = signature;
    await keyExchange.updateStatus('responded');

    // Get initiator info
    const initiator = await User.findById(keyExchange.initiator).select('username publicKeys keyFingerprint');

    // Log response
    await SecurityLog.logEvent({
      eventType: 'KEY_EXCHANGE_COMPLETED',
      severity: 'info',
      userId: req.userId,
      targetUserId: keyExchange.initiator,
      details: { keyExchangeId, action: 'responded' },
      ipAddress: req.ip,
      userAgent: req.get('User-Agent')
    });

    res.json({
      message: 'Key exchange response sent',
      keyExchangeId: keyExchange._id,
      initiatorEphemeralKey: keyExchange.initiatorEphemeralKey,
      initiatorSignature: keyExchange.initiatorSignature,
      initiatorPublicKeys: initiator.publicKeys
    });

  } catch (error) {
    console.error('Key exchange response error:', error);
    
    await SecurityLog.logEvent({
      eventType: 'KEY_EXCHANGE_FAILED',
      severity: 'error',
      userId: req.userId,
      details: { error: error.message, action: 'respond' },
      ipAddress: req.ip,
      userAgent: req.get('User-Agent')
    });

    res.status(500).json({ error: 'Failed to respond to key exchange' });
  }
});

/**
 * POST /api/keys/confirm/:keyExchangeId
 * Confirm key exchange (send key confirmation message)
 */
router.post('/confirm/:keyExchangeId', async (req, res) => {
  try {
    const { keyExchangeId } = req.params;
    const { keyHash } = req.body;

    if (!keyHash) {
      return res.status(400).json({ error: 'Key hash required for confirmation' });
    }

    const keyExchange = await KeyExchange.findById(keyExchangeId);

    if (!keyExchange) {
      return res.status(404).json({ error: 'Key exchange not found' });
    }

    // Verify user is part of this exchange
    const isInitiator = keyExchange.initiator.toString() === req.userId.toString();
    const isResponder = keyExchange.responder.toString() === req.userId.toString();

    if (!isInitiator && !isResponder) {
      return res.status(403).json({ error: 'Not authorized for this key exchange' });
    }

    // Check status
    if (keyExchange.status !== 'responded' && keyExchange.status !== 'confirmed') {
      return res.status(400).json({ error: `Key exchange is ${keyExchange.status}, cannot confirm` });
    }

    // Update confirmation status
    if (isInitiator) {
      keyExchange.keyConfirmation.initiatorConfirmed = true;
    } else {
      keyExchange.keyConfirmation.responderConfirmed = true;
    }

    // Store key hash for verification (first one sets it)
    if (!keyExchange.keyConfirmation.keyHash) {
      keyExchange.keyConfirmation.keyHash = keyHash;
    } else if (keyExchange.keyConfirmation.keyHash !== keyHash) {
      // Key mismatch - possible MITM
      await SecurityLog.logEvent({
        eventType: 'MITM_ATTEMPT_DETECTED',
        severity: 'critical',
        userId: req.userId,
        details: {
          keyExchangeId,
          reason: 'Key hash mismatch during confirmation',
          expectedHash: keyExchange.keyConfirmation.keyHash,
          receivedHash: keyHash
        },
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });

      keyExchange.status = 'failed';
      await keyExchange.save();

      return res.status(400).json({ error: 'Key confirmation failed: hash mismatch (possible MITM attack)' });
    }

    // Check if both parties confirmed
    const fullyConfirmed = 
      keyExchange.keyConfirmation.initiatorConfirmed && 
      keyExchange.keyConfirmation.responderConfirmed;

    if (fullyConfirmed) {
      await keyExchange.updateStatus('confirmed');
      
      await SecurityLog.logEvent({
        eventType: 'KEY_CONFIRMATION_SUCCESS',
        severity: 'info',
        userId: req.userId,
        targetUserId: isInitiator ? keyExchange.responder : keyExchange.initiator,
        details: { keyExchangeId },
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
    }

    await keyExchange.save();

    res.json({
      message: fullyConfirmed ? 'Key exchange fully confirmed' : 'Confirmation recorded, waiting for other party',
      confirmed: fullyConfirmed,
      keyExchangeId: keyExchange._id
    });

  } catch (error) {
    console.error('Key confirmation error:', error);
    
    await SecurityLog.logEvent({
      eventType: 'KEY_CONFIRMATION_FAILURE',
      severity: 'error',
      userId: req.userId,
      details: { error: error.message },
      ipAddress: req.ip,
      userAgent: req.get('User-Agent')
    });

    res.status(500).json({ error: 'Failed to confirm key exchange' });
  }
});

/**
 * GET /api/keys/pending
 * Get pending key exchange requests for current user
 */
router.get('/pending', async (req, res) => {
  try {
    const pendingExchanges = await KeyExchange.find({
      responder: req.userId,
      status: 'pending',
      expiresAt: { $gt: new Date() }
    })
    .populate('initiator', 'username publicKeys keyFingerprint')
    .sort({ createdAt: -1 });

    res.json(pendingExchanges.map(ex => ({
      keyExchangeId: ex._id,
      initiator: ex.initiator.getPublicProfile(),
      initiatorEphemeralKey: ex.initiatorEphemeralKey,
      initiatorSignature: ex.initiatorSignature,
      nonce: ex.nonce,
      createdAt: ex.createdAt,
      expiresAt: ex.expiresAt
    })));

  } catch (error) {
    console.error('Get pending key exchanges error:', error);
    res.status(500).json({ error: 'Failed to get pending key exchanges' });
  }
});

/**
 * GET /api/keys/status/:keyExchangeId
 * Get key exchange status
 */
router.get('/status/:keyExchangeId', async (req, res) => {
  try {
    const { keyExchangeId } = req.params;

    const keyExchange = await KeyExchange.findById(keyExchangeId)
      .populate('initiator', 'username publicKeys')
      .populate('responder', 'username publicKeys');

    if (!keyExchange) {
      return res.status(404).json({ error: 'Key exchange not found' });
    }

    // Verify user is part of this exchange
    const isInitiator = keyExchange.initiator._id.toString() === req.userId.toString();
    const isResponder = keyExchange.responder._id.toString() === req.userId.toString();

    if (!isInitiator && !isResponder) {
      return res.status(403).json({ error: 'Not authorized to view this key exchange' });
    }

    res.json({
      keyExchangeId: keyExchange._id,
      status: keyExchange.status,
      initiator: keyExchange.initiator.getPublicProfile(),
      responder: keyExchange.responder.getPublicProfile(),
      initiatorEphemeralKey: keyExchange.initiatorEphemeralKey,
      initiatorSignature: keyExchange.initiatorSignature,
      responderEphemeralKey: keyExchange.responderEphemeralKey,
      responderSignature: keyExchange.responderSignature,
      keyConfirmation: keyExchange.keyConfirmation,
      timestamps: keyExchange.timestamps,
      isExpired: keyExchange.isExpired()
    });

  } catch (error) {
    console.error('Get key exchange status error:', error);
    res.status(500).json({ error: 'Failed to get key exchange status' });
  }
});

module.exports = router;

