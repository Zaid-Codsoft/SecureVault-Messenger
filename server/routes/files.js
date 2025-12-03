/**
 * File Routes
 * Handles encrypted file upload, download, and sharing
 * 
 * IMPORTANT: Server NEVER sees file contents in plaintext
 * - Files are encrypted client-side before upload
 * - Server stores only encrypted chunks
 * - Decryption happens client-side after download
 */

const express = require('express');
const router = express.Router();
const EncryptedFile = require('../models/EncryptedFile');
const Message = require('../models/Message');
const SecurityLog = require('../models/SecurityLog');

/**
 * POST /api/files/upload
 * Upload an encrypted file
 */
router.post('/upload', async (req, res) => {
  try {
    const {
      encryptedMetadata, // { encryptedFilename, encryptedMimeType, iv, authTag }
      chunks, // [{ chunkIndex, encryptedData, iv, authTag }]
      originalFileHash,
      signature,
      recipients // [{ userId, encryptedFileKey }]
    } = req.body;

    // Validate required fields
    if (!encryptedMetadata || !chunks || !originalFileHash || !signature || !recipients) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    if (!Array.isArray(chunks) || chunks.length === 0) {
      return res.status(400).json({ error: 'No file chunks provided' });
    }

    if (!Array.isArray(recipients) || recipients.length === 0) {
      return res.status(400).json({ error: 'No recipients specified' });
    }

    // Validate chunk structure
    for (const chunk of chunks) {
      if (chunk.chunkIndex === undefined || !chunk.encryptedData || !chunk.iv || !chunk.authTag) {
        return res.status(400).json({ error: 'Invalid chunk structure' });
      }
    }

    // Calculate total encrypted size
    const encryptedSize = chunks.reduce((total, chunk) => total + chunk.encryptedData.length, 0);

    // Create encrypted file record
    const encryptedFile = new EncryptedFile({
      owner: req.userId,
      recipients: recipients.map(r => ({
        user: r.userId,
        encryptedFileKey: r.encryptedFileKey
      })),
      encryptedMetadata,
      encryptedSize,
      originalFileHash,
      chunks: chunks.sort((a, b) => a.chunkIndex - b.chunkIndex),
      totalChunks: chunks.length,
      signature
    });

    await encryptedFile.save();

    // Log file upload
    await SecurityLog.logEvent({
      eventType: 'FILE_UPLOAD_SUCCESS',
      severity: 'info',
      userId: req.userId,
      fileId: encryptedFile._id,
      details: {
        encryptedSize,
        totalChunks: chunks.length,
        recipientCount: recipients.length,
        fileHash: originalFileHash
      },
      ipAddress: req.ip,
      userAgent: req.get('User-Agent')
    });

    res.status(201).json({
      message: 'File uploaded successfully',
      fileId: encryptedFile._id,
      encryptedSize,
      totalChunks: encryptedFile.totalChunks
    });

  } catch (error) {
    console.error('File upload error:', error);
    console.error('Error stack:', error.stack);
    
    await SecurityLog.logEvent({
      eventType: 'FILE_UPLOAD_FAILURE',
      severity: 'error',
      userId: req.userId,
      details: { error: error.message, stack: error.stack },
      ipAddress: req.ip,
      userAgent: req.get('User-Agent')
    });

    res.status(500).json({ error: 'Failed to upload file', details: error.message });
  }
});

/**
 * GET /api/files/:fileId
 * Download an encrypted file
 */
router.get('/:fileId', async (req, res) => {
  try {
    const { fileId } = req.params;

    const encryptedFile = await EncryptedFile.findById(fileId);

    if (!encryptedFile) {
      return res.status(404).json({ error: 'File not found' });
    }

    // Check access
    if (!encryptedFile.hasAccess(req.userId)) {
      await SecurityLog.logEvent({
        eventType: 'FILE_ACCESS_DENIED',
        severity: 'warning',
        userId: req.userId,
        fileId: encryptedFile._id,
        details: { ownerId: encryptedFile.owner },
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
      return res.status(403).json({ error: 'Access denied' });
    }

    // Check expiry
    if (encryptedFile.expiresAt && new Date() > encryptedFile.expiresAt) {
      return res.status(410).json({ error: 'File has expired' });
    }

    // Get encrypted file key for this user
    const encryptedFileKey = encryptedFile.getEncryptedKeyForUser(req.userId);

    if (!encryptedFileKey) {
      return res.status(403).json({ error: 'No encryption key available for this user' });
    }

    // Increment download count
    encryptedFile.downloadCount += 1;
    await encryptedFile.save();

    // Log file download
    await SecurityLog.logEvent({
      eventType: 'FILE_DOWNLOAD_SUCCESS',
      severity: 'info',
      userId: req.userId,
      fileId: encryptedFile._id,
      details: { downloadCount: encryptedFile.downloadCount },
      ipAddress: req.ip,
      userAgent: req.get('User-Agent')
    });

    res.json({
      fileId: encryptedFile._id,
      encryptedMetadata: encryptedFile.encryptedMetadata,
      chunks: encryptedFile.chunks,
      totalChunks: encryptedFile.totalChunks,
      encryptedFileKey,
      originalFileHash: encryptedFile.originalFileHash,
      signature: encryptedFile.signature,
      owner: encryptedFile.owner
    });

  } catch (error) {
    console.error('File download error:', error);
    
    await SecurityLog.logEvent({
      eventType: 'FILE_DOWNLOAD_FAILURE',
      severity: 'error',
      userId: req.userId,
      details: { error: error.message, fileId: req.params.fileId },
      ipAddress: req.ip,
      userAgent: req.get('User-Agent')
    });

    res.status(500).json({ error: 'Failed to download file' });
  }
});

/**
 * GET /api/files/:fileId/metadata
 * Get only file metadata (without chunks)
 */
router.get('/:fileId/metadata', async (req, res) => {
  try {
    const { fileId } = req.params;

    const encryptedFile = await EncryptedFile.findById(fileId).select('-chunks');

    if (!encryptedFile) {
      return res.status(404).json({ error: 'File not found' });
    }

    if (!encryptedFile.hasAccess(req.userId)) {
      return res.status(403).json({ error: 'Access denied' });
    }

    const encryptedFileKey = encryptedFile.getEncryptedKeyForUser(req.userId);

    res.json({
      fileId: encryptedFile._id,
      encryptedMetadata: encryptedFile.encryptedMetadata,
      encryptedSize: encryptedFile.encryptedSize,
      totalChunks: encryptedFile.totalChunks,
      encryptedFileKey,
      owner: encryptedFile.owner,
      createdAt: encryptedFile.createdAt
    });

  } catch (error) {
    console.error('Get file metadata error:', error);
    res.status(500).json({ error: 'Failed to get file metadata' });
  }
});

/**
 * POST /api/files/:fileId/share
 * Share a file with additional recipients
 */
router.post('/:fileId/share', async (req, res) => {
  try {
    const { fileId } = req.params;
    const { recipients } = req.body; // [{ userId, encryptedFileKey }]

    if (!Array.isArray(recipients) || recipients.length === 0) {
      return res.status(400).json({ error: 'No recipients specified' });
    }

    const encryptedFile = await EncryptedFile.findById(fileId);

    if (!encryptedFile) {
      return res.status(404).json({ error: 'File not found' });
    }

    // Only owner can share
    if (encryptedFile.owner.toString() !== req.userId.toString()) {
      return res.status(403).json({ error: 'Only owner can share files' });
    }

    // Add new recipients
    for (const recipient of recipients) {
      const existingRecipient = encryptedFile.recipients.find(
        r => r.user.toString() === recipient.userId
      );

      if (!existingRecipient) {
        encryptedFile.recipients.push({
          user: recipient.userId,
          encryptedFileKey: recipient.encryptedFileKey
        });
      }
    }

    await encryptedFile.save();

    res.json({
      message: 'File shared successfully',
      recipientCount: encryptedFile.recipients.length
    });

  } catch (error) {
    console.error('Share file error:', error);
    res.status(500).json({ error: 'Failed to share file' });
  }
});

/**
 * DELETE /api/files/:fileId
 * Delete an encrypted file
 */
router.delete('/:fileId', async (req, res) => {
  try {
    const { fileId } = req.params;

    const encryptedFile = await EncryptedFile.findById(fileId);

    if (!encryptedFile) {
      return res.status(404).json({ error: 'File not found' });
    }

    // Only owner can delete
    if (encryptedFile.owner.toString() !== req.userId.toString()) {
      return res.status(403).json({ error: 'Only owner can delete files' });
    }

    await EncryptedFile.deleteOne({ _id: fileId });

    res.json({ message: 'File deleted successfully' });

  } catch (error) {
    console.error('Delete file error:', error);
    res.status(500).json({ error: 'Failed to delete file' });
  }
});

/**
 * GET /api/files
 * Get list of user's files
 */
router.get('/', async (req, res) => {
  try {
    const { type = 'all' } = req.query;

    let query;
    if (type === 'owned') {
      query = { owner: req.userId };
    } else if (type === 'shared') {
      query = { 'recipients.user': req.userId, owner: { $ne: req.userId } };
    } else {
      query = {
        $or: [
          { owner: req.userId },
          { 'recipients.user': req.userId }
        ]
      };
    }

    const files = await EncryptedFile.find(query)
      .select('-chunks')
      .sort({ createdAt: -1 })
      .populate('owner', 'username');

    res.json(files.map(f => ({
      fileId: f._id,
      encryptedMetadata: f.encryptedMetadata,
      encryptedSize: f.encryptedSize,
      totalChunks: f.totalChunks,
      owner: f.owner,
      isOwner: f.owner._id.toString() === req.userId.toString(),
      createdAt: f.createdAt
    })));

  } catch (error) {
    console.error('List files error:', error);
    res.status(500).json({ error: 'Failed to list files' });
  }
});

module.exports = router;

