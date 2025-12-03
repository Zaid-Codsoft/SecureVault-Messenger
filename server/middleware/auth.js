/**
 * Authentication Middleware
 * JWT token verification and user authentication
 */

const jwt = require('jsonwebtoken');
const User = require('../models/User');
const SecurityLog = require('../models/SecurityLog');

const JWT_SECRET = process.env.JWT_SECRET || 'your-super-secret-jwt-key';

/**
 * Verify JWT token and attach user to request
 */
const authenticateToken = async (req, res, next) => {
  try {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; // Bearer TOKEN

    if (!token) {
      await SecurityLog.logEvent({
        eventType: 'AUTH_TOKEN_INVALID',
        severity: 'warning',
        details: { reason: 'No token provided' },
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
      return res.status(401).json({ error: 'Access token required' });
    }

    // Verify token
    const decoded = jwt.verify(token, JWT_SECRET);
    
    // Get user from database
    const user = await User.findById(decoded.userId).select('-passwordHash');
    
    if (!user) {
      await SecurityLog.logEvent({
        eventType: 'AUTH_TOKEN_INVALID',
        severity: 'warning',
        details: { reason: 'User not found', userId: decoded.userId },
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
      return res.status(401).json({ error: 'User not found' });
    }

    if (!user.isActive) {
      await SecurityLog.logEvent({
        eventType: 'AUTH_TOKEN_INVALID',
        severity: 'warning',
        details: { reason: 'Account deactivated' },
        userId: user._id,
        username: user.username,
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
      return res.status(401).json({ error: 'Account is deactivated' });
    }

    // Attach user to request
    req.user = user;
    req.userId = user._id;
    next();
  } catch (error) {
    if (error.name === 'TokenExpiredError') {
      await SecurityLog.logEvent({
        eventType: 'AUTH_TOKEN_EXPIRED',
        severity: 'info',
        details: { expiredAt: error.expiredAt },
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
      return res.status(401).json({ error: 'Token expired' });
    }

    if (error.name === 'JsonWebTokenError') {
      await SecurityLog.logEvent({
        eventType: 'AUTH_TOKEN_INVALID',
        severity: 'warning',
        details: { reason: error.message },
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
      return res.status(401).json({ error: 'Invalid token' });
    }

    console.error('Auth middleware error:', error);
    return res.status(500).json({ error: 'Authentication failed' });
  }
};

/**
 * Generate JWT token for user
 */
const generateToken = (userId) => {
  return jwt.sign(
    { userId },
    JWT_SECRET,
    { expiresIn: process.env.JWT_EXPIRES_IN || '7d' }
  );
};

/**
 * Verify signature timestamp (within 5 minutes)
 */
const verifyTimestamp = (timestamp, toleranceMs = 300000) => {
  const now = Date.now();
  return Math.abs(now - timestamp) <= toleranceMs;
};

module.exports = {
  authenticateToken,
  generateToken,
  verifyTimestamp
};

