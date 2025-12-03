/**
 * Authentication Routes
 * Handles user registration and login
 * 
 * Security Features:
 * - Passwords are hashed with bcrypt (salted)
 * - Public keys are stored, private keys NEVER touch the server
 * - All auth attempts are logged
 */

const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const User = require('../models/User');
const SecurityLog = require('../models/SecurityLog');
const { generateToken } = require('../middleware/auth');

/**
 * POST /api/auth/register
 * Register a new user
 */
router.post('/register', async (req, res) => {
  try {
    const {
      username,
      email,
      password, // Client-side hashed password
      publicKeys, // { encryptionKey, signingKey }
      keyFingerprint
    } = req.body;

    // Validate required fields
    if (!username || !email || !password || !publicKeys || !keyFingerprint) {
      await SecurityLog.logEvent({
        eventType: 'AUTH_REGISTER_FAILURE',
        severity: 'warning',
        details: { reason: 'Missing required fields' },
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
      return res.status(400).json({ error: 'All fields are required' });
    }

    // Validate public keys format
    if (!publicKeys.encryptionKey || !publicKeys.signingKey) {
      await SecurityLog.logEvent({
        eventType: 'AUTH_REGISTER_FAILURE',
        severity: 'warning',
        details: { reason: 'Invalid public keys format' },
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
      return res.status(400).json({ error: 'Both encryption and signing public keys are required' });
    }

    // Check if username already exists
    const existingUser = await User.findOne({
      $or: [{ username }, { email }]
    });

    if (existingUser) {
      await SecurityLog.logEvent({
        eventType: 'AUTH_REGISTER_FAILURE',
        severity: 'info',
        details: { reason: 'Username or email already exists', username },
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
      return res.status(409).json({ error: 'Username or email already exists' });
    }

    // Create new user
    const user = new User({
      username,
      email,
      passwordHash: password, // Will be bcrypt hashed in pre-save hook
      publicKeys,
      keyFingerprint,
      keyCreatedAt: new Date()
    });

    await user.save();

    // Generate JWT token
    const token = generateToken(user._id);

    // Log successful registration
    await SecurityLog.logEvent({
      eventType: 'AUTH_REGISTER_SUCCESS',
      severity: 'info',
      userId: user._id,
      username: user.username,
      details: { keyFingerprint },
      ipAddress: req.ip,
      userAgent: req.get('User-Agent')
    });

    res.status(201).json({
      message: 'Registration successful',
      token,
      user: user.getPublicProfile()
    });

  } catch (error) {
    console.error('Registration error:', error);
    
    await SecurityLog.logEvent({
      eventType: 'AUTH_REGISTER_FAILURE',
      severity: 'error',
      details: { error: error.message },
      ipAddress: req.ip,
      userAgent: req.get('User-Agent')
    });

    res.status(500).json({ error: 'Registration failed' });
  }
});

/**
 * POST /api/auth/login
 * Login existing user
 */
router.post('/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      await SecurityLog.logEvent({
        eventType: 'AUTH_LOGIN_FAILURE',
        severity: 'warning',
        details: { reason: 'Missing credentials' },
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
      return res.status(400).json({ error: 'Username and password are required' });
    }

    // Find user
    const user = await User.findOne({ username });

    if (!user) {
      await SecurityLog.logEvent({
        eventType: 'AUTH_LOGIN_FAILURE',
        severity: 'warning',
        username,
        details: { reason: 'User not found' },
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Verify password
    const isValid = await user.verifyPassword(password);

    if (!isValid) {
      await SecurityLog.logEvent({
        eventType: 'AUTH_LOGIN_FAILURE',
        severity: 'warning',
        userId: user._id,
        username: user.username,
        details: { reason: 'Invalid password' },
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Check if account is active
    if (!user.isActive) {
      await SecurityLog.logEvent({
        eventType: 'AUTH_LOGIN_FAILURE',
        severity: 'warning',
        userId: user._id,
        username: user.username,
        details: { reason: 'Account deactivated' },
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
      return res.status(401).json({ error: 'Account is deactivated' });
    }

    // Update last login
    user.lastLogin = new Date();
    await user.save();

    // Generate token
    const token = generateToken(user._id);

    // Log successful login
    await SecurityLog.logEvent({
      eventType: 'AUTH_LOGIN_SUCCESS',
      severity: 'info',
      userId: user._id,
      username: user.username,
      details: {},
      ipAddress: req.ip,
      userAgent: req.get('User-Agent')
    });

    res.json({
      message: 'Login successful',
      token,
      user: user.getPublicProfile()
    });

  } catch (error) {
    console.error('Login error:', error);
    
    await SecurityLog.logEvent({
      eventType: 'AUTH_LOGIN_FAILURE',
      severity: 'error',
      details: { error: error.message },
      ipAddress: req.ip,
      userAgent: req.get('User-Agent')
    });

    res.status(500).json({ error: 'Login failed' });
  }
});

/**
 * POST /api/auth/logout
 * Logout user (client-side token invalidation)
 */
router.post('/logout', async (req, res) => {
  // JWT tokens are stateless, so logout is handled client-side
  // We just log the event
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (token) {
    try {
      const jwt = require('jsonwebtoken');
      const decoded = jwt.decode(token);
      
      await SecurityLog.logEvent({
        eventType: 'AUTH_LOGOUT',
        severity: 'info',
        userId: decoded?.userId,
        details: {},
        ipAddress: req.ip,
        userAgent: req.get('User-Agent')
      });
    } catch (e) {
      // Ignore decode errors
    }
  }

  res.json({ message: 'Logged out successfully' });
});

/**
 * POST /api/auth/verify
 * Verify if token is valid
 */
router.post('/verify', async (req, res) => {
  try {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
      return res.status(401).json({ valid: false, error: 'No token provided' });
    }

    const jwt = require('jsonwebtoken');
    const decoded = jwt.verify(token, process.env.JWT_SECRET || 'your-super-secret-jwt-key');
    
    const user = await User.findById(decoded.userId).select('-passwordHash');
    
    if (!user || !user.isActive) {
      return res.status(401).json({ valid: false, error: 'User not found or inactive' });
    }

    res.json({
      valid: true,
      user: user.getPublicProfile()
    });

  } catch (error) {
    res.status(401).json({ valid: false, error: 'Invalid token' });
  }
});

module.exports = router;

