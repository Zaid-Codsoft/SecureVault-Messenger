/**
 * Socket.io Handler
 * Real-time messaging and notifications
 */

const jwt = require('jsonwebtoken');
const User = require('../models/User');
const SecurityLog = require('../models/SecurityLog');

const JWT_SECRET = process.env.JWT_SECRET || 'your-super-secret-jwt-key';

// Store connected users
const connectedUsers = new Map();

module.exports = function(io) {
  // Authentication middleware for socket connections
  io.use(async (socket, next) => {
    try {
      const token = socket.handshake.auth.token;
      
      if (!token) {
        return next(new Error('Authentication token required'));
      }

      const decoded = jwt.verify(token, JWT_SECRET);
      const user = await User.findById(decoded.userId).select('-passwordHash');

      if (!user || !user.isActive) {
        return next(new Error('User not found or inactive'));
      }

      socket.userId = user._id.toString();
      socket.user = user;
      next();
    } catch (error) {
      next(new Error('Invalid token'));
    }
  });

  io.on('connection', (socket) => {
    console.log(`User connected: ${socket.user.username} (${socket.userId})`);
    
    // Add user to connected users
    connectedUsers.set(socket.userId, socket.id);

    // Broadcast online status
    socket.broadcast.emit('user:online', {
      userId: socket.userId,
      username: socket.user.username
    });

    // Join user's personal room
    socket.join(socket.userId);

    /**
     * Handle new encrypted message
     * Server relays encrypted message to recipient
     */
    socket.on('message:send', async (data) => {
      try {
        const { receiverId, encryptedMessage, messageId } = data;

        // Validate data
        if (!receiverId || !encryptedMessage || !messageId) {
          socket.emit('message:error', { error: 'Invalid message data' });
          return;
        }

        // Get recipient socket
        const recipientSocketId = connectedUsers.get(receiverId);

        if (recipientSocketId) {
          // Send to recipient if online
          io.to(recipientSocketId).emit('message:receive', {
            senderId: socket.userId,
            senderUsername: socket.user.username,
            encryptedMessage,
            messageId,
            timestamp: Date.now()
          });

          socket.emit('message:delivered', { messageId, status: 'delivered' });
        } else {
          // Recipient offline - message will be fetched when they reconnect
          socket.emit('message:delivered', { messageId, status: 'stored' });
        }

      } catch (error) {
        console.error('Socket message error:', error);
        socket.emit('message:error', { error: 'Failed to send message' });
      }
    });

    /**
     * Handle typing indicator
     */
    socket.on('typing:start', (data) => {
      const { receiverId } = data;
      const recipientSocketId = connectedUsers.get(receiverId);
      
      if (recipientSocketId) {
        io.to(recipientSocketId).emit('typing:update', {
          userId: socket.userId,
          username: socket.user.username,
          isTyping: true
        });
      }
    });

    socket.on('typing:stop', (data) => {
      const { receiverId } = data;
      const recipientSocketId = connectedUsers.get(receiverId);
      
      if (recipientSocketId) {
        io.to(recipientSocketId).emit('typing:update', {
          userId: socket.userId,
          username: socket.user.username,
          isTyping: false
        });
      }
    });

    /**
     * Handle key exchange events
     */
    socket.on('keyexchange:initiate', (data) => {
      const { responderId, keyExchangeId } = data;
      const recipientSocketId = connectedUsers.get(responderId);

      if (recipientSocketId) {
        io.to(recipientSocketId).emit('keyexchange:request', {
          initiatorId: socket.userId,
          initiatorUsername: socket.user.username,
          keyExchangeId
        });
      }
    });

    socket.on('keyexchange:respond', (data) => {
      const { initiatorId, keyExchangeId } = data;
      const initiatorSocketId = connectedUsers.get(initiatorId);

      if (initiatorSocketId) {
        io.to(initiatorSocketId).emit('keyexchange:response', {
          responderId: socket.userId,
          responderUsername: socket.user.username,
          keyExchangeId
        });
      }
    });

    socket.on('keyexchange:confirm', (data) => {
      const { otherUserId, keyExchangeId } = data;
      const otherSocketId = connectedUsers.get(otherUserId);

      if (otherSocketId) {
        io.to(otherSocketId).emit('keyexchange:confirmed', {
          userId: socket.userId,
          username: socket.user.username,
          keyExchangeId
        });
      }
    });

    /**
     * Handle file sharing notifications
     */
    socket.on('file:shared', (data) => {
      const { recipientIds, fileId, encryptedMetadata } = data;

      for (const recipientId of recipientIds) {
        const recipientSocketId = connectedUsers.get(recipientId);
        
        if (recipientSocketId) {
          io.to(recipientSocketId).emit('file:received', {
            senderId: socket.userId,
            senderUsername: socket.user.username,
            fileId,
            encryptedMetadata
          });
        }
      }
    });

    /**
     * Check if user is online
     */
    socket.on('user:check-online', (data) => {
      const { userIds } = data;
      const onlineStatus = {};

      for (const userId of userIds) {
        onlineStatus[userId] = connectedUsers.has(userId);
      }

      socket.emit('user:online-status', onlineStatus);
    });

    /**
     * Handle disconnect
     */
    socket.on('disconnect', () => {
      console.log(`User disconnected: ${socket.user.username} (${socket.userId})`);
      
      // Remove from connected users
      connectedUsers.delete(socket.userId);

      // Broadcast offline status
      socket.broadcast.emit('user:offline', {
        userId: socket.userId,
        username: socket.user.username
      });
    });

    /**
     * Handle errors
     */
    socket.on('error', (error) => {
      console.error('Socket error:', error);
      
      SecurityLog.logEvent({
        eventType: 'SERVER_ERROR',
        severity: 'error',
        userId: socket.userId,
        details: { error: error.message, type: 'socket_error' }
      }).catch(console.error);
    });
  });

  // Helper function to get online users
  io.getOnlineUsers = () => Array.from(connectedUsers.keys());
  io.isUserOnline = (userId) => connectedUsers.has(userId);
};

