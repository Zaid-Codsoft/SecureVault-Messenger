/**
 * Socket.io Service
 * Real-time communication for messages and notifications
 */

import { io } from 'socket.io-client';

const SOCKET_URL = process.env.REACT_APP_SOCKET_URL || 'http://localhost:5000';

let socket = null;
let eventHandlers = new Map();

/**
 * Connect to socket server
 */
export function connect(token) {
  if (socket?.connected) {
    return socket;
  }

  socket = io(SOCKET_URL, {
    auth: { token },
    transports: ['websocket', 'polling'],
    reconnection: true,
    reconnectionAttempts: 5,
    reconnectionDelay: 1000
  });

  socket.on('connect', () => {
    console.log('🔌 Socket connected');
  });

  socket.on('disconnect', (reason) => {
    console.log('🔌 Socket disconnected:', reason);
  });

  socket.on('connect_error', (error) => {
    console.error('Socket connection error:', error.message);
  });

  return socket;
}

/**
 * Disconnect from socket server
 */
export function disconnect() {
  if (socket) {
    socket.disconnect();
    socket = null;
    eventHandlers.clear();
    console.log('🔌 Socket disconnected manually');
  }
}

/**
 * Get socket instance
 */
export function getSocket() {
  return socket;
}

/**
 * Check if connected
 */
export function isConnected() {
  return socket?.connected || false;
}

/**
 * Subscribe to an event
 */
export function on(event, handler) {
  if (!socket) {
    console.warn('Socket not connected');
    return;
  }

  // Store handler for cleanup
  if (!eventHandlers.has(event)) {
    eventHandlers.set(event, new Set());
  }
  eventHandlers.get(event).add(handler);

  socket.on(event, handler);
}

/**
 * Unsubscribe from an event
 */
export function off(event, handler) {
  if (!socket) return;

  if (handler) {
    socket.off(event, handler);
    eventHandlers.get(event)?.delete(handler);
  } else {
    socket.off(event);
    eventHandlers.delete(event);
  }
}

/**
 * Emit an event
 */
export function emit(event, data) {
  if (!socket?.connected) {
    console.warn('Socket not connected, cannot emit:', event);
    return false;
  }

  socket.emit(event, data);
  return true;
}

// Specific event emitters
export const socketEvents = {
  // Messages
  sendMessage: (receiverId, encryptedMessage, messageId) => {
    emit('message:send', { receiverId, encryptedMessage, messageId });
  },

  // Typing indicators
  startTyping: (receiverId) => {
    emit('typing:start', { receiverId });
  },

  stopTyping: (receiverId) => {
    emit('typing:stop', { receiverId });
  },

  // Key exchange
  initiateKeyExchange: (responderId, keyExchangeId) => {
    emit('keyexchange:initiate', { responderId, keyExchangeId });
  },

  respondKeyExchange: (initiatorId, keyExchangeId) => {
    emit('keyexchange:respond', { initiatorId, keyExchangeId });
  },

  confirmKeyExchange: (otherUserId, keyExchangeId) => {
    emit('keyexchange:confirm', { otherUserId, keyExchangeId });
  },

  // File sharing
  notifyFileShared: (recipientIds, fileId, encryptedMetadata) => {
    emit('file:shared', { recipientIds, fileId, encryptedMetadata });
  },

  // Online status
  checkOnlineStatus: (userIds) => {
    emit('user:check-online', { userIds });
  }
};

export default {
  connect,
  disconnect,
  getSocket,
  isConnected,
  on,
  off,
  emit,
  ...socketEvents
};

