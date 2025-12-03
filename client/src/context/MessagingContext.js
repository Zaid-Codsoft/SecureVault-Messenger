/**
 * Messaging Context
 * Manages encrypted messaging state and operations
 * 
 * Simplified flow:
 * 1. Derive session key directly from sender's private key + receiver's public key (ECDH)
 * 2. Encrypt message with AES-256-GCM
 * 3. Sign the message
 * 4. Send to server
 */

import React, { createContext, useContext, useState, useEffect, useRef } from 'react';
import { useAuth } from './AuthContext';
import { messages as messagesApi, users as usersApi } from '../services/api';
import * as socket from '../services/socket';
import {
  encryptMessage,
  decryptMessage,
  signData,
  verifySignature,
  importPublicKey,
  generateNonce
} from '../crypto';

const MessagingContext = createContext(null);

export function MessagingProvider({ children }) {
  const { user, cryptoKeys } = useAuth();
  const [conversations, setConversations] = useState({});
  const [activeConversation, setActiveConversation] = useState(null);
  const [contacts, setContacts] = useState([]);
  const [onlineUsers, setOnlineUsers] = useState(new Set());
  const [typing, setTyping] = useState({});
  const [isLoadingMessages, setIsLoadingMessages] = useState(false);
  
  // Cache for derived session keys
  const sessionKeyCache = useRef({});
  // Track sequence numbers per user
  const sequenceNumbers = useRef({});
  // Track processed message IDs for replay protection
  const processedMessageIds = useRef(new Set());

  // Load contacts on mount
  useEffect(() => {
    if (user) {
      loadContacts();
    }
  }, [user]);

  // Reload active conversation when keys are unlocked
  useEffect(() => {
    if (cryptoKeys && activeConversation) {
      loadConversation(activeConversation);
    }
  }, [cryptoKeys]);

  // Set up socket event handlers
  useEffect(() => {
    if (!user) return;

    socket.on('message:receive', handleIncomingMessage);
    socket.on('typing:update', handleTypingUpdate);
    socket.on('user:online', handleUserOnline);
    socket.on('user:offline', handleUserOffline);
    socket.on('user:online-status', handleOnlineStatus);

    return () => {
      socket.off('message:receive');
      socket.off('typing:update');
      socket.off('user:online');
      socket.off('user:offline');
      socket.off('user:online-status');
    };
  }, [user, cryptoKeys]);

  // Load contacts from server and localStorage
  const loadContacts = async () => {
    try {
      // Load from server (users we've messaged)
      const response = await usersApi.getContacts();
      const serverContacts = response.data || [];
      
      // Load from localStorage (locally saved contacts)
      const storedContacts = JSON.parse(localStorage.getItem('contacts') || '[]');
      
      // Merge contacts (avoid duplicates)
      const allContacts = [...serverContacts];
      for (const stored of storedContacts) {
        if (!allContacts.find(c => c.id === stored.id)) {
          allContacts.push(stored);
        }
      }
      
      setContacts(allContacts);
      
      // Update localStorage with merged contacts
      localStorage.setItem('contacts', JSON.stringify(allContacts));
      
      const userIds = allContacts.map(c => c.id);
      if (userIds.length > 0) {
        socket.socketEvents.checkOnlineStatus(userIds);
      }
    } catch (err) {
      console.error('Failed to load contacts:', err);
      // Fallback to localStorage only
      const storedContacts = JSON.parse(localStorage.getItem('contacts') || '[]');
      setContacts(storedContacts);
    }
  };

  /**
   * Derive a session key using ECDH
   * This creates a shared secret between two users
   */
  const deriveSessionKey = async (otherUserId, otherPublicKeyJwk) => {
    // Check cache first
    if (sessionKeyCache.current[otherUserId]) {
      return sessionKeyCache.current[otherUserId];
    }

    if (!cryptoKeys || !cryptoKeys.encryptionPrivateKey) {
      throw new Error('Encryption keys not available');
    }

    // Import the other user's public key
    const otherPublicKey = await importPublicKey(otherPublicKeyJwk, 'ECDH');

    // Derive shared secret using ECDH
    const sharedSecret = await window.crypto.subtle.deriveBits(
      {
        name: 'ECDH',
        public: otherPublicKey
      },
      cryptoKeys.encryptionPrivateKey,
      256
    );

    // Import as HKDF key
    const sharedSecretKey = await window.crypto.subtle.importKey(
      'raw',
      sharedSecret,
      'HKDF',
      false,
      ['deriveKey']
    );

    // Derive AES-256-GCM key using HKDF
    const sessionKey = await window.crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: new TextEncoder().encode(`SecureVault-${[user.id, otherUserId].sort().join('-')}`),
        info: new TextEncoder().encode('message-encryption-v1')
      },
      sharedSecretKey,
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt']
    );

    // Cache the session key
    sessionKeyCache.current[otherUserId] = sessionKey;
    console.log('🔐 Derived session key for user:', otherUserId);
    
    return sessionKey;
  };

  /**
   * Send an encrypted message
   */
  const sendMessage = async (receiverId, plaintext) => {
    if (!cryptoKeys) {
      throw new Error('Keys not unlocked');
    }

    console.log('📤 Sending message to:', receiverId);

    // Get receiver's public keys
    const receiverData = await usersApi.getPublicKeys(receiverId);
    const receiverPublicKeys = receiverData.data.publicKeys;

    // Derive session key
    const sessionKey = await deriveSessionKey(receiverId, receiverPublicKeys.encryptionKey);

    // Generate message metadata for replay protection
    const messageId = generateMessageId();
    const nonce = generateNonce();
    const timestamp = Date.now();
    const sequenceNumber = getNextSequence(receiverId);

    // Encrypt the message with AES-256-GCM
    const encryptedContent = await encryptMessage(plaintext, sessionKey);

    // Create the message package to sign
    const messageData = {
      encryptedContent,
      messageId,
      nonce,
      timestamp,
      sequenceNumber
    };

    // Sign the message
    const signature = await signData(JSON.stringify(messageData), cryptoKeys.signingPrivateKey);

    // Encrypt session key for receiver (for server storage)
    const sessionKeyExport = await window.crypto.subtle.exportKey('raw', sessionKey);
    const encryptedSessionKey = arrayBufferToBase64(sessionKeyExport);

    // Send to server
    try {
      const response = await messagesApi.send({
        receiverId,
        encryptedContent,
        encryptedSessionKey,
        signature,
        messageId,
        nonce,
        timestamp,
        sequenceNumber
      });

      // Send via socket for real-time delivery
      socket.socketEvents.sendMessage(receiverId, {
        encryptedContent,
        signature,
        messageId,
        nonce,
        timestamp,
        sequenceNumber
      }, messageId);

      // Add to local conversation
      setConversations(prev => ({
        ...prev,
        [receiverId]: [
          ...(prev[receiverId] || []),
          {
            id: messageId,
            senderId: user.id,
            content: plaintext,
            timestamp,
            isOwn: true
          }
        ]
      }));

      console.log('✅ Message sent successfully');
      return response.data;

    } catch (err) {
      console.error('Failed to send message:', err);
      throw err;
    }
  };

  /**
   * Handle incoming messages via socket
   */
  const handleIncomingMessage = async (data) => {
    console.log('📩 Received message from:', data.senderUsername);

    if (!cryptoKeys) {
      console.warn('Cannot decrypt - keys not unlocked');
      return;
    }

    try {
      // Get sender's public keys
      const senderData = await usersApi.getPublicKeys(data.senderId);
      const senderPublicKeys = senderData.data.publicKeys;

      // Derive session key with sender
      const sessionKey = await deriveSessionKey(data.senderId, senderPublicKeys.encryptionKey);

      // Verify signature
      const messageData = {
        encryptedContent: data.encryptedMessage.encryptedContent,
        messageId: data.encryptedMessage.messageId,
        nonce: data.encryptedMessage.nonce,
        timestamp: data.encryptedMessage.timestamp,
        sequenceNumber: data.encryptedMessage.sequenceNumber
      };

      const senderSigningKey = await importPublicKey(senderPublicKeys.signingKey, 'ECDSA');
      const isValid = await verifySignature(
        JSON.stringify(messageData),
        data.encryptedMessage.signature,
        senderSigningKey
      );

      if (!isValid) {
        console.error('❌ Invalid signature!');
        await messagesApi.reportInvalidSignature({
          messageId: data.messageId,
          senderId: data.senderId,
          reason: 'Signature verification failed'
        });
        return;
      }

      // Check replay protection
      if (processedMessageIds.current.has(data.encryptedMessage.messageId)) {
        console.error('❌ Replay attack detected!');
        return;
      }

      // Decrypt message
      const plaintext = await decryptMessage(data.encryptedMessage.encryptedContent, sessionKey);

      // Mark as processed
      processedMessageIds.current.add(data.encryptedMessage.messageId);

      // Check if this is a file message
      let messageObj = {
        id: data.messageId,
        senderId: data.senderId,
        senderUsername: data.senderUsername,
        content: plaintext,
        timestamp: data.timestamp,
        isOwn: false,
        messageType: 'text'
      };

      // Try to parse as file message
      try {
        const parsed = JSON.parse(plaintext);
        if (parsed.type === 'file') {
          messageObj = {
            ...messageObj,
            type: 'file',
            messageType: 'file',
            fileId: parsed.fileId,
            fileName: parsed.fileName,
            fileSize: parsed.fileSize
          };
        }
      } catch (e) {
        // Not JSON, treat as regular text message
      }

      // Add to conversation
      setConversations(prev => ({
        ...prev,
        [data.senderId]: [
          ...(prev[data.senderId] || []),
          messageObj
        ]
      }));

      console.log('✅ Message decrypted successfully');

    } catch (err) {
      console.error('Failed to process message:', err);
    }
  };

  // Handle typing indicators
  const handleTypingUpdate = (data) => {
    setTyping(prev => ({
      ...prev,
      [data.userId]: data.isTyping
    }));
  };

  const handleUserOnline = (data) => {
    setOnlineUsers(prev => new Set([...prev, data.userId]));
  };

  const handleUserOffline = (data) => {
    setOnlineUsers(prev => {
      const updated = new Set(prev);
      updated.delete(data.userId);
      return updated;
    });
  };

  const handleOnlineStatus = (status) => {
    const online = new Set();
    Object.entries(status).forEach(([userId, isOnline]) => {
      if (isOnline) online.add(userId);
    });
    setOnlineUsers(online);
  };

  const sendTypingIndicator = (receiverId, isTyping) => {
    if (isTyping) {
      socket.socketEvents.startTyping(receiverId);
    } else {
      socket.socketEvents.stopTyping(receiverId);
    }
  };

  const loadConversation = async (userId) => {
    try {
      setActiveConversation(userId);
      setIsLoadingMessages(true);
      
      // Initialize empty conversation first
      if (!conversations[userId]) {
        setConversations(prev => ({
          ...prev,
          [userId]: []
        }));
      }

      // If we don't have crypto keys, can't decrypt messages
      if (!cryptoKeys) {
        console.warn('Keys not unlocked, cannot load encrypted messages');
        setIsLoadingMessages(false);
        return;
      }

      // Fetch messages from server
      console.log('📥 Loading messages from server...');
      const response = await messagesApi.getConversation(userId);
      const encryptedMessages = response.data;

      if (!encryptedMessages || encryptedMessages.length === 0) {
        return;
      }

      // Get other user's public keys for decryption
      const otherUserData = await usersApi.getPublicKeys(userId);
      const otherPublicKeys = otherUserData.data.publicKeys;

      // Derive session key for decryption
      const sessionKey = await deriveSessionKey(userId, otherPublicKeys.encryptionKey);

      // Decrypt each message
      const decryptedMessages = [];
      for (const msg of encryptedMessages) {
        try {
          // Determine if this is our message or theirs
          const isOwn = msg.sender._id === user.id || msg.sender === user.id;
          
          // Decrypt message content
          const plaintext = await decryptMessage(msg.encryptedContent, sessionKey);
          
          // Check if this is a file message
          let messageObj = {
            id: msg._id || msg.messageId,
            senderId: isOwn ? user.id : userId,
            content: plaintext,
            timestamp: msg.timestamp || new Date(msg.createdAt).getTime(),
            isOwn,
            messageType: msg.messageType || 'text'
          };
          
          // Parse file message content
          if (msg.messageType === 'file') {
            try {
              const fileData = JSON.parse(plaintext);
              messageObj = {
                ...messageObj,
                type: 'file',
                fileId: fileData.fileId,
                fileName: fileData.fileName,
                fileSize: fileData.fileSize
              };
            } catch (e) {
              // Not a valid file message JSON, treat as text
            }
          }
          
          decryptedMessages.push(messageObj);
        } catch (decryptErr) {
          console.error('Failed to decrypt message:', decryptErr);
          // Add placeholder for failed decryption
          decryptedMessages.push({
            id: msg._id || msg.messageId,
            senderId: msg.sender._id || msg.sender,
            content: '🔒 [Unable to decrypt message]',
            timestamp: msg.timestamp || new Date(msg.createdAt).getTime(),
            isOwn: msg.sender._id === user.id || msg.sender === user.id,
            messageType: 'text'
          });
        }
      }

      // Update conversations state
      setConversations(prev => ({
        ...prev,
        [userId]: decryptedMessages
      }));

      console.log(`✅ Loaded ${decryptedMessages.length} messages`);

    } catch (err) {
      console.error('Failed to load conversation:', err);
    } finally {
      setIsLoadingMessages(false);
    }
  };

  const searchUsers = async (query) => {
    if (!query || query.length < 2) return [];
    try {
      const response = await usersApi.search(query);
      return response.data;
    } catch (err) {
      console.error('Search failed:', err);
      return [];
    }
  };

  // Add a message to a conversation (used for file messages)
  const addMessageToConversation = (userId, message) => {
    setConversations(prev => ({
      ...prev,
      [userId]: [...(prev[userId] || []), message]
    }));
  };

  // Add user to contacts after starting conversation
  const addToContacts = (userInfo) => {
    if (!contacts.find(c => c.id === userInfo.id)) {
      setContacts(prev => [...prev, userInfo]);
      // Store in localStorage for persistence
      const storedContacts = JSON.parse(localStorage.getItem('contacts') || '[]');
      if (!storedContacts.find(c => c.id === userInfo.id)) {
        storedContacts.push(userInfo);
        localStorage.setItem('contacts', JSON.stringify(storedContacts));
      }
    }
  };

  // Helper functions
  const generateMessageId = () => {
    const timestamp = Date.now().toString(36);
    const random = window.crypto.getRandomValues(new Uint8Array(8));
    const randomHex = Array.from(random).map(b => b.toString(16).padStart(2, '0')).join('');
    return `msg_${timestamp}_${randomHex}`;
  };

  const getNextSequence = (userId) => {
    if (!sequenceNumbers.current[userId]) {
      sequenceNumbers.current[userId] = 0;
    }
    sequenceNumbers.current[userId] += 1;
    return sequenceNumbers.current[userId];
  };

  const arrayBufferToBase64 = (buffer) => {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  };

  const value = {
    conversations,
    activeConversation,
    contacts,
    onlineUsers,
    typing,
    isLoadingMessages,
    sendMessage,
    loadConversation,
    setActiveConversation,
    searchUsers,
    sendTypingIndicator,
    loadContacts,
    addToContacts,
    addMessageToConversation,
    isUserOnline: (userId) => onlineUsers.has(userId)
  };

  return (
    <MessagingContext.Provider value={value}>
      {children}
    </MessagingContext.Provider>
  );
}

export function useMessaging() {
  const context = useContext(MessagingContext);
  if (!context) {
    throw new Error('useMessaging must be used within a MessagingProvider');
  }
  return context;
}

export default MessagingContext;
