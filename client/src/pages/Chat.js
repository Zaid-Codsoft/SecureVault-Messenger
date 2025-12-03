/**
 * Chat Page - Main Messaging Interface
 */

import React, { useState, useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { useMessaging } from '../context/MessagingContext';
import { FileUpload, FileMessage } from '../components/FileSharing';
import './Chat.css';
import '../components/FileSharing.css';

function Chat() {
  const navigate = useNavigate();
  const { user, cryptoKeys, logout, unlockKeys, hasKeys } = useAuth();
  const { 
    conversations, 
    activeConversation,
    contacts,
    typing,
    isLoadingMessages,
    sendMessage,
    loadConversation,
    setActiveConversation,
    searchUsers,
    sendTypingIndicator,
    addToContacts,
    addMessageToConversation,
    isUserOnline
  } = useMessaging();

  const [message, setMessage] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [searchResults, setSearchResults] = useState([]);
  const [isSearching, setIsSearching] = useState(false);
  const [showUnlockModal, setShowUnlockModal] = useState(false);
  const [unlockPassword, setUnlockPassword] = useState('');
  const [unlockError, setUnlockError] = useState('');
  const [isSending, setIsSending] = useState(false);
  const [showSidebar, setShowSidebar] = useState(true);
  const [activeUserInfo, setActiveUserInfo] = useState(null);
  const [sendError, setSendError] = useState('');
  
  const messagesEndRef = useRef(null);
  const typingTimeoutRef = useRef(null);

  // Handle file shared - send as a message using the normal message flow
  const handleFileShared = async (fileInfo) => {
    const { recipientId, fileId, fileName, fileSize } = fileInfo;
    
    try {
      // Send file info as a regular encrypted message
      // This uses the same encryption as text messages, ensuring compatibility
      const fileMessageContent = `📎 FILE:${JSON.stringify({ fileId, fileName, fileSize })}`;
      await sendMessage(recipientId, fileMessageContent);
      console.log('✅ File message sent through messaging system');
    } catch (err) {
      console.error('Failed to send file message:', err);
      // Still add locally so user sees it
      addMessageToConversation(recipientId, {
        id: fileId,
        senderId: user.id,
        type: 'file',
        messageType: 'file', 
        fileId,
        fileName,
        fileSize,
        content: `📎 FILE:${JSON.stringify({ fileId, fileName, fileSize })}`,
        timestamp: Date.now(),
        isOwn: true
      });
    }
  };

  // Show unlock modal if keys not available
  useEffect(() => {
    if (user && !hasKeys) {
      setShowUnlockModal(true);
    }
  }, [user, hasKeys]);

  // Scroll to bottom on new messages
  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [conversations, activeConversation]);

  // Search users with debounce
  useEffect(() => {
    const timer = setTimeout(async () => {
      if (searchQuery.length >= 2) {
        setIsSearching(true);
        const results = await searchUsers(searchQuery);
        setSearchResults(results);
        setIsSearching(false);
      } else {
        setSearchResults([]);
      }
    }, 300);

    return () => clearTimeout(timer);
  }, [searchQuery, searchUsers]);

  // Handle unlock keys
  const handleUnlock = async (e) => {
    e.preventDefault();
    setUnlockError('');
    
    try {
      await unlockKeys(unlockPassword);
      setShowUnlockModal(false);
      setUnlockPassword('');
    } catch (err) {
      setUnlockError(err.message);
    }
  };

  // Handle send message
  const handleSendMessage = async (e) => {
    e.preventDefault();
    if (!message.trim() || !activeConversation || isSending) return;

    const messageText = message;
    setMessage('');
    setIsSending(true);
    setSendError('');

    try {
      await sendMessage(activeConversation, messageText);
    } catch (err) {
      console.error('Failed to send message:', err);
      setSendError('Failed to send message. Please try again.');
      setMessage(messageText); // Restore message on failure
    } finally {
      setIsSending(false);
    }
  };

  // Handle typing indicator
  const handleTyping = (e) => {
    setMessage(e.target.value);

    if (activeConversation) {
      sendTypingIndicator(activeConversation, true);
      
      if (typingTimeoutRef.current) {
        clearTimeout(typingTimeoutRef.current);
      }
      
      typingTimeoutRef.current = setTimeout(() => {
        sendTypingIndicator(activeConversation, false);
      }, 2000);
    }
  };

  // Start conversation with user
  const startConversation = async (selectedUser) => {
    setSearchQuery('');
    setSearchResults([]);
    setActiveUserInfo(selectedUser);
    addToContacts(selectedUser);
    setActiveConversation(selectedUser.id);
    await loadConversation(selectedUser.id);
  };

  // Select existing contact
  const selectContact = async (contact) => {
    setActiveUserInfo(contact);
    setActiveConversation(contact.id);
    await loadConversation(contact.id);
  };

  // Get active conversation user info
  const getActiveUser = () => {
    if (!activeConversation) return null;
    
    if (activeUserInfo && activeUserInfo.id === activeConversation) {
      return activeUserInfo;
    }
    
    const contact = contacts.find(c => c.id === activeConversation);
    if (contact) return contact;
    
    const searchResult = searchResults.find(r => r.id === activeConversation);
    return searchResult || null;
  };

  const activeUser = getActiveUser();
  const currentMessages = conversations[activeConversation] || [];

  return (
    <div className="chat-page">
      {/* Unlock Modal */}
      {showUnlockModal && (
        <div className="modal-overlay">
          <div className="modal animate-slideUp">
            <div className="modal-header">
              <h3>🔐 Unlock Your Keys</h3>
              <p className="text-muted">Enter your password to decrypt your private keys</p>
            </div>
            <form onSubmit={handleUnlock}>
              {unlockError && (
                <div className="error-message">
                  <span>⚠️</span> {unlockError}
                </div>
              )}
              <div className="input-group">
                <input
                  type="password"
                  value={unlockPassword}
                  onChange={(e) => setUnlockPassword(e.target.value)}
                  placeholder="Enter your password"
                  autoFocus
                />
              </div>
              <button type="submit" className="btn btn-primary w-full">
                Unlock Keys
              </button>
            </form>
          </div>
        </div>
      )}

      {/* Sidebar */}
      <aside className={`chat-sidebar ${showSidebar ? 'open' : ''}`}>
        <div className="sidebar-header">
          <div className="user-info">
            <div className="avatar">{user?.username?.[0]?.toUpperCase()}</div>
            <div className="user-details">
              <span className="username">{user?.username}</span>
              <span className="security-badge">🔐 E2EE</span>
            </div>
          </div>
          <div className="header-actions">
            <button 
              className="btn-icon" 
              onClick={() => navigate('/security')}
              title="Security Logs"
            >
              🛡️
            </button>
            <button 
              className="btn-icon" 
              onClick={logout}
              title="Logout"
            >
              🚪
            </button>
          </div>
        </div>

        {/* Search */}
        <div className="search-container">
          <input
            type="text"
            placeholder="Search users..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="search-input"
          />
          {isSearching && <span className="spinner search-spinner"></span>}
        </div>

        {/* Search Results */}
        {searchResults.length > 0 && (
          <div className="search-results">
            <h4>Search Results</h4>
            {searchResults.map(result => (
              <div 
                key={result.id} 
                className="contact-item"
                onClick={() => startConversation(result)}
              >
                <div className="avatar">{result.username[0].toUpperCase()}</div>
                <div className="contact-info">
                  <span className="contact-name">{result.username}</span>
                  <span className="contact-fingerprint font-mono text-xs">
                    {result.keyFingerprint?.substring(0, 20)}...
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Contacts List */}
        <div className="contacts-list">
          <h4>Conversations</h4>
          {contacts.length === 0 ? (
            <div className="empty-contacts">
              <p className="text-muted">Search for users to start chatting</p>
            </div>
          ) : (
            contacts.map(contact => (
              <div
                key={contact.id}
                className={`contact-item ${activeConversation === contact.id ? 'active' : ''}`}
                onClick={() => selectContact(contact)}
              >
                <div className="avatar">
                  {contact.username[0].toUpperCase()}
                  {isUserOnline(contact.id) && <span className="online-indicator"></span>}
                </div>
                <div className="contact-info">
                  <span className="contact-name">{contact.username}</span>
                  {typing[contact.id] && (
                    <span className="typing-indicator">typing...</span>
                  )}
                </div>
              </div>
            ))
          )}
        </div>
      </aside>

      {/* Main Chat Area */}
      <main className="chat-main">
        {activeUser ? (
          <>
            {/* Chat Header */}
            <div className="chat-header">
              <button 
                className="btn-icon mobile-menu"
                onClick={() => setShowSidebar(!showSidebar)}
              >
                ☰
              </button>
              <div className="chat-user-info">
                <div className="avatar">
                  {activeUser.username[0].toUpperCase()}
                  {isUserOnline(activeUser.id) && <span className="online-indicator"></span>}
                </div>
                <div>
                  <h3>{activeUser.username}</h3>
                  <span className="text-sm text-muted">
                    {isUserOnline(activeUser.id) ? 'Online' : 'Offline'}
                  </span>
                </div>
              </div>
              <div className="encryption-badge">
                <span className="security-badge">🔒 End-to-End Encrypted</span>
              </div>
            </div>

            {/* Messages */}
            <div className="messages-container">
              {isLoadingMessages ? (
                <div className="loading-messages">
                  <div className="spinner"></div>
                  <p>Loading messages...</p>
                </div>
              ) : currentMessages.length === 0 ? (
                <div className="empty-messages">
                  <div className="encryption-notice">
                    <span className="icon">🔐</span>
                    <h4>End-to-End Encrypted</h4>
                    <p>
                      Messages are encrypted with AES-256-GCM.<br/>
                      Only you and {activeUser.username} can read them.
                    </p>
                    <p className="text-sm text-muted" style={{marginTop: '16px'}}>
                      Send a message to start the conversation!
                    </p>
                  </div>
                </div>
              ) : (
                <>
                  {/* All messages (text and file) */}
                  {currentMessages.map((msg, index) => {
                    // Check if message content indicates a file
                    const isFileMessage = msg.type === 'file' || 
                                         msg.messageType === 'file' || 
                                         (msg.content && msg.content.startsWith('📎 FILE:'));
                    
                    if (isFileMessage) {
                      // Parse file info from content if needed
                      let fileId = msg.fileId;
                      let fileName = msg.fileName;
                      let fileSize = msg.fileSize;
                      
                      if (msg.content && msg.content.startsWith('📎 FILE:')) {
                        try {
                          const fileData = JSON.parse(msg.content.replace('📎 FILE:', ''));
                          fileId = fileData.fileId;
                          fileName = fileData.fileName;
                          fileSize = fileData.fileSize;
                        } catch (e) {
                          console.error('Failed to parse file message:', e);
                        }
                      }
                      
                      return (
                        <FileMessage
                          key={msg.id || index}
                          fileId={fileId}
                          fileName={fileName}
                          fileSize={fileSize}
                          senderId={msg.senderId}
                          isOwn={msg.isOwn}
                        />
                      );
                    }
                    
                    // Regular text message
                    return (
                      <div 
                        key={msg.id || index}
                        className={`message ${msg.isOwn ? 'own' : 'other'}`}
                      >
                        <div className="message-content">
                          <p>{msg.content}</p>
                          <span className="message-time">
                            {new Date(msg.timestamp).toLocaleTimeString([], {
                              hour: '2-digit',
                              minute: '2-digit'
                            })}
                            {msg.isOwn && <span className="encrypted-icon">🔒</span>}
                          </span>
                        </div>
                      </div>
                    );
                  })}
                  
                </>
              )}
              {typing[activeConversation] && (
                <div className="message other">
                  <div className="message-content typing">
                    <span className="typing-dots">
                      <span></span><span></span><span></span>
                    </span>
                  </div>
                </div>
              )}
              <div ref={messagesEndRef} />
            </div>

            {/* Send Error */}
            {sendError && (
              <div className="send-error">
                ⚠️ {sendError}
              </div>
            )}

            {/* Message Input */}
            <form className="message-input-container" onSubmit={handleSendMessage}>
              <div className="input-wrapper">
                {/* File Upload Button */}
                {hasKeys && (
                  <FileUpload 
                    recipientId={activeConversation}
                    recipientUsername={activeUser?.username}
                    onFileShared={handleFileShared}
                  />
                )}
                <input
                  type="text"
                  value={message}
                  onChange={handleTyping}
                  placeholder={hasKeys ? "Type a message..." : "Unlock keys to send messages"}
                  disabled={!hasKeys || isSending}
                />
                <button 
                  type="submit" 
                  className="btn btn-primary send-btn"
                  disabled={!message.trim() || !hasKeys || isSending}
                >
                  {isSending ? '...' : '→'}
                </button>
              </div>
              <div className="input-hint">
                <span className="encrypted-indicator">
                  🔒 Messages & files are encrypted with AES-256-GCM
                </span>
              </div>
            </form>
          </>
        ) : (
          <div className="no-chat-selected">
            <div className="welcome-message">
              <span className="icon">💬</span>
              <h2>Welcome to SecureVault</h2>
              <p>Select a conversation or search for a user to start messaging</p>
              
              {!hasKeys && (
                <div className="unlock-prompt">
                  <p>🔐 <strong>Keys locked</strong> - Enter your password to unlock</p>
                  <button 
                    className="btn btn-primary"
                    onClick={() => setShowUnlockModal(true)}
                  >
                    Unlock Keys
                  </button>
                </div>
              )}
              
              <div className="security-features">
                <div className="feature">
                  <span>🔐</span>
                  <span>End-to-End Encrypted</span>
                </div>
                <div className="feature">
                  <span>🔑</span>
                  <span>ECDH Key Exchange</span>
                </div>
                <div className="feature">
                  <span>✍️</span>
                  <span>Digital Signatures</span>
                </div>
                <div className="feature">
                  <span>🛡️</span>
                  <span>Replay Protection</span>
                </div>
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}

export default Chat;
