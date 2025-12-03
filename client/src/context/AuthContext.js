/**
 * Authentication Context
 * Manages user authentication state and crypto keys
 */

import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';
import { auth, users } from '../services/api';
import * as socket from '../services/socket';
import {
  generateUserKeyPairs,
  getPublicKeysForServer,
  storeKeyPair,
  retrieveKeyPair,
  clearAllKeys,
  hasStoredKeys
} from '../crypto';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [cryptoKeys, setCryptoKeys] = useState(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState(null);

  // Initialize auth state on mount
  useEffect(() => {
    checkAuthStatus();
  }, []);

  // Check if user is already authenticated
  const checkAuthStatus = async () => {
    try {
      const token = localStorage.getItem('token');
      const storedUser = localStorage.getItem('user');

      if (!token || !storedUser) {
        setIsLoading(false);
        return;
      }

      // Verify token with server
      const response = await auth.verify();
      
      if (response.data.valid) {
        const parsedUser = JSON.parse(storedUser);
        setUser(parsedUser);
        
        // Connect socket
        socket.connect(token);
      } else {
        // Invalid token
        localStorage.removeItem('token');
        localStorage.removeItem('user');
      }
    } catch (err) {
      console.error('Auth check failed:', err);
      localStorage.removeItem('token');
      localStorage.removeItem('user');
    } finally {
      setIsLoading(false);
    }
  };

  // Unlock crypto keys with password
  const unlockKeys = useCallback(async (password) => {
    if (!user) throw new Error('Not logged in');

    try {
      const keys = await retrieveKeyPair(user.id, password);
      setCryptoKeys(keys);
      console.log('🔓 Crypto keys unlocked');
      return keys;
    } catch (err) {
      console.error('Failed to unlock keys:', err);
      throw new Error('Failed to unlock keys - check your password');
    }
  }, [user]);

  // Register new user
  const register = async (username, email, password) => {
    setError(null);
    setIsLoading(true);

    try {
      console.log('🔐 Generating key pairs...');
      
      // Generate ECC key pairs
      const keyPairs = await generateUserKeyPairs();
      
      // Get public keys for server
      const { publicKeys, keyFingerprint } = await getPublicKeysForServer(keyPairs);

      console.log('📤 Registering with server...');

      // Register with server
      const response = await auth.register({
        username,
        email,
        password, // Server will bcrypt hash this
        publicKeys,
        keyFingerprint
      });

      const { token, user: userData } = response.data;

      // Store private keys securely in IndexedDB
      await storeKeyPair(userData.id, keyPairs, password);

      // Store auth data
      localStorage.setItem('token', token);
      localStorage.setItem('user', JSON.stringify(userData));

      // Set state
      setUser(userData);
      setCryptoKeys({
        encryptionPrivateKey: keyPairs.encryptionKeyPair.privateKey,
        signingPrivateKey: keyPairs.signingKeyPair.privateKey
      });

      // Connect socket
      socket.connect(token);

      console.log('✅ Registration successful');
      return userData;

    } catch (err) {
      const errorMessage = err.response?.data?.error || 'Registration failed';
      setError(errorMessage);
      throw new Error(errorMessage);
    } finally {
      setIsLoading(false);
    }
  };

  // Login existing user
  const login = async (username, password) => {
    setError(null);
    setIsLoading(true);

    try {
      console.log('🔐 Logging in...');

      // Login with server
      const response = await auth.login({ username, password });
      const { token, user: userData } = response.data;

      // Store auth data
      localStorage.setItem('token', token);
      localStorage.setItem('user', JSON.stringify(userData));

      // Set user state
      setUser(userData);

      // Connect socket
      socket.connect(token);

      // Try to unlock keys
      const hasKeys = await hasStoredKeys(userData.id);
      if (hasKeys) {
        try {
          const keys = await retrieveKeyPair(userData.id, password);
          setCryptoKeys(keys);
          console.log('🔓 Crypto keys unlocked automatically');
        } catch (err) {
          console.warn('Keys exist but could not be unlocked - password may have changed');
        }
      } else {
        console.warn('No stored keys found - user may need to re-register or restore keys');
      }

      console.log('✅ Login successful');
      return userData;

    } catch (err) {
      const errorMessage = err.response?.data?.error || 'Login failed';
      setError(errorMessage);
      throw new Error(errorMessage);
    } finally {
      setIsLoading(false);
    }
  };

  // Logout
  const logout = async () => {
    try {
      await auth.logout();
    } catch (err) {
      console.error('Logout error:', err);
    }

    // Disconnect socket
    socket.disconnect();

    // Clear local state
    localStorage.removeItem('token');
    localStorage.removeItem('user');
    setUser(null);
    setCryptoKeys(null);

    console.log('👋 Logged out');
  };

  // Clear all data including keys
  const clearAllData = async () => {
    await clearAllKeys();
    await logout();
  };

  const value = {
    user,
    cryptoKeys,
    isLoading,
    error,
    isAuthenticated: !!user,
    hasKeys: !!cryptoKeys,
    register,
    login,
    logout,
    unlockKeys,
    clearAllData
  };

  return (
    <AuthContext.Provider value={value}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
}

export default AuthContext;

