/**
 * API Service
 * Handles all HTTP requests to the backend
 */

import axios from 'axios';

const API_URL = process.env.REACT_APP_API_URL || 'http://localhost:5000/api';

// Create axios instance
const api = axios.create({
  baseURL: API_URL,
  headers: {
    'Content-Type': 'application/json'
  }
});

// Request interceptor - add auth token
api.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem('token');
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

// Response interceptor - handle errors
api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('token');
      localStorage.removeItem('user');
      window.location.href = '/login';
    }
    return Promise.reject(error);
  }
);

// Auth endpoints
export const auth = {
  register: (data) => api.post('/auth/register', data),
  login: (data) => api.post('/auth/login', data),
  logout: () => api.post('/auth/logout'),
  verify: () => api.post('/auth/verify')
};

// User endpoints
export const users = {
  search: (query) => api.get(`/users/search?query=${encodeURIComponent(query)}`),
  getById: (userId) => api.get(`/users/${userId}`),
  getPublicKeys: (userId) => api.get(`/users/${userId}/public-keys`),
  updateProfile: (data) => api.put('/users/profile', data),
  updateKeys: (data) => api.put('/users/keys', data),
  getContacts: () => api.get('/users/me/contacts')
};

// Message endpoints
export const messages = {
  send: (data) => api.post('/messages', data),
  getConversation: (userId, params = {}) => 
    api.get(`/messages/${userId}`, { params }),
  getUnreadCount: () => api.get('/messages/unread/count'),
  reportDecryptionFailure: (data) => 
    api.post('/messages/report-decryption-failure', data),
  reportInvalidSignature: (data) => 
    api.post('/messages/report-invalid-signature', data),
  delete: (messageId) => api.delete(`/messages/${messageId}`)
};

// File endpoints
export const files = {
  upload: (data) => api.post('/files/upload', data),
  download: (fileId) => api.get(`/files/${fileId}`),
  getMetadata: (fileId) => api.get(`/files/${fileId}/metadata`),
  share: (fileId, data) => api.post(`/files/${fileId}/share`, data),
  delete: (fileId) => api.delete(`/files/${fileId}`),
  list: (type = 'all') => api.get(`/files?type=${type}`)
};

// Key exchange endpoints
export const keys = {
  initiate: (data) => api.post('/keys/initiate', data),
  respond: (keyExchangeId, data) => api.post(`/keys/respond/${keyExchangeId}`, data),
  confirm: (keyExchangeId, data) => api.post(`/keys/confirm/${keyExchangeId}`, data),
  getPending: () => api.get('/keys/pending'),
  getStatus: (keyExchangeId) => api.get(`/keys/status/${keyExchangeId}`)
};

// Security logs
export const security = {
  getLogs: () => api.get('/security-logs')
};

export default api;

