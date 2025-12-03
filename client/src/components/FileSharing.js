/**
 * File Sharing Component
 * Handles encrypted file upload and download
 * 
 * - Files encrypted client-side with AES-256-GCM
 * - Split into chunks (1MB each)
 * - Server only stores encrypted data
 */

import React, { useState, useRef } from 'react';
import { useAuth } from '../context/AuthContext';
import { files as filesApi, users as usersApi } from '../services/api';
import { encryptFile, decryptFile, decryptFileKey } from '../crypto/fileEncryption';
import { importPublicKey } from '../crypto/keyGeneration';
import './FileSharing.css';

// Maximum file size: 50MB
const MAX_FILE_SIZE = 50 * 1024 * 1024;

export function FileUpload({ recipientId, recipientUsername, onFileShared }) {
  const { cryptoKeys, user } = useAuth();
  const [isUploading, setIsUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [error, setError] = useState('');
  const fileInputRef = useRef(null);

  const handleFileSelect = async (e) => {
    const file = e.target.files[0];
    if (!file) return;

    // Reset state
    setError('');
    setUploadProgress(0);

    // Validate file size
    if (file.size > MAX_FILE_SIZE) {
      setError(`File too large. Maximum size is ${MAX_FILE_SIZE / (1024 * 1024)}MB`);
      return;
    }

    if (!cryptoKeys) {
      setError('Please unlock your keys first');
      return;
    }

    setIsUploading(true);

    try {
      console.log('📤 Starting file encryption...');
      setUploadProgress(10);

      // Get recipient's public keys
      const recipientData = await usersApi.getPublicKeys(recipientId);
      const recipientPublicKey = recipientData.data.publicKeys.encryptionKey;

      // Also include self as recipient (so sender can download too)
      const recipients = [
        { userId: recipientId, publicKey: recipientPublicKey },
        { userId: user.id, publicKey: await getOwnPublicKey() }
      ];

      setUploadProgress(20);

      // Encrypt the file (chunks encrypted with AES-256-GCM)
      const encryptedData = await encryptFile(file, recipients, {
        encryptionPrivateKey: cryptoKeys.encryptionPrivateKey,
        signingPrivateKey: cryptoKeys.signingPrivateKey
      });

      setUploadProgress(60);
      console.log('✅ File encrypted, uploading to server...');

      // Upload to server - stringify encryptedFileKey objects
      const response = await filesApi.upload({
        encryptedMetadata: encryptedData.encryptedMetadata,
        chunks: encryptedData.chunks,
        originalFileHash: encryptedData.originalFileHash,
        signature: encryptedData.signature,
        recipients: encryptedData.recipients.map(r => ({
          userId: r.userId,
          encryptedFileKey: typeof r.encryptedFileKey === 'object' 
            ? JSON.stringify(r.encryptedFileKey) 
            : r.encryptedFileKey
        }))
      });

      setUploadProgress(100);
      console.log('✅ File uploaded successfully:', response.data.fileId);

      // File uploaded successfully - notify parent will handle adding to conversation
      console.log('✅ File uploaded, fileId:', response.data.fileId);

      // Notify parent component
      if (onFileShared) {
        onFileShared({
          fileId: response.data.fileId,
          fileName: file.name,
          fileSize: file.size,
          recipientId
        });
      }

      // Reset file input
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }

    } catch (err) {
      console.error('File upload failed:', err);
      console.error('Error details:', err.response?.data);
      setError(err.response?.data?.details || err.response?.data?.error || 'Failed to upload file');
    } finally {
      setIsUploading(false);
      setUploadProgress(0);
    }
  };

  const getOwnPublicKey = async () => {
    // Get our own public key from the server (stored during registration)
    try {
      const response = await usersApi.getPublicKeys(user.id);
      return response.data.publicKeys.encryptionKey;
    } catch (err) {
      console.error('Failed to get own public key:', err);
      // Fallback: derive from private key
      const publicKeyJwk = await window.crypto.subtle.exportKey(
        'jwk',
        cryptoKeys.encryptionPrivateKey
      );
      // Convert private to public by removing private components
      delete publicKeyJwk.d;
      publicKeyJwk.key_ops = [];
      return JSON.stringify(publicKeyJwk);
    }
  };

  return (
    <div className="file-upload">
      <input
        type="file"
        ref={fileInputRef}
        onChange={handleFileSelect}
        disabled={isUploading}
        style={{ display: 'none' }}
        id="file-input"
      />
      <label 
        htmlFor="file-input" 
        className={`file-upload-btn ${isUploading ? 'uploading' : ''}`}
      >
        {isUploading ? (
          <span className="upload-progress">
            <span className="progress-bar" style={{ width: `${uploadProgress}%` }}></span>
            <span className="progress-text">{uploadProgress}%</span>
          </span>
        ) : (
          <>
            <span className="icon">📎</span>
            <span className="text">Send File</span>
          </>
        )}
      </label>
      {error && <div className="file-error">{error}</div>}
    </div>
  );
}

export function FileMessage({ fileId, fileName, fileSize, senderId, isOwn }) {
  const { cryptoKeys, user } = useAuth();
  const [isDownloading, setIsDownloading] = useState(false);
  const [downloadProgress, setDownloadProgress] = useState(0);
  const [error, setError] = useState('');

  const handleDownload = async () => {
    if (!cryptoKeys) {
      setError('Please unlock your keys first');
      return;
    }

    setIsDownloading(true);
    setError('');
    setDownloadProgress(10);

    try {
      console.log('📥 Downloading encrypted file...');
      
      // Download encrypted file from server
      const response = await filesApi.download(fileId);
      const encryptedFile = response.data;

      setDownloadProgress(40);
      console.log('✅ Downloaded, decrypting...');

      // Get sender's public key for signature verification
      const senderData = await usersApi.getPublicKeys(senderId);
      const senderPublicKey = await importPublicKey(
        senderData.data.publicKeys.encryptionKey,
        'ECDH'
      );

      // Parse encryptedFileKey if it's a string
      let encryptedFileKeyObj = encryptedFile.encryptedFileKey;
      if (typeof encryptedFileKeyObj === 'string') {
        try {
          encryptedFileKeyObj = JSON.parse(encryptedFileKeyObj);
        } catch (e) {
          // It might already be in the right format
        }
      }

      // Decrypt the file key
      const fileKeyBase64 = await decryptFileKey(
        encryptedFileKeyObj,
        senderData.data.publicKeys.encryptionKey,
        cryptoKeys.encryptionPrivateKey
      );

      setDownloadProgress(60);

      // Decrypt the file
      const decryptedFile = await decryptFile(
        encryptedFile,
        fileKeyBase64,
        senderPublicKey
      );

      setDownloadProgress(90);

      // Create download link
      const url = URL.createObjectURL(decryptedFile.blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = decryptedFile.filename || fileName || 'download';
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);

      setDownloadProgress(100);
      console.log('✅ File decrypted and downloaded');

    } catch (err) {
      console.error('File download failed:', err);
      setError('Failed to download file');
    } finally {
      setIsDownloading(false);
      setDownloadProgress(0);
    }
  };

  const formatSize = (bytes) => {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / (1024 * 1024)).toFixed(1) + ' MB';
  };

  return (
    <div className={`file-message ${isOwn ? 'own' : 'other'}`}>
      <div className="file-info">
        <span className="file-icon">📄</span>
        <div className="file-details">
          <span className="file-name">{fileName || 'Encrypted File'}</span>
          {fileSize && <span className="file-size">{formatSize(fileSize)}</span>}
        </div>
      </div>
      <button 
        className="download-btn"
        onClick={handleDownload}
        disabled={isDownloading}
      >
        {isDownloading ? (
          <span className="downloading">
            <span className="spinner small"></span>
            {downloadProgress}%
          </span>
        ) : (
          <>
            <span>⬇️</span>
            Download
          </>
        )}
      </button>
      {error && <div className="file-error">{error}</div>}
      <div className="encryption-badge">🔒 E2E Encrypted</div>
    </div>
  );
}

export function FileList({ userId }) {
  const [files, setFiles] = useState([]);
  const [isLoading, setIsLoading] = useState(false);

  const loadFiles = async () => {
    setIsLoading(true);
    try {
      const response = await filesApi.list('all');
      setFiles(response.data);
    } catch (err) {
      console.error('Failed to load files:', err);
    } finally {
      setIsLoading(false);
    }
  };

  React.useEffect(() => {
    loadFiles();
  }, []);

  if (isLoading) {
    return <div className="file-list loading">Loading files...</div>;
  }

  if (files.length === 0) {
    return <div className="file-list empty">No shared files</div>;
  }

  return (
    <div className="file-list">
      <h4>📁 Shared Files</h4>
      {files.map(file => (
        <FileMessage
          key={file.fileId}
          fileId={file.fileId}
          fileName={file.encryptedMetadata?.encryptedFilename}
          fileSize={file.encryptedSize}
          senderId={file.owner._id || file.owner}
          isOwn={file.isOwner}
        />
      ))}
    </div>
  );
}

export default { FileUpload, FileMessage, FileList };

