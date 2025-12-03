/**
 * Registration Page
 */

import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import './Auth.css';

function Register() {
  const navigate = useNavigate();
  const { register, isLoading } = useAuth();
  
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState('');
  const [step, setStep] = useState('form'); // 'form' | 'generating' | 'success'

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');

    // Validation
    if (!username || !email || !password || !confirmPassword) {
      setError('Please fill in all fields');
      return;
    }

    if (username.length < 3) {
      setError('Username must be at least 3 characters');
      return;
    }

    if (password.length < 8) {
      setError('Password must be at least 8 characters');
      return;
    }

    if (password !== confirmPassword) {
      setError('Passwords do not match');
      return;
    }

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      setError('Please enter a valid email address');
      return;
    }

    try {
      setStep('generating');
      await register(username, email, password);
      setStep('success');
      setTimeout(() => navigate('/chat'), 2000);
    } catch (err) {
      setStep('form');
      setError(err.message);
    }
  };

  if (step === 'generating') {
    return (
      <div className="auth-page">
        <div className="auth-background">
          <div className="grid-pattern"></div>
          <div className="glow-orb orb-1 animate-glow"></div>
          <div className="glow-orb orb-2 animate-glow"></div>
        </div>
        
        <div className="auth-container animate-slideUp">
          <div className="generating-keys">
            <div className="key-animation">
              <span className="key-icon animate-pulse">🔐</span>
            </div>
            <h2>Generating Your Keys</h2>
            <p className="text-muted">
              Creating ECC P-256 key pairs for secure encryption and signing...
            </p>
            <div className="progress-steps">
              <div className="progress-step active">
                <span className="step-icon">🔑</span>
                <span>Generating encryption keys</span>
              </div>
              <div className="progress-step">
                <span className="step-icon">✍️</span>
                <span>Generating signing keys</span>
              </div>
              <div className="progress-step">
                <span className="step-icon">💾</span>
                <span>Securing keys locally</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    );
  }

  if (step === 'success') {
    return (
      <div className="auth-page">
        <div className="auth-background">
          <div className="grid-pattern"></div>
          <div className="glow-orb orb-1"></div>
          <div className="glow-orb orb-2"></div>
        </div>
        
        <div className="auth-container animate-slideUp">
          <div className="success-message">
            <span className="success-icon">✅</span>
            <h2>Account Created!</h2>
            <p className="text-muted">
              Your encryption keys have been generated and stored securely on your device.
            </p>
            <div className="security-info">
              <span className="security-badge">🔒 Private keys never leave your device</span>
            </div>
            <p className="redirect-notice">Redirecting to chat...</p>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="auth-page">
      <div className="auth-background">
        <div className="grid-pattern"></div>
        <div className="glow-orb orb-1"></div>
        <div className="glow-orb orb-2"></div>
      </div>
      
      <div className="auth-container animate-slideUp">
        <div className="auth-header">
          <div className="logo">
            <span className="logo-icon">🔐</span>
            <h1>SecureVault</h1>
          </div>
          <p className="tagline">End-to-End Encrypted Messaging</p>
        </div>

        <form onSubmit={handleSubmit} className="auth-form">
          <h2>Create Account</h2>
          
          {error && (
            <div className="error-message animate-fadeIn">
              <span className="error-icon">⚠️</span>
              {error}
            </div>
          )}

          <div className="input-group">
            <label htmlFor="username">Username</label>
            <input
              type="text"
              id="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Choose a username"
              autoComplete="username"
              disabled={isLoading}
            />
          </div>

          <div className="input-group">
            <label htmlFor="email">Email</label>
            <input
              type="email"
              id="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="Enter your email"
              autoComplete="email"
              disabled={isLoading}
            />
          </div>

          <div className="input-group">
            <label htmlFor="password">Password</label>
            <input
              type="password"
              id="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Create a strong password"
              autoComplete="new-password"
              disabled={isLoading}
            />
            <span className="input-hint">
              Used to encrypt your private keys locally
            </span>
          </div>

          <div className="input-group">
            <label htmlFor="confirmPassword">Confirm Password</label>
            <input
              type="password"
              id="confirmPassword"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              placeholder="Confirm your password"
              autoComplete="new-password"
              disabled={isLoading}
            />
          </div>

          <button type="submit" className="btn btn-primary w-full" disabled={isLoading}>
            {isLoading ? (
              <>
                <span className="spinner"></span>
                Creating Account...
              </>
            ) : (
              <>
                <span>🔑</span>
                Create Account & Generate Keys
              </>
            )}
          </button>

          <div className="auth-footer">
            <p>
              Already have an account?{' '}
              <Link to="/login">Sign in</Link>
            </p>
          </div>
        </form>

        <div className="security-notice">
          <span className="security-badge">Zero-Knowledge Architecture</span>
          <p className="text-sm text-muted">
            Your private keys are generated and stored only on your device.
            We cannot access your messages or keys.
          </p>
        </div>
      </div>
    </div>
  );
}

export default Register;

