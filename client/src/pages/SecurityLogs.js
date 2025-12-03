/**
 * Security Logs Page
 * View security audit logs
 */

import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { security } from '../services/api';
import './SecurityLogs.css';

function SecurityLogs() {
  const [logs, setLogs] = useState([]);
  const [isLoading, setIsLoading] = useState(true);
  const [filter, setFilter] = useState('all');

  useEffect(() => {
    loadLogs();
  }, []);

  const loadLogs = async () => {
    try {
      const response = await security.getLogs();
      setLogs(response.data);
    } catch (err) {
      console.error('Failed to load security logs:', err);
    } finally {
      setIsLoading(false);
    }
  };

  const getSeverityClass = (severity) => {
    switch (severity) {
      case 'critical': return 'severity-critical';
      case 'error': return 'severity-error';
      case 'warning': return 'severity-warning';
      default: return 'severity-info';
    }
  };

  const getEventIcon = (eventType) => {
    if (eventType.includes('AUTH')) return '🔐';
    if (eventType.includes('KEY')) return '🔑';
    if (eventType.includes('MESSAGE')) return '💬';
    if (eventType.includes('FILE')) return '📁';
    if (eventType.includes('ATTACK') || eventType.includes('INVALID')) return '⚠️';
    return '📋';
  };

  const formatEventType = (eventType) => {
    return eventType.replace(/_/g, ' ').toLowerCase()
      .replace(/\b\w/g, c => c.toUpperCase());
  };

  const filteredLogs = logs.filter(log => {
    if (filter === 'all') return true;
    if (filter === 'security') {
      return log.eventType.includes('ATTACK') || 
             log.eventType.includes('INVALID') ||
             log.eventType.includes('MITM');
    }
    if (filter === 'auth') return log.eventType.includes('AUTH');
    if (filter === 'keys') return log.eventType.includes('KEY');
    if (filter === 'messages') return log.eventType.includes('MESSAGE');
    return true;
  });

  return (
    <div className="security-logs-page">
      <header className="logs-header">
        <div className="header-left">
          <Link to="/chat" className="back-link">← Back to Chat</Link>
          <h1>🛡️ Security Logs</h1>
        </div>
        <div className="header-right">
          <select 
            value={filter} 
            onChange={(e) => setFilter(e.target.value)}
            className="filter-select"
          >
            <option value="all">All Events</option>
            <option value="security">Security Alerts</option>
            <option value="auth">Authentication</option>
            <option value="keys">Key Exchange</option>
            <option value="messages">Messages</option>
          </select>
          <button className="btn btn-secondary" onClick={loadLogs}>
            🔄 Refresh
          </button>
        </div>
      </header>

      <div className="logs-stats">
        <div className="stat-card">
          <span className="stat-icon">📊</span>
          <div className="stat-info">
            <span className="stat-value">{logs.length}</span>
            <span className="stat-label">Total Events</span>
          </div>
        </div>
        <div className="stat-card critical">
          <span className="stat-icon">🚨</span>
          <div className="stat-info">
            <span className="stat-value">
              {logs.filter(l => l.severity === 'critical').length}
            </span>
            <span className="stat-label">Critical</span>
          </div>
        </div>
        <div className="stat-card warning">
          <span className="stat-icon">⚠️</span>
          <div className="stat-info">
            <span className="stat-value">
              {logs.filter(l => l.severity === 'warning').length}
            </span>
            <span className="stat-label">Warnings</span>
          </div>
        </div>
        <div className="stat-card success">
          <span className="stat-icon">✅</span>
          <div className="stat-info">
            <span className="stat-value">
              {logs.filter(l => l.eventType.includes('SUCCESS')).length}
            </span>
            <span className="stat-label">Successful</span>
          </div>
        </div>
      </div>

      <div className="logs-container">
        {isLoading ? (
          <div className="loading-state">
            <span className="spinner"></span>
            <p>Loading security logs...</p>
          </div>
        ) : filteredLogs.length === 0 ? (
          <div className="empty-state">
            <span className="icon">📋</span>
            <p>No logs found</p>
          </div>
        ) : (
          <div className="logs-list">
            {filteredLogs.map((log, index) => (
              <div key={log._id || index} className={`log-entry ${getSeverityClass(log.severity)}`}>
                <div className="log-icon">{getEventIcon(log.eventType)}</div>
                <div className="log-content">
                  <div className="log-header">
                    <span className="log-type">{formatEventType(log.eventType)}</span>
                    <span className={`severity-badge ${log.severity}`}>
                      {log.severity}
                    </span>
                  </div>
                  <div className="log-details">
                    {log.username && (
                      <span className="detail-item">
                        <span className="detail-label">User:</span> {log.username}
                      </span>
                    )}
                    {log.ipAddress && (
                      <span className="detail-item">
                        <span className="detail-label">IP:</span> {log.ipAddress}
                      </span>
                    )}
                    {log.details && typeof log.details === 'object' && (
                      <div className="detail-json">
                        <pre>{JSON.stringify(log.details, null, 2)}</pre>
                      </div>
                    )}
                  </div>
                  <div className="log-timestamp">
                    {new Date(log.timestamp).toLocaleString()}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="security-info-panel">
        <h3>🔒 Security Monitoring</h3>
        <p>This page displays security events logged by the system including:</p>
        <ul>
          <li><strong>Authentication attempts</strong> - Login successes and failures</li>
          <li><strong>Key exchange events</strong> - ECDH key exchanges between users</li>
          <li><strong>Attack detection</strong> - Replay attacks, MITM attempts, invalid signatures</li>
          <li><strong>Message events</strong> - Failed decryptions, signature verification</li>
          <li><strong>File operations</strong> - Uploads, downloads, access denials</li>
        </ul>
      </div>
    </div>
  );
}

export default SecurityLogs;

