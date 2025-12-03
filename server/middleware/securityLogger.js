/**
 * Security Logger Middleware
 * Logs all requests for security auditing
 */

const SecurityLog = require('../models/SecurityLog');

const securityLogger = async (req, res, next) => {
  // Store original end function
  const originalEnd = res.end;
  const startTime = Date.now();

  // Override end to capture response
  res.end = function(...args) {
    const duration = Date.now() - startTime;
    
    // Log suspicious activities
    if (res.statusCode >= 400) {
      const severity = res.statusCode >= 500 ? 'error' : 'warning';
      
      // Don't log routine 404s for static files
      if (!(res.statusCode === 404 && req.path.match(/\.(js|css|ico|png|jpg)$/))) {
        SecurityLog.logEvent({
          eventType: 'SUSPICIOUS_ACTIVITY',
          severity,
          userId: req.userId,
          details: {
            method: req.method,
            path: req.path,
            statusCode: res.statusCode,
            duration,
            query: req.query,
            // Don't log body to avoid logging sensitive data
          },
          ipAddress: req.ip,
          userAgent: req.get('User-Agent')
        }).catch(console.error);
      }
    }

    // Call original end
    originalEnd.apply(res, args);
  };

  next();
};

module.exports = securityLogger;

