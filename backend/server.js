const express = require('express');
const cors = require('cors');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json({ limit: '10mb' }));

const dbPath = path.join(__dirname, 'database.db');
let db;

const initializeDatabase = () => {
  return new Promise((resolve, reject) => {
    db = new sqlite3.Database(dbPath, (err) => {
      if (err) {
        console.error('Database connection error:', err);
        reject(err);
      } else {
        console.log('Connected to SQLite database');
        
        db.serialize(() => {
          db.run(`
            CREATE TABLE IF NOT EXISTS fraud_records (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              content_type TEXT NOT NULL,
              content TEXT NOT NULL,
              risk_level TEXT NOT NULL,
              confidence REAL NOT NULL,
              red_flags TEXT,
              created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
          `);

          db.run(`
            CREATE TABLE IF NOT EXISTS community_reports (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              fraud_record_id INTEGER,
              user_report TEXT NOT NULL,
              report_type TEXT NOT NULL,
              status TEXT DEFAULT 'pending',
              report_count INTEGER DEFAULT 1,
              created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
              FOREIGN KEY (fraud_record_id) REFERENCES fraud_records(id)
            )
          `);

          db.run(`
            CREATE TABLE IF NOT EXISTS known_scams (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              pattern TEXT NOT NULL,
              category TEXT NOT NULL,
              description TEXT,
              severity TEXT,
              created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
          `, () => {
            seedKnownScams();
            resolve();
          });
        });
      }
    });
  });
};

const seedKnownScams = () => {
  const knownScams = [
    {
      pattern: 'verify account',
      category: 'phishing',
      description: 'Phishing attempt to verify account credentials',
      severity: 'high'
    },
    {
      pattern: 'confirm password',
      category: 'phishing',
      description: 'Request to confirm or reset password',
      severity: 'high'
    },
    {
      pattern: 'urgent action required',
      category: 'urgency_scam',
      description: 'Creating artificial urgency to bypass caution',
      severity: 'high'
    },
    {
      pattern: 'click here immediately',
      category: 'urgency_scam',
      description: 'Pressuring immediate action',
      severity: 'high'
    },
    {
      pattern: 'congratulations won',
      category: 'prize_scam',
      description: 'Fake prize or lottery winnings',
      severity: 'medium'
    },
    {
      pattern: 'claim your reward',
      category: 'prize_scam',
      description: 'Fake reward or bonus claims',
      severity: 'medium'
    },
    {
      pattern: 'update payment method',
      category: 'payment_scam',
      description: 'Requesting payment method update',
      severity: 'high'
    },
    {
      pattern: 'refund pending',
      category: 'refund_scam',
      description: 'Fake refund offers',
      severity: 'high'
    },
    {
      pattern: 'bitcoin',
      category: 'crypto_scam',
      description: 'Cryptocurrency-related scams',
      severity: 'high'
    },
    {
      pattern: 'western union',
      category: 'money_transfer_scam',
      description: 'Requests to send money via Western Union or similar',
      severity: 'high'
    },
    {
      pattern: 'wire transfer',
      category: 'money_transfer_scam',
      description: 'Requests for wire transfers',
      severity: 'high'
    },
    {
      pattern: 'dear friend',
      category: 'advance_fee_scam',
      description: 'Nigerian prince or advance-fee scam opening',
      severity: 'medium'
    },
    {
      pattern: 'inheritance',
      category: 'advance_fee_scam',
      description: 'Fake inheritance or windfall',
      severity: 'medium'
    },
    {
      pattern: 'suspended account',
      category: 'account_takeover',
      description: 'Account suspension threat to trigger action',
      severity: 'high'
    },
    {
      pattern: 'unusual activity',
      category: 'account_takeover',
      description: 'Warning about unusual account activity',
      severity: 'high'
    }
  ];

  knownScams.forEach(scam => {
    db.run(
      'INSERT OR IGNORE INTO known_scams (pattern, category, description, severity) VALUES (?, ?, ?, ?)',
      [scam.pattern, scam.category, scam.description, scam.severity]
    );
  });
};

const analyzeScam = (content) => {
  const contentLower = content.toLowerCase();
  const redFlags = [];
  let riskScore = 0;

  const patterns = {
    'phishing': ['verify', 'confirm', 'click here', 'update', 'validate', 'authenticate'],
    'urgency': ['urgent', 'immediately', 'asap', 'limited time', 'act now', 'don\'t delay'],
    'prize': ['congratulations', 'won', 'claim', 'reward', 'prize', 'selected'],
    'payment': ['payment', 'card', 'billing', 'invoice', 'credit'],
    'money_transfer': ['bitcoin', 'wire', 'transfer', 'western union', 'paypal'],
    'emotional': ['dear friend', 'dear sir', 'dear madam', 'help', 'urgent assistance'],
    'threat': ['suspended', 'locked', 'blocked', 'account will be', 'urgent action required'],
    'links': ['http', 'www', 'bit.ly', 'tinyurl'],
    'grammar': ['spelling errors', 'poor grammar indicators']
  };

  for (const [category, keywords] of Object.entries(patterns)) {
    keywords.forEach(keyword => {
      if (contentLower.includes(keyword)) {
        redFlags.push(keyword);
        riskScore += category === 'phishing' || category === 'threat' || category === 'money_transfer' ? 2 : 1;
      }
    });
  }

  if (/[A-Z]{5,}/.test(content)) {
    redFlags.push('excessive caps');
    riskScore += 0.5;
  }

  if (contentLower.match(/\d{2,}/g)) {
    redFlags.push('multiple numbers');
    riskScore += 0.3;
  }

  const urlRegex = /https?:\/\/[^\s]+/gi;
  const urls = content.match(urlRegex);
  if (urls && urls.length > 0) {
    urls.forEach(url => {
      if (!url.includes('https')) redFlags.push(`insecure URL: ${url}`);
      riskScore += 1;
    });
  }

  const confidence = Math.min(100, Math.round((riskScore / 15) * 100));

  let riskLevel = 'low';
  if (confidence >= 70) riskLevel = 'critical';
  else if (confidence >= 50) riskLevel = 'high';
  else if (confidence >= 30) riskLevel = 'medium';

  return {
    riskLevel,
    confidence,
    redFlags: [...new Set(redFlags)]
  };
};

app.post('/api/check-scam', (req, res) => {
  try {
    const { content, contentType } = req.body;

    if (!content || !contentType) {
      return res.status(400).json({ error: 'Content and content type are required' });
    }

    const analysis = analyzeScam(content);

    db.run(
      'INSERT INTO fraud_records (content_type, content, risk_level, confidence, red_flags) VALUES (?, ?, ?, ?, ?)',
      [contentType, content.substring(0, 1000), analysis.riskLevel, analysis.confidence, JSON.stringify(analysis.redFlags)],
      function(err) {
        if (err) {
          console.error('Database insert error:', err);
          return res.status(500).json({ error: 'Failed to save analysis' });
        }

        db.all(
          'SELECT * FROM known_scams WHERE pattern LIKE ? LIMIT 5',
          [`%${content.substring(0, 50)}%`],
          (err, rows) => {
            const matchedPatterns = rows ? rows.map(r => ({ pattern: r.pattern, category: r.category, severity: r.severity })) : [];

            res.json({
              id: this.lastID,
              ...analysis,
              matchedPatterns
            });
          }
        );
      }
    );
  } catch (error) {
    console.error('Error analyzing scam:', error);
    res.status(500).json({ error: 'Failed to analyze content' });
  }
});

app.post('/api/report-fraud', (req, res) => {
  try {
    const { fraudRecordId, reportText, reportType } = req.body;

    if (!fraudRecordId || !reportText || !reportType) {
      return res.status(400).json({ error: 'Missing required fields' });
    }

    db.run(
      'INSERT INTO community_reports (fraud_record_id, user_report, report_type) VALUES (?, ?, ?)',
      [fraudRecordId, reportText, reportType],
      function(err) {
        if (err) {
          console.error('Report insert error:', err);
          return res.status(500).json({ error: 'Failed to save report' });
        }

        res.json({
          success: true,
          reportId: this.lastID,
          message: 'Report submitted successfully'
        });
      }
    );
  } catch (error) {
    console.error('Error reporting fraud:', error);
    res.status(500).json({ error: 'Failed to submit report' });
  }
});

app.get('/api/fraud-database', (req, res) => {
  try {
    const { search, category, limit = 20, offset = 0 } = req.query;

    let query = 'SELECT * FROM fraud_records WHERE 1=1';
    const params = [];

    if (search) {
      query += ' AND (content LIKE ? OR red_flags LIKE ?)';
      params.push(`%${search}%`, `%${search}%`);
    }

    query += ' ORDER BY created_at DESC LIMIT ? OFFSET ?';
    params.push(parseInt(limit), parseInt(offset));

    db.all(query, params, (err, rows) => {
      if (err) {
        console.error('Database query error:', err);
        return res.status(500).json({ error: 'Failed to query database' });
      }

      db.get('SELECT COUNT(*) as count FROM fraud_records', (err, result) => {
        res.json({
          records: rows || [],
          total: result?.count || 0,
          limit: parseInt(limit),
          offset: parseInt(offset)
        });
      });
    });
  } catch (error) {
    console.error('Error fetching fraud database:', error);
    res.status(500).json({ error: 'Failed to fetch fraud database' });
  }
});

app.get('/api/community-reports/:fraudRecordId', (req, res) => {
  try {
    const { fraudRecordId } = req.params;

    db.all(
      'SELECT * FROM community_reports WHERE fraud_record_id = ? ORDER BY created_at DESC',
      [fraudRecordId],
      (err, rows) => {
        if (err) {
          console.error('Query error:', err);
          return res.status(500).json({ error: 'Failed to fetch reports' });
        }

        res.json({
          reports: rows || [],
          totalReports: rows ? rows.length : 0
        });
      }
    );
  } catch (error) {
    console.error('Error fetching reports:', error);
    res.status(500).json({ error: 'Failed to fetch reports' });
  }
});

app.get('/api/stats', (req, res) => {
  try {
    db.get('SELECT COUNT(*) as total FROM fraud_records', (err, totalRecords) => {
      db.get('SELECT COUNT(*) as total FROM community_reports', (err, totalReports) => {
        db.get(
          'SELECT risk_level, COUNT(*) as count FROM fraud_records GROUP BY risk_level',
          (err, riskBreakdown) => {
            res.json({
              totalAnalyzed: totalRecords?.total || 0,
              totalReports: totalReports?.total || 0,
              riskLevelBreakdown: riskBreakdown || []
            });
          }
        );
      });
    });
  } catch (error) {
    console.error('Error fetching stats:', error);
    res.status(500).json({ error: 'Failed to fetch statistics' });
  }
});

initializeDatabase().then(() => {
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running on http://0.0.0.0:${PORT}`);
  });
}).catch(err => {
  console.error('Failed to initialize database:', err);
  process.exit(1);
});