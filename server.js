// server.js
const express = require('express');
const session = require('express-session');
const dotenv = require('dotenv');
const OAuthClient = require('intuit-oauth');
const axios = require('axios');

dotenv.config();

const app = express();

app.use(session({
  secret: process.env.SESSION_SECRET || 'dev_secret',
  resave: false,
  saveUninitialized: true,
}));

// ---- OAuth client: stateless (do NOT store in session) ----
function getOAuthClient() {
  return new OAuthClient({
    clientId: process.env.QBO_CLIENT_ID,
    clientSecret: process.env.QBO_CLIENT_SECRET,
    environment: process.env.QBO_ENV === 'production' ? 'production' : 'sandbox',
    redirectUri: process.env.QBO_REDIRECT_URI,
  });
}

// ---- In-memory token store (use DB in production) ----
const tokenStore = new Map(); // realmId -> { access_token, refresh_token, token_type, expires_at }

function saveTokens(realmId, token) {
  const json = token.getJson(); // { access_token, refresh_token, expires_in, ... }
  const expiresAt = Date.now() + (json.expires_in - 60) * 1000; // refresh 1 min early
  tokenStore.set(realmId, {
    access_token: json.access_token,
    refresh_token: json.refresh_token,
    token_type: json.token_type,
    expires_at: expiresAt,
  });
}

async function ensureAccessToken(realmId) {
  const entry = tokenStore.get(realmId);
  if (!entry) throw new Error('No tokens found for this realmId. Reconnect first.');

  // Refresh if expired
  if (Date.now() >= entry.expires_at) {
    const newToken = await getOAuthClient().refreshUsingToken(entry.refresh_token);
    saveTokens(realmId, newToken);
    return tokenStore.get(realmId).access_token;
  }
  return entry.access_token;
}

// ---- Routes ----
app.get('/', (_req, res) => {
  res.send(`
    <h3>QBO OAuth Server</h3>
    <p><a href="/auth/start">Connect to QuickBooks</a></p>
  `);
});
// Sign and POST JSON to n8n
async function postToN8n(event, data) {
  const url = process.env.N8N_WEBHOOK_URL;
  if (!url) {
    console.warn('N8N_WEBHOOK_URL not set, skipping notify.');
    return;
  }
    
  const body = JSON.stringify({ event, ...data });
//   const signature = crypto
//     .createHmac('sha256', process.env.N8N_SIGNING_SECRET || '')
//     .update(body)
//     .digest('hex');

  await axios.post(url, body, {
    headers: {
      'Content-Type': 'application/json',
    },
    timeout: 15000,
  });
}
// Start OAuth
app.get('/auth/start', (_req, res) => {
  const oauthClient = getOAuthClient();
  const authUri = oauthClient.authorizeUri({
    scope: [OAuthClient.scopes.Accounting, 'openid', 'email', 'profile'],
    state: 'qbo-' + Math.random().toString(36).slice(2),
  });
  res.redirect(authUri);
});

// OAuth callback
app.get('/auth/callback', async (req, res) => {
  console.log("callback hit:", req.url);
  const fullCallbackUrl = `${req.protocol}://${req.get('host')}${req.originalUrl}`;
  console.log('callback hit (full):', fullCallbackUrl);

  const oauthClient = getOAuthClient();
  
try {

    // Always pass the full URL here:
    const authResponse = await oauthClient.createToken(fullCallbackUrl);

    const realmId = req.query.realmId || req.query.realmID || req.query.realm_id;
    if (!realmId) return res.status(400).send('Missing realmId in callback.');
    console.log('realmId:', realmId);
    console.log('authResponse:', authResponse.getJson());
    saveTokens(realmId, authResponse);
    req.session.realmId = realmId;

    const entry = tokenStore.get(realmId);

// Send minimal info n8n needs. Prefer sending the refresh_token so n8n can refresh itself.
    await postToN8n('qbo_connected', {
    realmId,
    access_token: entry.access_token,       // short-lived; fine if n8n just needs to do something right now
    refresh_token: entry.refresh_token,     // preferred if n8n will call QBO later
    token_type: entry.token_type,
    environment: process.env.QBO_ENV,
    });

    res.send(`
  <h3>Connected!</h3>
  <p>realmId: ${realmId}</p>

  <hr/>
  <button onclick="callWebhook()">Call Webhook Again</button>

  <script>
    async function callWebhook() {
      const res = await fetch('/api/call-webhook', { method: 'POST' });
      const text = await res.text();
      alert(text);
    }
  </script>
`);

  } catch (err) {
    console.error('OAuth callback error:', err.response?.data || err.message);
    console.error('DIAG:', {
      env: process.env.QBO_ENV,
      redirectEnv: process.env.QBO_REDIRECT_URI,
      hostHeader: req.get('host'),
    });
    res.status(500).send('OAuth callback failed. Check server logs.');
  }
});

app.post('/api/call-webhook', async (req, res) => {
  const realmId = req.session.realmId;
  if (!realmId) return res.status(400).send('No realmId in session. Connect first.');

  try {
    // Get non-expired token
    const access_token = await ensureAccessToken(realmId);
    const entry = tokenStore.get(realmId);

    // Call your n8n webhook (no signature in this example)
    await axios.post(process.env.N8N_WEBHOOK_URL, {
      event: 'qbo_manual_trigger',
      realmId,
      access_token,
      refresh_token: entry.refresh_token,
      token_type: entry.token_type,
      environment: process.env.QBO_ENV,
    });

    res.send('Webhook called successfully!');
  } catch (err) {
    console.error('Webhook call failed:', err.response?.data || err.message);
    res.status(500).send('Webhook call failed. Check server logs.');
  }
});

// Manual refresh
app.get('/auth/refresh', async (req, res) => {
  const realmId = req.session.realmId;
  if (!realmId) return res.status(400).send('No realmId in session. Connect first.');

  try {
    const entry = tokenStore.get(realmId);
    if (!entry) return res.status(400).send('No tokens stored. Connect first.');

    const newToken = await getOAuthClient().refreshUsingToken(entry.refresh_token);
    saveTokens(realmId, newToken);
    res.send('Token refreshed successfully.');
  } catch (err) {
    console.error('Refresh error:', err.response?.data || err.message);
    res.status(500).send('Token refresh failed.');
  }
});

// Disconnect
app.get('/auth/disconnect', async (req, res) => {
  const realmId = req.session.realmId;
  if (!realmId) return res.status(400).send('No realmId in session.');

  try {
    tokenStore.delete(realmId);
    req.session.destroy(() => {});
    res.send('Disconnected and cleared tokens.');
  } catch (err) {
    console.error('Disconnect error:', err.message);
    res.status(500).send('Failed to disconnect.');
  }
});

// CompanyInfo
app.get('/api/companyinfo', async (req, res) => {
  const realmId = req.session.realmId;
  if (!realmId) return res.status(400).send('No realmId in session. Connect first.');

  try {
    const accessToken = await ensureAccessToken(realmId);
    const base = process.env.QBO_ENV === 'production'
      ? 'https://quickbooks.api.intuit.com'
      : 'https://sandbox-quickbooks.api.intuit.com';

    const url = `${base}/v3/company/${realmId}/companyinfo/${realmId}?minorversion=75`;
    const qboRes = await axios.get(url, {
      headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' }
    });

    res.json(qboRes.data);
  } catch (err) {
    console.error('CompanyInfo error:', err.response?.data || err.message);
    res.status(500).json({ error: err.response?.data || err.message });
  }
});

// Profit & Loss
app.get('/api/reports/pnl', async (req, res) => {
  const realmId = req.session.realmId;
  const { start, end } = req.query;

  if (!realmId) return res.status(400).send('No realmId in session. Connect first.');
  if (!start || !end) return res.status(400).send('Please provide ?start=YYYY-MM-DD&end=YYYY-MM-DD');

  try {
    const accessToken = await ensureAccessToken(realmId);
    const base = process.env.QBO_ENV === 'production'
      ? 'https://quickbooks.api.intuit.com'
      : 'https://sandbox-quickbooks.api.intuit.com';

    const url = `${base}/v3/company/${realmId}/reports/ProfitAndLoss?start_date=${encodeURIComponent(start)}&end_date=${encodeURIComponent(end)}&report_basis=Accrual&minorversion=75`;
    const qboRes = await axios.get(url, {
      headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' }
    });

    res.json(qboRes.data);
  } catch (err) {
    console.error('P&L error:', err.response?.data || err.message);
    res.status(500).json({ error: err.response?.data || err.message });
  }
});

app.listen(process.env.PORT || 3000, () => {
  console.log(`QBO server listening on http://localhost:${process.env.PORT || 3000}`);
});