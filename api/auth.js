const {
  getSql,
  ensureTables,
  hashPassword,
  verifyPassword,
  getSessionUser,
  setSessionCookie,
  clearSessionCookie,
} = require('./_db');

module.exports = async function handler(req, res) {
  try {
    if (req.method === 'GET') {
      const user = getSessionUser(req);
      return res.status(200).json({ user: user || null });
    }

    if (req.method !== 'POST') {
      return res.status(405).json({ error: 'Method not allowed' });
    }

    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    const { action } = body;

    if (action === 'logout') {
      clearSessionCookie(res);
      return res.status(200).json({ ok: true });
    }

    const sql = getSql();
    await ensureTables(sql);

    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');

    if (!email || !password) {
      return res.status(400).json({ error: '請輸入 Email 與密碼' });
    }

    if (action === 'register') {
      const name = String(body.name || '').trim() || email.split('@')[0];
      if (password.length < 6) {
        return res.status(400).json({ error: '密碼長度至少需要 6 個字元' });
      }
      const existing = await sql`SELECT id FROM users WHERE email = ${email}`;
      if (existing.length > 0) {
        return res.status(409).json({ error: '此 Email 已經註冊過了' });
      }
      const passwordHash = hashPassword(password);
      const inserted = await sql`
        INSERT INTO users (email, name, password_hash)
        VALUES (${email}, ${name}, ${passwordHash})
        RETURNING id, email, name
      `;
      const user = inserted[0];
      setSessionCookie(res, user);
      return res.status(201).json({ user });
    }

    if (action === 'login') {
      const rows = await sql`SELECT id, email, name, password_hash FROM users WHERE email = ${email}`;
      if (rows.length === 0 || !verifyPassword(password, rows[0].password_hash)) {
        return res.status(401).json({ error: 'Email 或密碼錯誤' });
      }
      const user = { id: rows[0].id, email: rows[0].email, name: rows[0].name };
      setSessionCookie(res, user);
      return res.status(200).json({ user });
    }

    return res.status(400).json({ error: '不支援的操作' });
  } catch (err) {
    console.error('Auth error:', err);
    return res.status(500).json({ error: '伺服器發生錯誤，請稍後再試' });
  }
};
