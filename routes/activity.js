'use strict';
/*
 * Live activity — a window onto the running backend. Streams, over Server-Sent
 * Events, two feeds produced as things actually happen:
 *   • the HTTP access log (method, path, status, source IP, WAF/IDS verdict), and
 *   • the database-write feed (table, operation, row id, redacted change)
 * instrumented in the db wrapper. During the brute-force and SQL-injection demos
 * the lockout write, the deny-rule insert and the alert inserts all appear here.
 */
const activity = require('../lib/activity');

module.exports = function activityRoutes(app, ctx) {
  const { db } = ctx;

  app.get('/activity', (req, res) => {
    res.render('activity', { title: 'Live activity', recent: activity.recent(80).reverse() });
  });

  app.get('/activity/stream', (req, res) => {
    res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache, no-transform', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
    res.flushHeaders();
    res.write(`event: hello\ndata: ${JSON.stringify({ at: db.now() })}\n\n`);
    const onActivity = (entry) => res.write(`event: activity\ndata: ${JSON.stringify(entry)}\n\n`);
    activity.bus.on('activity', onActivity);
    const hb = setInterval(() => res.write(`: heartbeat ${Date.now()}\n\n`), 15000);
    if (hb.unref) hb.unref();
    req.on('close', () => { clearInterval(hb); activity.bus.off('activity', onActivity); });
  });
};
