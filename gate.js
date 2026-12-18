import { createHash, randomBytes, createDecipheriv, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { brotliDecompressSync } from 'node:zlib';
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { createServer } from 'node:http';

const login = readFileSync(new URL('access.html', import.meta.url), 'utf8');
const derive = promisify(scrypt);
const ttl = 2 * 60 * 60 * 1000;
const cookieName = '__Host-ahpoh';
const token = () => randomBytes(32).toString('hex');
const cookie = (id, seconds) => cookieName + '=' + id + '; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=' + seconds;
const expired = cookie('', 0);
const logout = '<form method="post" action="/logout" class="noprint"><button type="submit" style="white-space:nowrap">Sign out</button></form>';
const backGuard = '<script>window.addEventListener("pageshow",e=>{if(e.persisted)location.reload()});window.addEventListener("pagehide",e=>{if(e.persisted)document.body.hidden=true});</script>';

function page(body) {
  const hashes = Array.from(body.matchAll(/<script>([\s\S]*?)<\/script>/g), ([, script]) =>
    "'sha256-" + createHash('sha256').update(script.replace(/\r\n?/g,'\n')).digest('base64') + "'");
  const csp = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; style-src 'unsafe-inline'; img-src data:; script-src " + (hashes.join(' ') || "'none'");
  return { body, csp };
}
function decode(value, n) {
  const b = Buffer.from(value || '', 'base64');
  if (b.length !== n || b.toString('base64') !== value) throw Error('Invalid service configuration');
  return b;
}
function load(env) {
  const code = env.AHP_CODE;
  if (!/^[a-z0-9-]{1,40}$/.test(code || '')) throw Error('Invalid access code');
  const salt = decode(env.AHP_SALT, 16);
  const verifier = decode(env.AHP_VERIFIER, 32);
  const key = decode(env.AHP_KEY, 32);
  const names = Object.keys(env).filter(k=>/^AHP_CONTENT_[0-9]{2}$/.test(k)).sort();
  const box = Buffer.from(names.map(k=>env[k]).join(''), 'base64');
  const cipher = createDecipheriv('aes-256-gcm', key, box.subarray(0, 12));
  cipher.setAAD(Buffer.from(code));
  cipher.setAuthTag(box.subarray(12, 28));
  const bytes = Buffer.concat([cipher.update(box.subarray(28)), cipher.final()]);
  const html = brotliDecompressSync(bytes, {maxOutputLength: 2_000_000}).toString('utf8');
  if (!html.startsWith('<!doctype html>') || !html.includes('</nav>') || !html.endsWith('</html>'))
    throw Error('Invalid content');
  const report = page(html.replace('</div></nav>', logout + '</div></nav>').replace('</body>', backGuard + '</body>'));
  return {code, salt, verifier, report};
}

// Bounded counters and sessions for a single Railway instance. A restart signs everyone out.
function attempts() {
  const clients = new Map();
  let recent = [];
  return (ip, now) => {
    recent = recent.filter(t => now - t < 60_000);
    if (recent.length >= 20) return 60;
    for (const [key,v] of clients) if (v.until <= now) clients.delete(key);
    if (!clients.has(ip) && clients.size >= 2000) return 60;
    const v = clients.get(ip) || { count:0, until:now + 300_000 };
    if (v.count >= 6) return Math.ceil((v.until-now)/1000);
    recent.push(now);
    v.count++;
    clients.set(ip,v);
    return 0;
  };
}

export function makeServer(env, now=Date.now) {
  const {code, salt, verifier, report} = load(env);
  const sessions = new Map();
  const limit = attempts();
  const uri = '/' + code;
  const dialog = (show, msg='') => page(login.replace('@@CODE@@', show ? code : '').replace('@@ERROR@@',msg));
  const empty = page('');
  let active = 0;
  const server = createServer({requestTimeout:15000, headersTimeout:10000, maxHeaderSize:8192}, async (req,res) => {
    const {method,headers} = req;
    const path = req.url.split('?')[0];
    function send(status, content=empty, extra={}) {
      res.writeHead(status, {
        'Content-Type':'text/html; charset=utf-8',
        'Cache-Control':'private, no-store, max-age=0',
        'X-Content-Type-Options':'nosniff',
        'X-Frame-Options':'DENY',
        'X-Robots-Tag':'noindex, nofollow, noarchive',
        'Strict-Transport-Security':'max-age=31536000',
        'Referrer-Policy':'same-origin',
        'Permissions-Policy':'camera=(), microphone=(), geolocation=()',
        'Content-Security-Policy':content.csp,
        ...extra
      });
      res.end(method === 'HEAD' ? undefined : content.body);
    }
    try {
      const read = method === 'GET' || method === 'HEAD';
      if (path === '/healthz' && read) return send(200, page('ok'));
      if (headers.host?.toLowerCase() !== 'ahpoh.com') return send(421);
      if (headers['x-forwarded-proto'] !== 'https')
        return read ? send(308, empty, {Location:'https://ahpoh.com' + (path===uri ? uri : '/')}) : send(403);
      const at = now();
      for (const [key, expiry] of sessions) if (expiry <= at) sessions.delete(key);
      const session = (headers.cookie || '').match(/(?:^|;\s*)__Host-ahpoh=([0-9a-f]{64})(?:;|$)/)?.[1];
      if (read) {
        if (path === '/') return send(200, dialog(false));
        if (path === uri + '/') return send(308,empty,{Location:uri});
        if (path !== uri) return send(404);
        return send(200,sessions.has(session) ? report : dialog(true));
      }
      if (method !== 'POST') return send(405);
      if (headers.origin !== 'https://ahpoh.com' ||
          (headers['sec-fetch-site'] && headers['sec-fetch-site'] !== 'same-origin')) return send(403);
      if (path === '/logout') {
        sessions.delete(session);
        return send(303,empty,{'Set-Cookie':expired, Location:'/'});
      }
      if (path !== '/access') return send(404);
      if (headers['content-type']?.split(';')[0] !== 'application/x-www-form-urlencoded') return send(415);
      if (Number(headers['content-length']) > 4096) return send(413);
      const chunks=[];
      let size=0;
      for await (const chunk of req) {
        size += chunk.length;
        if (size > 4096) return send(413);
        chunks.push(chunk);
      }
      const data = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
      const info = data.get('info')?.trim().toLowerCase();
      const pass = data.get('password') || '';
      const ip = headers['x-real-ip'];
      const cooldown = limit(typeof ip==='string' && isIP(ip) ? ip : (req.socket.remoteAddress || 'unknown'),now());
      if (cooldown || active >= 2) return send(429,dialog(false,'Too many attempts. Please try again later.'),{'Retry-After':String(cooldown || 5)});
      active++;
      let hash;
      try {
        hash=await derive(pass, salt, 32, {N:131072,r:8,p:1,maxmem:192*1024*1024});
      } finally { active--; }
      if (!timingSafeEqual(hash,verifier) || info!==code || !pass || pass.length>256 ||
          data.getAll('info').length!==1 || data.getAll('password').length!==1)
        return send(401,dialog(false,'Check the info and password and try again.'));
      sessions.delete(session);
      if (sessions.size >= 1000) sessions.delete(sessions.keys().next().value);
      const id=token();
      sessions.set(id,now()+ttl);
      return send(303,empty,{'Set-Cookie':cookie(id,ttl/1000),Location:uri});
    } catch {
      if (!res.headersSent) send(500);
      else res.destroy();
    }
  });
  server.setTimeout(20000, socket=>socket.destroy());
  return server;
}
