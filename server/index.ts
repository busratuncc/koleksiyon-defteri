import 'dotenv/config';
import express from 'express';
import { Pool } from 'pg';
import { PGlite } from '@electric-sql/pglite';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHash, createCipheriv, createDecipheriv } from 'node:crypto';
import * as OTPAuth from 'otpauth';
import { z } from 'zod';
import {
  generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';

const app = express();
const pool: any = process.env.DATABASE_URL ? new Pool({ connectionString: process.env.DATABASE_URL }) : new PGlite('./.pglite');
if (!process.env.DATABASE_URL) {
  await pool.exec(readFileSync(new URL('./schema.sql', import.meta.url), 'utf8'));
  console.log('Using persistent embedded PostgreSQL for local development (.pglite/)');
}
await pool.query('ALTER TABLE items ADD COLUMN IF NOT EXISTS favorite boolean NOT NULL DEFAULT false');
const rpID = process.env.RP_ID ?? 'localhost';
const origin = process.env.ORIGIN ?? 'http://localhost:5185';
const rpName = process.env.RP_NAME ?? 'Koleksiyon Defteri';
const isProd = process.env.NODE_ENV === 'production';
app.disable('x-powered-by'); app.use(express.json({ limit: '32kb' }));
const rateBuckets = new Map<string,{count:number;reset:number}>();
function rateLimit(scope:string,max:number,windowMs:number){return (req:express.Request,res:express.Response,next:express.NextFunction)=>{const now=Date.now(),key=`${scope}:${req.ip||'unknown'}`;let bucket=rateBuckets.get(key);if(!bucket||bucket.reset<=now){bucket={count:0,reset:now+windowMs};rateBuckets.set(key,bucket)}if(bucket.count>=max){res.setHeader('Retry-After',Math.ceil((bucket.reset-now)/1000));return res.status(429).json({error:'Çok fazla deneme yapıldı. Bir süre bekleyip tekrar deneyin.'})}bucket.count++;if(rateBuckets.size>5000)for(const [k,v] of rateBuckets)if(v.reset<=now)rateBuckets.delete(k);next()}}
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff'); res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'GET' && req.headers.origin && req.headers.origin !== origin) return res.status(403).json({ error: 'İstek kaynağı doğrulanamadı.' });
  next();
});
const hash = (s: string) => createHash('sha256').update(s).digest('hex');
const random = (n = 32) => randomBytes(n).toString('base64url');
const cookie = (name: string, value: string, maxAge: number) => `${name}=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${isProd ? '; Secure' : ''}`;
function getCookie(req: express.Request, name: string) { return req.headers.cookie?.split(';').map(x => x.trim()).find(x => x.startsWith(name + '='))?.slice(name.length + 1); }
async function createSession(userId: string, req: express.Request, res: express.Response, stepUp = false) {
  const token = random(32), exp = new Date(Date.now() + 1000 * 60 * 60 * 24 * 14);
  await pool.query('INSERT INTO sessions(token_hash,user_id,expires_at,step_up_until,label,ip) VALUES($1,$2,$3,$4,$5,$6)', [hash(token), userId, exp, stepUp ? new Date(Date.now() + 5 * 60_000) : null, req.get('user-agent')?.slice(0,120) || 'Bu cihaz', req.ip]);
  res.setHeader('Set-Cookie', cookie('kd_session', token, 14 * 86400));
}
async function auth(req: express.Request, res: express.Response, next: express.NextFunction) {
  const token = getCookie(req, 'kd_session'); if (!token) return res.status(401).json({ error: 'Oturum açmanız gerekiyor.' });
  const q = await pool.query(`SELECT s.token_hash,s.user_id,s.step_up_until,u.email,u.display_name,u.two_factor_enabled FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.expires_at>now()`, [hash(token)]);
  if (!q.rowCount) return res.status(401).json({ error: 'Oturum sona ermiş. Yeniden giriş yapın.' });
  await pool.query('UPDATE sessions SET last_seen_at=now() WHERE token_hash=$1', [q.rows[0].token_hash]);
  (req as any).session = q.rows[0]; next();
}
const sessionUser = (req: express.Request) => (req as any).session;
async function stepUp(req: express.Request, res: express.Response, next: express.NextFunction) {
  const s = sessionUser(req); if (!s.step_up_until || new Date(s.step_up_until).getTime() < Date.now()) return res.status(403).json({ error: 'Bu işlem için passkey ile kimliğinizi yeniden doğrulayın.', code: 'STEP_UP_REQUIRED' }); next();
}
async function challenge(purpose: string, userId: string | null, challengeValue: string) {
  await pool.query('DELETE FROM auth_challenges WHERE expires_at<=now()');
  const handle = random(); await pool.query('INSERT INTO auth_challenges(token_hash,user_id,challenge,purpose,expires_at) VALUES($1,$2,$3,$4,now()+interval \'5 minutes\')', [hash(handle), userId, challengeValue, purpose]); return handle;
}
async function consumeChallenge(handle: string, purpose: string) {
  const q = await pool.query('DELETE FROM auth_challenges WHERE token_hash=$1 AND purpose=$2 AND expires_at>now() RETURNING user_id,challenge', [hash(handle), purpose]);
  if (!q.rowCount) throw new Error('Challenge expired or already used'); return q.rows[0] as {user_id:string|null;challenge:string};
}
function encKey() { const raw = process.env.TOTP_ENCRYPTION_KEY || (isProd ? '' : 'local-development-only-koleksiyon-defteri-key'); if (Buffer.byteLength(raw) < 32) throw new Error('TOTP_ENCRYPTION_KEY must contain at least 32 bytes'); return createHash('sha256').update(raw).digest(); }
function encrypt(text: string) { const iv=randomBytes(12), c=createCipheriv('aes-256-gcm',encKey(),iv), data=Buffer.concat([c.update(text,'utf8'),c.final()]); return [iv.toString('base64url'),c.getAuthTag().toString('base64url'),data.toString('base64url')].join('.'); }
function decrypt(value: string) { const [iv,tag,data]=value.split('.'), d=createDecipheriv('aes-256-gcm',encKey(),Buffer.from(iv,'base64url')); d.setAuthTag(Buffer.from(tag,'base64url')); return Buffer.concat([d.update(Buffer.from(data,'base64url')),d.final()]).toString(); }
const emailSchema = z.string().trim().email().max(254).transform(s=>s.toLowerCase());

app.get('/api/health', async (_req,res)=>{ await pool.query('SELECT 1'); res.json({ok:true}); });
app.post('/api/auth/register/options',rateLimit('register-options',5,60*60_000), async (req,res)=>{
  const parsed=z.object({email:emailSchema,displayName:z.string().trim().min(1).max(80)}).safeParse(req.body); if(!parsed.success) return res.status(400).json({error:'Ad ve geçerli e-posta gerekli.'});
  const {email,displayName}=parsed.data;
  let q=await pool.query('SELECT id FROM users WHERE email=$1',[email]); let userId=q.rows[0]?.id;
  if(userId){ const c=await pool.query('SELECT id FROM credentials WHERE user_id=$1',[userId]); if(c.rowCount) return res.status(409).json({error:'Bu e-posta ile hesap zaten var. Passkey ile giriş yapın.'}); }
  else { q=await pool.query('INSERT INTO users(email,display_name) VALUES($1,$2) RETURNING id',[email,displayName]); userId=q.rows[0].id; }
  const creds=await pool.query('SELECT id,transports FROM credentials WHERE user_id=$1',[userId]);
  const options=await generateRegistrationOptions({rpName,rpID,userID:Buffer.from(userId),userName:email,userDisplayName:displayName,attestationType:'none',excludeCredentials:creds.rows.map((c:any)=>({id:c.id,transports:c.transports})),authenticatorSelection:{residentKey:'required',userVerification:'required'}});
  const challengeId=await challenge('register',userId,options.challenge); res.json({options,challengeId});
});
app.post('/api/auth/register/verify',rateLimit('register-verify',10,60*60_000), async (req,res)=>{
  try { const parsed=z.object({challengeId:z.string(),response:z.any(),credentialName:z.string().trim().max(60).optional()}).parse(req.body); const ch=await consumeChallenge(parsed.challengeId,'register'); if(!ch.user_id) throw new Error('Invalid challenge');
    const v=await verifyRegistrationResponse({response:parsed.response,expectedChallenge:ch.challenge,expectedOrigin:origin,expectedRPID:rpID}); if(!v.verified||!v.registrationInfo) return res.status(400).json({error:'Passkey kaydı doğrulanamadı.'});
    const i=v.registrationInfo; await pool.query('INSERT INTO credentials(id,user_id,public_key,counter,transports,device_type,backed_up,name) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',[i.credential.id,ch.user_id,Buffer.from(i.credential.publicKey).toString('base64url'),i.credential.counter,i.credential.transports||[],i.credentialDeviceType,i.credentialBackedUp,parsed.credentialName||'Bu cihaz']);
    await createSession(ch.user_id,req,res,true); res.json({ok:true});
  } catch(e:any){ res.status(400).json({error:e.message||'Kayıt tamamlanamadı.'}); }
});
app.post('/api/auth/login/options',rateLimit('login-options',10,15*60_000), async (req,res)=>{
  const parsed=z.object({email:emailSchema}).safeParse(req.body); if(!parsed.success) return res.status(400).json({error:'Geçerli e-posta girin.'});
  const u=await pool.query('SELECT id FROM users WHERE email=$1',[parsed.data.email]); if(!u.rowCount) return res.status(401).json({error:'Bu e-posta ile hesap bulunamadı. İlk kez kullanıyorsan “Yeni defter oluştur” seçeneğini kullan.'});
  const creds=await pool.query('SELECT id,transports FROM credentials WHERE user_id=$1',[u.rows[0].id]); if(!creds.rowCount) return res.status(401).json({error:'Bu hesapta kayıtlı passkey yok.'});
  const options=await generateAuthenticationOptions({rpID,userVerification:'required',allowCredentials:creds.rows.map((c:any)=>({id:c.id,transports:c.transports}))}); const challengeId=await challenge('login',u.rows[0].id,options.challenge); res.json({options,challengeId});
});
app.post('/api/auth/login/verify',rateLimit('login-verify',10,15*60_000), async (req,res)=>{
  try { const p=z.object({challengeId:z.string(),response:z.any(),totp:z.string().optional()}).parse(req.body); const ch=await consumeChallenge(p.challengeId,'login'); if(!ch.user_id) throw new Error('Invalid challenge');
    const cq=await pool.query('SELECT * FROM credentials WHERE id=$1 AND user_id=$2',[p.response.id,ch.user_id]); if(!cq.rowCount) throw new Error('Unknown credential'); const c=cq.rows[0];
    const v=await verifyAuthenticationResponse({response:p.response,expectedChallenge:ch.challenge,expectedOrigin:origin,expectedRPID:rpID,credential:{id:c.id,publicKey:Buffer.from(c.public_key,'base64url'),counter:Number(c.counter),transports:c.transports}}); if(!v.verified) throw new Error('Passkey doğrulanamadı.');
    await pool.query('UPDATE credentials SET counter=$1 WHERE id=$2',[v.authenticationInfo.newCounter,c.id]);
    const u=await pool.query('SELECT two_factor_enabled,totp_secret_enc FROM users WHERE id=$1',[ch.user_id]);
    if(u.rows[0].two_factor_enabled){ const pending=random(); await pool.query('INSERT INTO pending_totp(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval \'3 minutes\')',[hash(pending),ch.user_id]); return res.status(401).json({error:'Passkey doğrulandı. Şimdi doğrulama kodunu girin.',code:'TOTP_REQUIRED',pendingId:pending}); }
    await createSession(ch.user_id,req,res,true); res.json({ok:true});
  } catch(e:any){ res.status(400).json({error:e.message||'Giriş başarısız.'}); }
});
app.post('/api/auth/totp/verify',rateLimit('totp-verify',6,15*60_000),async(req,res)=>{try{const p=z.object({pendingId:z.string(),code:z.string().length(6)}).parse(req.body);const q=await pool.query('DELETE FROM pending_totp WHERE token_hash=$1 AND expires_at>now() RETURNING user_id',[hash(p.pendingId)]);if(!q.rowCount)return res.status(401).json({error:'Doğrulama isteği sona erdi. Yeniden giriş yapın.'});const u=await pool.query('SELECT totp_secret_enc FROM users WHERE id=$1',[q.rows[0].user_id]);const t=new OTPAuth.TOTP({secret:OTPAuth.Secret.fromBase32(decrypt(u.rows[0].totp_secret_enc)),digits:6,period:30});if(t.validate({token:p.code,window:1})===null)return res.status(401).json({error:'Doğrulama kodu geçersiz.'});await createSession(q.rows[0].user_id,req,res,true);res.json({ok:true});}catch(e:any){res.status(400).json({error:e.message||'Doğrulama başarısız.'});}});
app.get('/api/me',auth,async(req,res)=>{ const s=sessionUser(req); const q=await pool.query('SELECT id,name,device_type,created_at FROM credentials WHERE user_id=$1 ORDER BY created_at',[s.user_id]); res.json({user:{email:s.email,displayName:s.display_name,twoFactorEnabled:s.two_factor_enabled},credentials:q.rows}); });
app.get('/api/export',auth,stepUp,async(req,res)=>{const s=sessionUser(req);const q=await pool.query(`SELECT c.title,c.category,c.description,c.color,coalesce(json_agg(json_build_object('title',i.title,'maker',i.maker,'acquired',i.acquired,'condition',i.condition,'note',i.note,'favorite',i.favorite) ORDER BY i.created_at) FILTER(WHERE i.id IS NOT NULL),'[]') AS items FROM collections c LEFT JOIN items i ON i.collection_id=c.id WHERE c.user_id=$1 GROUP BY c.id ORDER BY c.created_at`,[s.user_id]);res.json({exportedAt:new Date().toISOString(),account:{email:s.email,displayName:s.display_name},collections:q.rows});});
app.post('/api/auth/step-up/options',auth,async(req,res)=>{ const s=sessionUser(req); const cs=await pool.query('SELECT id,transports FROM credentials WHERE user_id=$1',[s.user_id]); const options=await generateAuthenticationOptions({rpID,userVerification:'required',allowCredentials:cs.rows.map((c:any)=>({id:c.id,transports:c.transports}))}); const challengeId=await challenge('stepup',s.user_id,options.challenge); res.json({options,challengeId}); });
app.post('/api/auth/step-up/verify',auth,async(req,res)=>{ try{const p=z.object({challengeId:z.string(),response:z.any()}).parse(req.body),s=sessionUser(req),ch=await consumeChallenge(p.challengeId,'stepup'); if(ch.user_id!==s.user_id)throw Error('Invalid challenge'); const q=await pool.query('SELECT * FROM credentials WHERE id=$1 AND user_id=$2',[p.response.id,s.user_id]); if(!q.rowCount)throw Error('Unknown credential'); const c=q.rows[0]; const v=await verifyAuthenticationResponse({response:p.response,expectedChallenge:ch.challenge,expectedOrigin:origin,expectedRPID:rpID,credential:{id:c.id,publicKey:Buffer.from(c.public_key,'base64url'),counter:Number(c.counter),transports:c.transports}}); if(!v.verified)throw Error('Doğrulama başarısız.'); await pool.query('UPDATE sessions SET step_up_until=now()+interval \'5 minutes\' WHERE token_hash=$1',[s.token_hash]); res.json({ok:true});}catch(e:any){res.status(400).json({error:e.message||'Yeniden doğrulama başarısız.'});} });
app.get('/api/sessions',auth,async(req,res)=>{ const s=sessionUser(req), token=getCookie(req,'kd_session')!; const q=await pool.query('SELECT token_hash,created_at,last_seen_at,expires_at,label,ip FROM sessions WHERE user_id=$1 AND revoked_at IS NULL AND expires_at>now() ORDER BY created_at DESC',[s.user_id]); res.json({sessions:q.rows.map((x:any)=>({...x,current:x.token_hash===hash(token)}))}); });
app.delete('/api/sessions/:tokenHash',auth,stepUp,async(req,res)=>{ const s=sessionUser(req); await pool.query('UPDATE sessions SET revoked_at=now() WHERE token_hash=$1 AND user_id=$2 AND revoked_at IS NULL',[req.params.tokenHash,s.user_id]); if(req.params.tokenHash===s.token_hash) res.setHeader('Set-Cookie',cookie('kd_session','',0)); res.json({ok:true}); });
app.post('/api/auth/logout',auth,async(req,res)=>{const s=sessionUser(req);await pool.query('UPDATE sessions SET revoked_at=now() WHERE token_hash=$1',[s.token_hash]);res.setHeader('Set-Cookie',cookie('kd_session','',0));res.json({ok:true});});
app.post('/api/security/totp/setup',auth,stepUp,async(req,res)=>{const s=sessionUser(req); const secret=new OTPAuth.Secret({size:20}),t=new OTPAuth.TOTP({issuer:rpName,label:s.email,algorithm:'SHA1',digits:6,period:30,secret}); await pool.query('UPDATE users SET totp_secret_enc=$1,two_factor_enabled=false WHERE id=$2',[encrypt(secret.base32),s.user_id]); res.json({secret:secret.base32,uri:t.toString()});});
app.post('/api/security/passkeys/options',auth,stepUp,async(req,res)=>{const s=sessionUser(req),cs=await pool.query('SELECT id,transports FROM credentials WHERE user_id=$1',[s.user_id]);const u=await pool.query('SELECT email,display_name FROM users WHERE id=$1',[s.user_id]);const options=await generateRegistrationOptions({rpName,rpID,userID:Buffer.from(s.user_id),userName:u.rows[0].email,userDisplayName:u.rows[0].display_name,attestationType:'none',excludeCredentials:cs.rows.map((c:any)=>({id:c.id,transports:c.transports})),authenticatorSelection:{residentKey:'required',userVerification:'required'}});const challengeId=await challenge('register',s.user_id,options.challenge);res.json({options,challengeId});});
app.delete('/api/security/passkeys/:id',auth,stepUp,async(req,res)=>{const s=sessionUser(req),count=await pool.query('SELECT count(*)::int AS count FROM credentials WHERE user_id=$1',[s.user_id]);if(count.rows[0].count<=1)return res.status(409).json({error:'Hesabında en az bir passkey kalmalı.'});const q=await pool.query('DELETE FROM credentials WHERE id=$1 AND user_id=$2 RETURNING id',[req.params.id,s.user_id]);if(!q.rowCount)return res.status(404).json({error:'Passkey bulunamadı.'});res.json({ok:true});});
app.post('/api/security/totp/enable',auth,stepUp,async(req,res)=>{const s=sessionUser(req),p=z.object({code:z.string().length(6)}).safeParse(req.body); if(!p.success)return res.status(400).json({error:'6 haneli kod gerekli.'});const q=await pool.query('SELECT totp_secret_enc FROM users WHERE id=$1',[s.user_id]);if(!q.rows[0].totp_secret_enc)return res.status(400).json({error:'Önce kurulum başlatın.'});const t=new OTPAuth.TOTP({secret:OTPAuth.Secret.fromBase32(decrypt(q.rows[0].totp_secret_enc)),digits:6,period:30});if(t.validate({token:p.data.code,window:1})===null)return res.status(400).json({error:'Kod geçersiz.'}); await pool.query('UPDATE users SET two_factor_enabled=true WHERE id=$1',[s.user_id]);res.json({ok:true});});
app.post('/api/security/totp/disable',auth,stepUp,async(req,res)=>{const s=sessionUser(req),p=z.object({code:z.string().length(6)}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'6 haneli kod gerekli.'});const q=await pool.query('SELECT totp_secret_enc FROM users WHERE id=$1',[s.user_id]);const t=new OTPAuth.TOTP({secret:OTPAuth.Secret.fromBase32(decrypt(q.rows[0].totp_secret_enc)),digits:6,period:30});if(t.validate({token:p.data.code,window:1})===null)return res.status(400).json({error:'Kod geçersiz.'});await pool.query('UPDATE users SET two_factor_enabled=false,totp_secret_enc=NULL WHERE id=$1',[s.user_id]);res.json({ok:true});});
app.post('/api/security/recovery-codes',auth,stepUp,async(req,res)=>{const s=sessionUser(req);const codes=Array.from({length:8},()=>random(9).toUpperCase());await pool.query('DELETE FROM recovery_codes WHERE user_id=$1',[s.user_id]);for(const c of codes)await pool.query('INSERT INTO recovery_codes(user_id,code_hash) VALUES($1,$2)',[s.user_id,hash(c)]);res.json({codes});});
app.post('/api/auth/recover',rateLimit('recover',6,60*60_000),async(req,res)=>{const p=z.object({email:emailSchema,code:z.string().min(8).max(40)}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'E-posta ve kurtarma kodu gerekli.'});const u=await pool.query('SELECT id FROM users WHERE email=$1',[p.data.email]);if(!u.rowCount)return res.status(401).json({error:'Kurtarma kodu doğrulanamadı.'});const q=await pool.query('UPDATE recovery_codes SET used_at=now() WHERE user_id=$1 AND code_hash=$2 AND used_at IS NULL RETURNING user_id',[u.rows[0].id,hash(p.data.code.trim().toUpperCase())]);if(!q.rowCount)return res.status(401).json({error:'Kurtarma kodu geçersiz veya kullanılmış.'});await pool.query('UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL',[u.rows[0].id]);await createSession(u.rows[0].id,req,res,true);res.json({ok:true,recovery:true});});
app.get('/api/collections',auth,async(req,res)=>{const s=sessionUser(req),q=await pool.query(`SELECT c.id,c.title,c.category,c.description,c.color,count(i.id)::int AS item_count,coalesce(json_agg(json_build_object('id',i.id,'title',i.title,'maker',i.maker,'acquired',i.acquired,'condition',i.condition,'note',i.note,'favorite',i.favorite) ORDER BY i.created_at DESC) FILTER(WHERE i.id IS NOT NULL),'[]') items FROM collections c LEFT JOIN items i ON i.collection_id=c.id WHERE c.user_id=$1 GROUP BY c.id ORDER BY c.created_at DESC`,[s.user_id]);res.json({collections:q.rows});});
app.post('/api/collections',auth,stepUp,async(req,res)=>{const p=z.object({title:z.string().trim().min(1).max(100),category:z.string().trim().min(1).max(60),description:z.string().max(500).default(''),color:z.enum(['sage','clay','blue','gold']).default('sage')}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'Koleksiyon bilgilerini kontrol edin.'});const s=sessionUser(req),q=await pool.query('INSERT INTO collections(user_id,title,category,description,color) VALUES($1,$2,$3,$4,$5) RETURNING *',[s.user_id,...Object.values(p.data)]);res.status(201).json({collection:q.rows[0]});});
app.post('/api/collections/:id/items',auth,stepUp,async(req,res)=>{const p=z.object({title:z.string().trim().min(1).max(120),maker:z.string().max(100).default(''),acquired:z.string().max(40).optional(),condition:z.string().max(80).default(''),note:z.string().max(1000).default('')}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'Parça bilgilerini kontrol edin.'});const s=sessionUser(req),own=await pool.query('SELECT id FROM collections WHERE id=$1 AND user_id=$2',[req.params.id,s.user_id]);if(!own.rowCount)return res.status(404).json({error:'Koleksiyon bulunamadı.'});const q=await pool.query('INSERT INTO items(collection_id,title,maker,acquired,condition,note) VALUES($1,$2,$3,$4,$5,$6) RETURNING *',[req.params.id,...Object.values(p.data)]);res.status(201).json({item:q.rows[0]});});
app.delete('/api/items/:id',auth,stepUp,async(req,res)=>{const s=sessionUser(req);await pool.query('DELETE FROM items i USING collections c WHERE i.collection_id=c.id AND c.user_id=$1 AND i.id=$2',[s.user_id,req.params.id]);res.json({ok:true});});
app.patch('/api/collections/:id',auth,stepUp,async(req,res)=>{const p=z.object({title:z.string().trim().min(1).max(100),category:z.string().trim().min(1).max(60),description:z.string().max(500).default(''),color:z.enum(['sage','clay','blue','gold'])}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'Koleksiyon bilgilerini kontrol edin.'});const s=sessionUser(req),q=await pool.query('UPDATE collections SET title=$1,category=$2,description=$3,color=$4 WHERE id=$5 AND user_id=$6 RETURNING *',[p.data.title,p.data.category,p.data.description,p.data.color,req.params.id,s.user_id]);if(!q.rowCount)return res.status(404).json({error:'Koleksiyon bulunamadı.'});res.json({collection:q.rows[0]});});
app.delete('/api/collections/:id',auth,stepUp,async(req,res)=>{const s=sessionUser(req),q=await pool.query('DELETE FROM collections WHERE id=$1 AND user_id=$2 RETURNING id',[req.params.id,s.user_id]);if(!q.rowCount)return res.status(404).json({error:'Koleksiyon bulunamadı.'});res.json({ok:true});});
app.patch('/api/items/:id',auth,stepUp,async(req,res)=>{const p=z.object({title:z.string().trim().min(1).max(120),maker:z.string().max(100).default(''),acquired:z.string().max(40).optional(),condition:z.string().max(80).default(''),note:z.string().max(1000).default('')}).safeParse(req.body);if(!p.success)return res.status(400).json({error:'Parça bilgilerini kontrol edin.'});const s=sessionUser(req),q=await pool.query('UPDATE items i SET title=$1,maker=$2,acquired=$3,condition=$4,note=$5 FROM collections c WHERE i.collection_id=c.id AND c.user_id=$6 AND i.id=$7 RETURNING i.*',[p.data.title,p.data.maker,p.data.acquired||null,p.data.condition,p.data.note,s.user_id,req.params.id]);if(!q.rowCount)return res.status(404).json({error:'Parça bulunamadı.'});res.json({item:q.rows[0]});});
app.patch('/api/items/:id/favorite',auth,async(req,res)=>{const s=sessionUser(req),q=await pool.query('UPDATE items i SET favorite=NOT favorite FROM collections c WHERE i.collection_id=c.id AND c.user_id=$1 AND i.id=$2 RETURNING i.favorite',[s.user_id,req.params.id]);if(!q.rowCount)return res.status(404).json({error:'Parça bulunamadı.'});res.json({favorite:q.rows[0].favorite});});
if(isProd){const clientDir=join(dirname(fileURLToPath(import.meta.url)),'..','dist');app.use(express.static(clientDir,{index:false}));app.use((req,res,next)=>{if(req.method==='GET'&&!req.path.startsWith('/api/'))return res.sendFile(join(clientDir,'index.html'),err=>{if(err)next(err)});next()})}
app.use((err:any,_req:express.Request,res:express.Response,_next:express.NextFunction)=>{console.error(err);res.status(500).json({error:'Sunucuda beklenmeyen bir hata oluştu.'});});
const port=Number(process.env.PORT||4000),host=process.env.HOST||(isProd?'0.0.0.0':'127.0.0.1'); app.listen(port,host,()=>console.log(`Koleksiyon Defteri listening on ${host}:${port}`));
