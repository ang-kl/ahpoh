import {test} from 'node:test';
import assert from 'node:assert/strict';
import {request} from 'node:http';
import {randomBytes} from 'node:crypto';
import {pack} from '../pack.js';
import {makeServer} from '../gate.js';

const pass=randomBytes(20).toString('hex');
const sample='<!doctype html><html><nav><div></div></nav><body>RESTRICTED_EXAMPLE</body></html>';
const env=pack(Buffer.from(sample),'example',pass);
const origin='https://ahpoh.com';
const form=(pwd=pass,code='example')=>new URLSearchParams({info:code,password:pwd}).toString();
async function start(t) {
  let time=0;
  const server=makeServer(env,()=>time);
  await new Promise(ok=>server.listen(0,'127.0.0.1',ok));
  t.after(()=>server.close());
  const call=(path,body,overrides={},method=body===null?'GET':'POST')=>new Promise((resolve,reject)=>{
    const headers={host:'ahpoh.com',origin,'x-forwarded-proto':'https','content-type':'application/x-www-form-urlencoded',...overrides};
    const req=request({hostname:'127.0.0.1',port:server.address().port,method,path,headers},r=>{
      let html='';
      r.setEncoding('utf8');
      r.on('data',part=>html+=part);
      r.on('end',()=>resolve({status:r.statusCode,headers:r.headers,html}));
    });
    req.on('error',reject);
    req.end(body);
  });
  return {call,advance:ms=>time+=ms};
}
test('missing configuration and tampering prevent startup',()=>{
  assert.throws(()=>makeServer({}));
  assert.throws(()=>makeServer({...env,AHP_CODE:'changed'}));
  assert.throws(()=>makeServer({...env,AHP_KEY:randomBytes(32).toString('base64')}));
});
test('no anonymous content, static files or proxy bypass',async t=>{
  const {call}=await start(t);
  for (const path of ['/','/example','/example/','/example?password=x','/access.html','/.env','/gate.js','/example.html','/healthz']){
    const r=await call(path,null);
    assert.doesNotMatch(r.html,/RESTRICTED_EXAMPLE/);
    assert.match(r.headers['cache-control'],/no-store/);
    assert.match(r.headers['content-security-policy'],/frame-ancestors 'none'/);
    assert.equal(r.headers['set-cookie'],undefined);
  }
  assert.equal((await call('/example',null,{},'HEAD')).html,'');
  assert.equal((await call('/example',null,{host:'example.test'})).status,421);
  assert.equal((await call('/example',null,{'x-forwarded-proto':'http'})).status,308);
  assert.equal((await call('/healthz',null,{host:'healthcheck.railway.app'})).status,200);
  assert.equal((await call('/access',form(),{origin:'https://elsewhere.test'})).status,403);
  assert.equal((await call('/access','a'.repeat(5000))).status,413);
});
test('login, logout, replay protection and expiry',async t=>{
  const {call,advance}=await start(t);
  const wrong=await call('/access',form('no'));
  assert.equal(wrong.status,401);
  assert.equal(wrong.html,(await call('/access',form(pass,'other'))).html);
  const login=await call('/access',form());
  assert.equal(login.status,303);
  assert.equal(login.headers.location,'/example');
  const value=login.headers['set-cookie'][0];
  assert.match(value,/^__Host-ahpoh=[a-f0-9]{64}; Path=\/; Secure; HttpOnly; SameSite=Strict; Max-Age=7200/);
  const cookie=value.split(';')[0];
  assert.match((await call('/example',null,{cookie})).html,/RESTRICTED_EXAMPLE/);
  assert.equal((await call('/logout','',{cookie})).status,303);
  assert.doesNotMatch((await call('/example',null,{cookie})).html,/RESTRICTED_EXAMPLE/);
  const fresh=(await call('/access',form())).headers['set-cookie'][0].split(';')[0];
  advance(7200001);
  assert.doesNotMatch((await call('/example',null,{cookie:fresh})).html,/RESTRICTED_EXAMPLE/);
});
test('throttle expires',async t=>{
  const {call,advance}=await start(t);
  for(let i=0;i<6;i++) assert.equal((await call('/access',form('incorrect'))).status,401);
  const stopped=await call('/access',form());
  assert.equal(stopped.status,429);
  assert.equal(stopped.headers['retry-after'],'300');
  advance(300001);
  assert.equal((await call('/access',form())).status,303);
});
