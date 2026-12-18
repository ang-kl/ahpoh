// Offline packer. Pass the private HTML path as argv[2], access code as argv[3]
// and the password on standard input. Redirect stdout to a private location.
import {readFileSync} from 'node:fs';
import {createCipheriv, randomBytes, scryptSync} from 'node:crypto';
import {brotliCompressSync} from 'node:zlib';
import {pathToFileURL} from 'node:url';

export function pack(input, code, password) {
  if (!/^[a-z0-9-]{1,40}$/.test(code||'') || !password || password.length > 256) throw Error('Invalid credentials');
  const salt=randomBytes(16);
  const hash=scryptSync(password,salt,32,{N:131072,r:8,p:1,maxmem:192*1024*1024});
  const iv=randomBytes(12);
  const key=randomBytes(32);
  const aead=createCipheriv('aes-256-gcm',key,iv);
  aead.setAAD(Buffer.from(code));
  const data=Buffer.concat([aead.update(brotliCompressSync(input)),aead.final()]);
  const parts=Buffer.concat([iv,aead.getAuthTag(),data]).toString('base64').match(/.{1,3600}/g);
  if (parts.length > 100) throw Error('Document is too large');
  return {
    AHP_CODE:code, AHP_KEY:key.toString('base64'), AHP_SALT:salt.toString('base64'),
    AHP_VERIFIER:hash.toString('base64'),
    ...Object.fromEntries(parts.map((piece,i)=>['AHP_CONTENT_'+String(i).padStart(2,'0'),piece]))
  };
}
if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href){
  if(process.stdout.isTTY) throw Error('Redirect the output to a private file.');
  process.stdout.write(JSON.stringify(pack(readFileSync(process.argv[2]),process.argv[3],readFileSync(0,'utf8').replace(/\r?\n$/,''))));
}
