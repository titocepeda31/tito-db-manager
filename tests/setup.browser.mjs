import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import {chromium} from 'playwright';

test('Asistente TOTP escritorio/móvil: autorización privada, QR local, confirmación inmediata y cierre',async()=>{
 let requests=[],sequence=0,operation='enroll';
 const secret='JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'; // Synthetic browser-only fixture.
 const server=createServer(async(req,res)=>{
  res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
  if(req.method==='GET'){
   const asset=req.url.split('/assets/')[1];
   if(asset&&['setup.js','setup.css','qr-generator.js'].includes(asset)){
    res.setHeader('Content-Type',asset.endsWith('.js')?'text/javascript':'text/css');res.end(await readFile(new URL('../web/'+asset,import.meta.url)));return;
   }
   res.setHeader('Content-Type','text/html');res.end((await readFile(new URL('../web/setup.html',import.meta.url),'utf8')).replace('SERVER_TIME_PLACEHOLDER',String(Math.floor(Date.now()/1000))));return;
  }
  let raw='';for await(const part of req)raw+=part;
  const action=req.url.split('/').at(-1),body=JSON.parse(raw);requests.push({action,body,headers:req.headers});
  const common={csrf:String(++sequence),expires_at:Math.floor(Date.now()/1000)+900};
  let result;
  if(action==='redeem')result={state:'setup_authorized'};
  else if(action==='status')result={state:'setup_status',factor_enabled:false,operation,diagnostics:{php_web:'ready',backup_restore:'requires_isolated_restore_drill'}};
  else if(action==='begin')result={state:'enrollment_ready',uri:`otpauth://totp/Tito?secret=${secret}&issuer=Tito%20DB%20Manager`,manual_secret:secret,enrollment_expires_at:Math.floor(Date.now()/1000)+600};
  else if(action==='confirm')result={state:'factor_enabled'};
  else result={state:'setup_closed'};
  res.setHeader('Content-Type','application/json');res.setHeader('Cache-Control','no-store');res.end(JSON.stringify({...common,...result}));
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));const origin=`http://127.0.0.1:${server.address().port}`;
 const browser=await chromium.launch({headless:true});
 try{
  for(operation of ['enroll','rotate'])for(const width of [1366,390]){
   requests=[];const page=await browser.newPage({viewport:{width,height:950}});const urls=[];await page.addInitScript(()=>{window.setupCspViolations=[];document.addEventListener('securitypolicyviolation',e=>window.setupCspViolations.push(e.violatedDirective));});page.on('request',r=>urls.push(r.url()));
   await page.goto(origin+'/ops/db/setup');
   await page.getByLabel('Identidad técnica').fill('tech:operator');await page.getByLabel('Token técnico').fill('dbm_'+'a'.repeat(64));await page.getByLabel('Operación').selectOption(operation);
   await page.getByRole('button',{name:'Preparar autorización temporal'}).click();
   const grant=JSON.parse(await page.getByLabel('JSON de autorización privada').inputValue());
   assert.equal(grant.operation,operation);assert.equal(grant.actor,'tech:operator');assert.equal(grant.token_sha256.length,64);assert.equal(grant.expires_at-grant.issued_at,900);assert.equal(Object.hasOwn(grant,'token'),false);
   await page.getByRole('button',{name:'Ya guardé el archivo: entrar'}).click();
   await page.getByText('php_web: ready',{exact:true}).waitFor();
   await page.getByRole('button',{name:'Mostrar QR y clave manual'}).click();
   await page.locator('#qr svg').waitFor();assert.equal(await page.getByLabel('Clave manual').inputValue(),secret);assert.equal((await page.locator('#qr svg').count()),1);assert((await page.locator('#qr svg path').getAttribute('d')).startsWith('M16,16'),'Four-module quiet zone');
   await page.getByLabel('Código de 6 dígitos').fill('123456');await page.getByRole('button',{name:'Confirmar ahora'}).click();
   await page.getByText('Google Authenticator confirmado.',{exact:false}).waitFor();assert.equal(await page.getByLabel('Clave manual').inputValue(),'');assert.equal(await page.locator('#qr svg').count(),0);
   await page.getByRole('button',{name:'Terminar y cerrar acceso'}).click();await page.getByText('Configuración finalizada.',{exact:false}).waitFor();
   assert.equal(await page.getByLabel('Token técnico').inputValue(),'');assert.equal(await page.evaluate(()=>localStorage.length+sessionStorage.length),0);
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);assert.deepEqual(await page.evaluate(()=>window.setupCspViolations),[],'Works under production CSP');
   assert(urls.every(url=>url.startsWith(origin+'/')),'No remote QR or other requests');
   assert.deepEqual(requests.map(r=>r.action),['redeem','status','begin','confirm','finish']);assert(requests.slice(1).every(r=>r.headers['x-setup-csrf']));
   assert.equal(requests.filter(r=>r.action==='confirm').length,1);await page.close();
  }
 }finally{await browser.close();await new Promise(resolve=>server.close(resolve));}
});

test('Approval panel: exact candidate and explicit TOTP, no credentials stored',async()=>{
 const id='a'.repeat(32),sha='b'.repeat(64),schema='c'.repeat(64),token='dbm_'+'d'.repeat(64);
 const row={id,sha256:sha,schema_hash:schema,filename:'113_synthetic--'+'f'.repeat(40)+'.sql',state:'pending',uploader:'tech:prepare',sql:'CREATE TABLE sample(id INT)',plan:[{implicit_commit_possible:true}]};
 const operations=[];
 const server=createServer(async(req,res)=>{
  res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
  if(req.url==='/ops/db/approval'){res.setHeader('Content-Type','text/html');res.end(await readFile(new URL('../web/approval.html',import.meta.url)));return}
  if(req.url.startsWith('/ops/db/approval/assets/')){
   const name=req.url.split('/').at(-1);
   if(!['approval.js','approval.css'].includes(name)){res.writeHead(404).end();return}
   res.setHeader('Content-Type',name.endsWith('.js')?'text/javascript':'text/css');res.end(await readFile(new URL('../web/'+name,import.meta.url)));return;
  }
  let raw='';for await(const part of req) raw+=part;
  operations.push({url:req.url,method:req.method,auth:req.headers.authorization,body:raw?JSON.parse(raw):null});
  res.setHeader('Content-Type','application/json');res.end(JSON.stringify(req.url.endsWith('/approve')?{id,state:'queued'}:row));
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 const origin='http://127.0.0.1:'+server.address().port,browser=await chromium.launch({headless:true});
 try{
  for(const width of [390,1366]){
   operations.length=0;const page=await browser.newPage({viewport:{width,height:900}});
   await page.goto(origin+'/ops/db/approval#id='+id);
   assert.equal(await page.locator('#migration').inputValue(),id);
   assert.equal(await page.evaluate(()=>location.hash),'');
   await page.locator('#token').fill(token);await page.locator('#load').click();
   await page.locator('#review').waitFor();assert.equal(await page.locator('#sql').textContent(),row.sql);
   assert.equal(await page.locator('#token').inputValue(),'');
   assert.equal(await page.locator('#approve').isDisabled(),true);
   await page.locator('#otp').fill('123456');assert.equal(await page.locator('#approve').isDisabled(),true);
   await page.locator('#confirm').check();await page.locator('#approve').click();
   await page.getByText('Autorizada. El worker', {exact:false}).waitFor();
   assert.deepEqual(operations.map(op=>op.method),['GET','POST','POST']);
   assert.deepEqual(operations[2].body,{sha256:sha,schema_sha256:schema,code:'123456',confirm:'APPLY'});
   assert(operations.every(op=>op.auth==='Bearer '+token));
   assert.equal(await page.locator('#otp').inputValue(),'');
   assert.equal(await page.evaluate(()=>localStorage.length+sessionStorage.length),0);
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
   await page.close();
  }
 }finally{await browser.close();await new Promise(resolve=>server.close(resolve));}
});
