import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { chromium } from 'playwright';

test('Panel desktop/móvil: estructura, carga sin ejecución, revisión, confirmación y sin HTML del SQL', async () => {
  const server = createServer(async (req, res) => {
    if (req.url === '/web/db-manager.js' || req.url === '/web/db-manager.css') {
      res.setHeader('Content-Type', req.url.endsWith('.js') ? 'text/javascript' : 'text/css');
      res.end(await readFile(new URL('..' + req.url, import.meta.url))); return;
    }
    res.setHeader('Content-Type', 'text/html');
    res.end(`<!doctype html><html lang="es"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/web/db-manager.css"><div id="root"></div><script type="module">
      import {mountDbManager} from '/web/db-manager.js';
      window.calls=[]; window.rows=[]; window.approveCount=0;
      const request=async(path,options={})=>{
        window.calls.push({path,...options});
        if(path.endsWith('/database'))return {available:true,approval:{environment:new URL(location.href).searchParams.has('no_totp')?'staging':'production',require_totp:!new URL(location.href).searchParams.has('no_totp')}};
        if(path.endsWith('/tables'))return {tables:[{name:'example'}],next_after:null};
        if(path.endsWith('/tables/example'))return {columns:[{name:'id',type:'int'}]};
        if(path.endsWith('/migrations')&&options.method==='POST'){
          const row={id:'a'.repeat(32),filename:options.body.filename,sql:options.body.sql,state:'pending',sha256:'b'.repeat(64),schema_hash:'c'.repeat(64),statements:1,last_step:0};
          rows.push(row);return row;
        }
        if(path.endsWith('/migrations'))return {migrations:rows};
        if(path.endsWith('/approve')){approveCount++;rows[0].state='queued';return {state:'queued'};}
        if(path.includes('/migrations/'))return {...rows[0]};
        throw Error('unexpected request');
      };
      window.destroy=mountDbManager(document.querySelector('#root'),{request});
    </script></html>`);
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const browser = await chromium.launch({ headless: true });
  try {
    for (const required of [true,false]) for (const width of [1366, 390]) {
      const page = await browser.newPage({ viewport: { width, height: 900 } });
      await page.goto(`http://127.0.0.1:${server.address().port}/${required?"":"?no_totp=1"}`);
      await page.getByText('Base de datos accesible', { exact: false }).waitFor();
      await page.getByRole('button', { name: 'example', exact: true }).click();
      await page.getByText('"type": "int"', { exact: false }).waitFor();
      const source = "CREATE TABLE example(id INT); -- <img src=x onerror=alert(1)>";
      await page.getByLabel('Archivo SQL').setInputFiles({ name:'001_test.sql', mimeType:'application/sql', buffer:Buffer.from(source) });
      await page.getByRole('button',{name:'Subir para revisión'}).click();
      await page.getByText('Archivo cargado para revisión.',{exact:false}).waitFor();
      assert.equal(await page.evaluate(()=>approveCount),0);
      assert.equal(await page.locator('.dbm-review pre').textContent(),source);
      assert.equal(await page.locator('.dbm-review img').count(),0);
      await page.getByRole('button',{name:'Autorizar y ejecutar'}).click();
      assert.equal(await page.evaluate(()=>approveCount),0);
      await page.getByRole('checkbox').check();
      if(required)await page.getByLabel('Código de Google Authenticator').fill('123456');
      else assert.equal(await page.getByLabel('Código de Google Authenticator').isVisible(),false);
      await page.getByRole('button',{name:'Autorizar y ejecutar'}).dblclick();
      await page.getByText('Autorizada.',{exact:false}).waitFor();
      assert.equal(await page.evaluate(()=>approveCount),1);
      const approval=await page.evaluate(()=>calls.find(c=>c.path.endsWith('/approve')));
      assert.equal(approval.body.code,required?'123456':'');
      assert.equal(approval.body.sha256,'b'.repeat(64));
      assert.equal(await page.getByLabel('Código de Google Authenticator').inputValue(),'');
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
      await page.evaluate(()=>destroy());
      await page.close();
    }
  } finally {
    await browser.close();
    await new Promise(resolve=>server.close(resolve));
  }
});
