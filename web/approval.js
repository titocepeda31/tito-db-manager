'use strict';
const el = id => document.getElementById(id);
const base = new URL('./', window.location.href);
let token = '', candidate = null, busy = false;
const idPattern = /^[a-f0-9]{32}$/;
const hashPattern = /^[a-f0-9]{64}$/;
const setStatus = message => { el('status').textContent = message; };
function controls() {
  el('approve').disabled = busy || !candidate || candidate.state !== 'pending' ||
    !el('confirm').checked || !/^[0-9]{6}$/.test(el('otp').value);
  el('load').disabled = busy;
}
function clear() {
  token = ''; candidate = null;
  for (const id of ['token','otp','migration']) el(id).value = '';
  el('confirm').checked = false;
  for (const id of ['details','sql','plan']) el(id).textContent = '';
  el('review').hidden = true; controls();
}
async function request(path, body) {
  const options = {method: body === undefined ? 'GET' : 'POST',
    headers: {Authorization: 'Bearer '+token, Accept:'application/json'},
    credentials:'omit', cache:'no-store', redirect:'error', referrerPolicy:'no-referrer'};
  if (body !== undefined) { options.headers['Content-Type']='application/json'; options.body=JSON.stringify(body); }
  const r=await fetch(new URL(path,base),options);
  if(!r.ok) throw new Error('Solicitud rechazada (HTTP '+r.status+').');
  return r.json();
}
function render(row) {
  if (!idPattern.test(row.id) || !hashPattern.test(row.sha256) || !hashPattern.test(row.schema_hash) ||
      typeof row.sql!=='string' || typeof row.filename!=='string') throw new Error('Respuesta inválida.');
  candidate=row; el('details').textContent='';
  for(const [label,value] of [['Archivo',row.filename],['ID',row.id],['SHA-256 SQL',row.sha256],['Huella del esquema',row.schema_hash],['Estado',row.state],['Cargado por',row.uploader]]) {
    const dt=document.createElement('dt'), dd=document.createElement('dd'); dt.textContent=label; dd.textContent=String(value??''); el('details').append(dt,dd);
  }
  el('sql').textContent=row.sql; el('plan').textContent=JSON.stringify(row.plan,null,2);
  el('review').hidden=false; controls();
}
el('load').addEventListener('click',async()=>{
  if(busy)return;
  const id=el('migration').value.trim(), typed=el('token').value.trim();
  if (!idPattern.test(id) || (typed && !/^dbm_[a-f0-9]{64}$/.test(typed)) || (!typed && !token)) {setStatus('Ingresa el token de operador y el ID válido.');return;}
  if(typed) token=typed;
  el('token').value=''; candidate=null; el('review').hidden=true; el('confirm').checked=false; el('otp').value=''; busy=true; controls();
  try {
    let row=await request('migrations/'+id);
    if(row.id!==id) throw new Error('ID inesperado.');
    if(row.state==='pending') row=await request('migrations/'+id+'/review',{});
    if(row.id!==id) throw new Error('ID inesperado.');
    render(row); setStatus(row.state==='pending'?'Revisa la SQL exacta antes de autorizar.':'La migración no está pendiente.');
  } catch(e){setStatus(e.message);token='';}
  finally{busy=false;controls();}
});
el('confirm').addEventListener('change',controls); el('otp').addEventListener('input',controls);
el('approve').addEventListener('click',async()=>{
  if(busy||!candidate||candidate.state!=='pending'||!el('confirm').checked||!/^[0-9]{6}$/.test(el('otp').value))return;
  const row=candidate, code=el('otp').value; el('otp').value=''; busy=true; controls();
  try{
    const result=await request('migrations/'+row.id+'/approve',{sha256:row.sha256,schema_sha256:row.schema_hash,code,confirm:'APPLY'});
    if(result.id!==row.id||result.state!=='queued')throw new Error('Resultado inesperado. Revisa el estado antes de reintentar.');
    candidate=null;el('review').hidden=true; token='';setStatus('Autorizada. El worker verificará el respaldo y ejecutará la migración.');
  }catch(e){candidate=null;el('review').hidden=true;token='';setStatus(e.message+' Revisa nuevamente antes de reintentar.');}
  finally{busy=false;controls();}
});
el('clear').addEventListener('click',()=>{if(!busy){clear();setStatus('Sesión local cerrada.');}});
window.addEventListener('pagehide',()=>{token='';candidate=null;});
const initial=new URLSearchParams(location.hash.slice(1)).get('id');
if(initial&&idPattern.test(initial)){el('migration').value=initial;history.replaceState(null,'',location.pathname);}
controls();
