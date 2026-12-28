/* No external requests, local/session storage, URL tokens or console logging. */
(() => {
  'use strict';
  const $=id=>document.getElementById(id),base=location.pathname.replace(/\/$/,''),started=performance.now();
  const serverTime=Number(document.querySelector('meta[name="dbm-server-time"]').content);
  let grantToken='',csrf='',deadline=0,enrollmentDeadline=0,busy=false;
  const hex=bytes=>Array.from(bytes,x=>x.toString(16).padStart(2,'0')).join('');
  const random=n=>hex(crypto.getRandomValues(new Uint8Array(n)));
  const now=()=>serverTime+Math.floor((performance.now()-started)/1000);
  const message=text=>{$('message').textContent=text;};
  function clearSecret(){ $('manual-secret').value='';$('code').value='';$('qr').replaceChildren();$('enrollment').hidden=true;enrollmentDeadline=0; }
  function close(){clearSecret();csrf='';grantToken='';$('technical-token').value='';$('grant-json').value='';$('grant-panel').hidden=true;$('session').hidden=true;$('authorization').hidden=true;deadline=0;}
  const errors={invalid_factor:'Código incorrecto o vencido. Ingresa el código actual del teléfono.',setup_rate_limited:'Demasiados intentos. Espera 5 minutos; si vence la sesión, autoriza una nueva.',setup_csrf_or_replay:'La solicitud ya se usó o perdió sincronía. No la repitas: cancela y autoriza una sesión nueva.',setup_grant_already_used:'Esta autorización ya se utilizó. Prepara una nueva y reemplaza el archivo privado.',worker_or_setup_busy:'Hay un worker o una configuración en curso. Detén el worker antes de continuar.',private_setup_grant_required:'Guarda primero el JSON en el archivo privado con permisos 0600.',technical_access_required:'El token técnico no es válido, está revocado o venció.',invalid_or_expired_setup_grant:'La autorización privada no es válida o venció. Genera una nueva.',enrollment_expired_reauthorize:'El enrolamiento venció. Cancela y autoriza una sesión nueva.',enrollment_already_started_reauthorize:'El QR se entrega una sola vez. Si lo perdiste, cancela y autoriza una sesión nueva.'};
  async function call(action,body={}){
    const response=await fetch(`${base}/${action}`,{method:'POST',mode:'same-origin',credentials:'same-origin',redirect:'error',cache:'no-store',headers:{'Content-Type':'application/json','Authorization':`Bearer ${$('technical-token').value.trim()}`,...(csrf?{'X-Setup-CSRF':csrf}:{})},body:JSON.stringify(body)});
    const data=await response.json();if(data.csrf)csrf=data.csrf;if(data.expires_at)deadline=data.expires_at;
    if(!response.ok)throw new Error(errors[data.error]||'No se pudo completar la operación. Revisa la configuración privada; no compartas secretos.');
    return data;
  }
  function bind(id,fn){$(id).addEventListener('click',async()=>{if(busy)return;busy=true;$(id).disabled=true;try{await fn();}catch(e){message(e.message==='Failed to fetch'?'Fallo de conexión. No repitas una operación a ciegas; autoriza una sesión nueva.':e.message);}finally{busy=false;if(id!=='finish'||!$('session').hidden)$(id).disabled=false;}});}
  bind('generate',async()=>{
    const actor=$('actor').value.trim();if(!/^tech:[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(actor))throw new Error('Escribe una identidad técnica válida.');
    grantToken=random(32);const digest=hex(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(grantToken))));
    const issued=now();$('grant-json').value=JSON.stringify({id:random(16),actor,operation:$('operation').value,token_sha256:digest,issued_at:issued,expires_at:issued+900},null,2);
    $('grant-panel').hidden=false;message('Autoriza este JSON mediante el Administrador de archivos privado. No necesitas crear un Cron.');
  });
  async function diagnose(){const data=await call('status');$('diagnostics').replaceChildren();for(const [key,value]of Object.entries(data.diagnostics||{})){const li=document.createElement('li');li.textContent=`${key}: ${typeof value==='object'?JSON.stringify(value):value}`;$('diagnostics').append(li);}if(data.factor_enabled&&data.operation==='enroll'){$('begin').disabled=true;$('finish').disabled=false;message('Ya existe un factor confirmado: se conserva. Puedes terminar.');}}
  bind('redeem',async()=>{if(!grantToken)throw new Error('Primero prepara y guarda una autorización.');await call('redeem',{token:grantToken});grantToken='';$('grant-json').value='';$('authorization').hidden=true;$('session').hidden=false;message('Sesión técnica autorizada.');await diagnose();});
  bind('diagnose',diagnose);
  bind('begin',async()=>{
    const data=await call('begin');if(data.state==='factor_already_enabled'){$('finish').disabled=false;message('El factor confirmado se conserva.');return;}
    clearSecret();const qr=qrcode(0,'M');qr.addData(data.uri);qr.make();$('qr').innerHTML=qr.createSvgTag({cellSize:4,margin:16,scalable:true});$('manual-secret').value=data.manual_secret;enrollmentDeadline=data.enrollment_expires_at;$('enrollment').hidden=false;$('finish').disabled=true;message('Añade la cuenta y confirma su código ahora.');
  });
  bind('confirm',async()=>{const code=$('code').value.trim();$('code').value='';if(!/^[0-9]{6}$/.test(code))throw new Error('Ingresa exactamente 6 dígitos.');const data=await call('confirm',{code});if(data.state==='factor_enabled'){clearSecret();$('finish').disabled=false;$('begin').disabled=true;message('Google Authenticator confirmado. Termina para cerrar el acceso.');}});
  bind('finish',async()=>{await call('finish');close();message('Configuración finalizada. Acceso temporal cerrado. El gestor sigue deshabilitado.');});
  bind('cancel',async()=>{await call('cancel');close();message('Sesión cancelada y acceso temporal cerrado.');});
  setInterval(()=>{if(enrollmentDeadline&&now()>=enrollmentDeadline){clearSecret();message('El enrolamiento venció. Cancela y autoriza uno nuevo.');}if(deadline){$('expiration').textContent=`Sesión temporal: ${Math.max(0,deadline-now())} segundos restantes.`;if(now()>=deadline){close();message('La sesión venció y se borró la clave de esta página.');}}},1000);
})();
