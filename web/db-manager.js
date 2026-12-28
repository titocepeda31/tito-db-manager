/** Embeddable panel. Supply the host's authenticated API client; no new login or token storage. */
export function mountDbManager(root, { request, prefix = '/ops/db' }) {
  let selected = null;
  let busy = false;
  let timer = null;
  let destroyed = false;
  const node = (tag, text = null, attributes = {}) => {
    const element = document.createElement(tag);
    if (text !== null) element.textContent = text;
    Object.assign(element, attributes);
    return element;
  };
  const call = (path, options) => request(prefix + path, options);
  const panel = node('section', null, { className: 'dbm' });
  const heading = node('header');
  heading.append(node('small', 'ADMINISTRACIÓN DEL SISTEMA'), node('h1', 'Base de datos'),
    node('p', 'Revisa la estructura y aplica migraciones autorizadas. Subir un archivo todavía no modifica la base de datos.'));
  const message = node('p', '', { className: 'dbm-message', role: 'status' });
  const status = node('p', 'Comprobando conexión…');
  const policyStatus=node('p','');
  const refresh = node('button', 'Actualizar', { type: 'button' });
  const columns = node('div', null, { className: 'dbm-columns' });
  const schema = node('section');
  const tableList = node('div', null, { className: 'dbm-tables' });
  const tableDetail = node('pre', 'Selecciona una tabla para ver columnas, índices y relaciones.');
  const more = node('button', 'Ver más tablas', { type: 'button', hidden: true });
  schema.append(node('h2', 'Estructura'), tableList, more, tableDetail);
  const migrations = node('section');
  const file = node('input', null, { type: 'file', accept: '.sql', ariaLabel: 'Archivo SQL' });
  const upload = node('button', 'Subir para revisión', { type: 'button' });
  const list = node('div', null, { className: 'dbm-migrations' });
  migrations.append(node('h2', 'Migraciones'), node('p', 'Archivo .sql UTF-8, máximo 256 KB. Solo personal autorizado del sistema.'), file, upload, list);
  const review = node('section', null, { className: 'dbm-review', hidden: true });
  const title = node('h2');
  const metadata = node('p');
  const source = node('pre');
  const renew = node('button', 'Revisar contra la estructura actual', { type: 'button' });
  const warning = node('p', 'Esta acción puede cambiar o eliminar datos. Revisa el SQL completo. La ejecución exige respaldo y mantenimiento; si falla, puede haber cambios parciales.', { className: 'dbm-warning' });
  const form = node('form');
  const confirmLabel = node('label', 'Confirmo que revisé este archivo y autorizo sus cambios.');
  const confirm = node('input', null, { type: 'checkbox', required: true });
  confirmLabel.prepend(confirm);
  const codeLabel = node('label', 'Código de Google Authenticator');
  const code = node('input', null, { type: 'text', inputMode: 'numeric', pattern: '[0-9]{6}', maxLength: 6, required: true, autocomplete: 'one-time-code' });
  codeLabel.append(code);
  const approve = node('button', 'Autorizar y ejecutar', { type: 'submit' });
  form.append(confirmLabel, codeLabel, approve);
  review.append(title, metadata, source, renew, warning, form);
  columns.append(schema, migrations);
  panel.append(heading, status, policyStatus, refresh, message, columns, review);
  root.replaceChildren(panel);

  const errors = {
    invalid_or_reused_factor: 'Código incorrecto, usado o bloqueado por intentos. Espera al siguiente código; después de cinco errores, espera cinco minutos.',
    schema_changed_upload_review_again: 'Cambió la estructura. Revísala de nuevo antes de autorizar.',
    unfinished_migration_requires_review: 'Hay una migración en curso o con fallos que requiere revisión.',
    system_owner_required: 'Este módulo requiere autorización del responsable del sistema.',
    migration_already_uploaded: 'Ese archivo o contenido ya está registrado.',
    dynamic_or_executable_sql_not_supported: 'Este archivo utiliza SQL dinámico o comentarios ejecutables. Debe adaptarse y revisarse antes de cargarlo.',
  };
  async function action(work) {
    if (busy || destroyed) return;
    busy = true;
    message.textContent = '';
    for (const button of panel.querySelectorAll('button')) button.disabled = true;
    try { await work(); }
    catch (error) {
      const reason = error?.error || error?.reason || error?.message;
      message.textContent = errors[reason] || 'No se pudo completar la operación. Revisa la conexión y los permisos; no reintentes una migración fallida sin revisar su estado.';
    } finally {
      code.value = '';
      busy = false;
      if (!destroyed) for (const button of panel.querySelectorAll('button')) button.disabled = false;
    }
  }
  function show(row) {
    selected = row;
    review.hidden = false;
    title.textContent = row.filename;
    metadata.textContent = `Estado: ${row.state} · Sentencias: ${row.statements} · SHA-256: ${row.sha256} · Completadas: ${row.last_step}`;
    source.textContent = row.sql;
    form.hidden = row.state !== 'pending';
    renew.hidden = row.state !== 'pending';
    confirm.checked = false;
    code.value = '';
  }
  async function loadMigrations() {
    const result = await call('/migrations');
    list.replaceChildren();
    for (const item of result.migrations) {
      const button = node('button', `${item.filename} — ${item.state}`, { type: 'button' });
      button.onclick = () => action(async () => show(await call(`/migrations/${item.id}`)));
      list.append(button);
    }
    if (!result.migrations.length) list.append(node('p', 'Todavía no hay migraciones cargadas.'));
  }
  let after = '';
  async function loadTables(reset = true) {
    if (reset) { after = ''; tableList.replaceChildren(); }
    const result = await call('/tables' + (after ? '?after=' + encodeURIComponent(after) : ''));
    for (const table of result.tables) {
      const button = node('button', table.name, { type: 'button' });
      button.onclick = () => action(async () => {
        const detail = await call('/tables/' + encodeURIComponent(table.name));
        tableDetail.textContent = JSON.stringify(detail, null, 2);
      });
      tableList.append(button);
    }
    after = result.next_after || '';
    more.hidden = !after;
  }
  async function reload() {
    const result = await call('/database');
    const required=result.approval?.require_totp!==false;
    codeLabel.hidden=!required;code.required=required;code.disabled=!required;code.value='';
    policyStatus.textContent=required?'Autorización del archivo con Google Authenticator.':'Entorno aislado: autorización autenticada del archivo sin TOTP.';
    status.textContent = result.available ? 'Base de datos accesible · Solo estructura en las consultas' : 'Base de datos no disponible';
    await loadTables();
    await loadMigrations();
    if (selected) show(await call(`/migrations/${selected.id}`));
  }
  refresh.onclick = () => action(reload);
  more.onclick = () => action(() => loadTables(false));
  upload.onclick = () => action(async () => {
    const chosen = file.files?.[0];
    if (!chosen || !/\.sql$/i.test(chosen.name) || chosen.size > 262144) {
      message.textContent = 'Selecciona un archivo .sql UTF-8 de hasta 256 KB.'; return;
    }
    show(await call('/migrations', { method: 'POST', body: { filename: chosen.name, sql: await chosen.text() } }));
    await loadMigrations();
    message.textContent = 'Archivo cargado para revisión. Todavía no se ha ejecutado.';
    file.value = '';
  });
  renew.onclick = () => action(async () => show(await call(`/migrations/${selected.id}/review`, { method: 'POST', body: {} })));
  form.onsubmit = event => {
    event.preventDefault();
    if (!form.reportValidity()) return;
    action(async () => {
      await call(`/migrations/${selected.id}/approve`, { method: 'POST', body: {
        sha256: selected.sha256, schema_sha256: selected.schema_hash, code: code.value, confirm: 'APPLY',
      } });
      show(await call(`/migrations/${selected.id}`));
      await loadMigrations();
      message.textContent = 'Autorizada. Esperando al ejecutor privado; puedes volver a consultar el estado.';
      if (timer) clearInterval(timer);
      timer = setInterval(() => {
        if (busy || destroyed) return;
        action(async () => {
          const row = await call(`/migrations/${selected.id}`);
          show(row);
          if (!['queued', 'running'].includes(row.state)) {
            clearInterval(timer); timer = null;
            message.textContent = row.state === 'succeeded' ? 'Migración completada.' : 'La migración requiere revisión. No se reintentará automáticamente.';
            await loadMigrations();
          }
        });
      }, 3000);
    });
  };
  action(reload);
  return () => { destroyed = true; if (timer) clearInterval(timer); root.replaceChildren(); };
}
