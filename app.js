// webacl — solid-apps/webacl
//
// A permissions lens for your Solid pod. Point it at any resource or
// container and it answers: who can do what here, and where does that
// access actually come from?
//
//   1. Effective access  — public / you / each agent's Read·Write·Append·Control,
//                           from the WAC-Allow header (cheap, works signed-out).
//   2. The chain         — the inheritance walk from this resource up to the pod
//                           root: every .acl in the path, which one is in force,
//                           and whether access is its own (acl:accessTo) or
//                           inherited (acl:default). Jump to root in one click.
//   3. Edit / override   — reuses the WAC model: add/remove authorizations and
//                           PUT the .acl. Editing an inherited resource creates
//                           an explicit override here.
//
// WAC mechanics (matching solid-apps/explorer, JSS):
//   - .acl companion docs, JSON-LD:  /foo → /foo.acl ;  /foo/ → /foo/.acl
//   - a resource with no own .acl inherits the closest ancestor container's
//     acl:default authorizations, walking up to root.
//   - modes: Read · Write · Append · Control; subjects: acl:agent (WebID),
//     acl:agentClass → foaf:Agent (public) / acl:AuthenticatedAgent (any login).

const ACL_NS  = 'http://www.w3.org/ns/auth/acl#'
const FOAF_NS = 'http://xmlns.com/foaf/0.1/'
const MODES   = ['Read', 'Write', 'Append', 'Control']

const state = {
  target: null,        // url currently inspected
  summary: null,       // WAC-Allow summary { user:Set, public:Set, available }
  chain: [],           // [{ url, aclUrl, exists, auths, via, winner, shadowed, status, isTarget, isContainer }]
  loading: false,
  error: null,
  editor: null         // { open, items:[], inheritedFrom, saving } | null
}

// --- auth + url helpers (shared shape with explorer) ---

function authFetch(url, opts) {
  if (window.xlogin && window.xlogin.id && window.xlogin.authFetch) return window.xlogin.authFetch(url, opts)
  return fetch(url, opts)
}
function meWebId() { return (window.xlogin && window.xlogin.id) || null }
function loggedIn() { return !!meWebId() }

function isContainer(u) {
  try { return new URL(u).pathname.endsWith('/') } catch { return false }
}
function parentOf(u) {
  try {
    const parsed = new URL(u)
    let p = parsed.pathname
    if (p === '/' || p === '') return null
    p = p.endsWith('/') ? p.slice(0, -1) : p
    const i = p.lastIndexOf('/')
    if (i < 0) return parsed.origin + '/'
    return parsed.origin + p.slice(0, i + 1)
  } catch { return null }
}
function aclUrlFor(url) { return url + '.acl' }   // /foo → /foo.acl ; /foo/ → /foo/.acl
function shortName(url) {
  const noSlash = url.replace(/\/$/, '')
  const last = decodeURIComponent(noSlash.split('/').pop() || '')
  return (last || '/') + (url.endsWith('/') ? '/' : '')
}
function defaultUrl() {
  try {
    const loc = window.location
    if (/^(localhost|127\.0\.0\.1|0\.0\.0\.0)(:\d+)?$/.test(loc.host)) return `${loc.protocol}//${loc.host}/public/`
  } catch {}
  return 'http://localhost:4443/public/'
}
function normaliseUrl(url) {
  if (!url) return url
  url = url.trim()
  if (!/^[a-z]+:\/\//i.test(url)) {
    const local = /^(localhost|127\.0\.0\.1|0\.0\.0\.0|192\.168\.|10\.|172\.)/.test(url)
    url = (local ? 'http://' : 'https://') + url
  }
  return url
}
function escapeHtml(s) {
  if (typeof s !== 'string') s = String(s ?? '')
  return s.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]))
}

// --- ACL vocab parsing (ported from explorer so behaviour is identical) ---

function aclProp(node, suffix) {
  for (const k of [`acl:${suffix}`, `${ACL_NS}${suffix}`, suffix]) {
    if (node[k] != null) {
      const arr = Array.isArray(node[k]) ? node[k] : [node[k]]
      return arr.map(x => typeof x === 'string' ? x : (x && x['@id'])).filter(Boolean)
    }
  }
  return []
}
function aclTypes(node) { const t = node['@type']; return t ? (Array.isArray(t) ? t : [t]) : [] }
function isAuthorization(node) {
  return aclTypes(node).some(t => t === 'Authorization' || t === 'acl:Authorization' || t === ACL_NS + 'Authorization')
}
function normaliseMode(uri) {
  let m = String(uri || '')
  if (m.startsWith(ACL_NS)) m = m.slice(ACL_NS.length)
  else if (m.startsWith('acl:')) m = m.slice(4)
  return MODES.includes(m) ? m : null
}
function classifyAgentClass(uri) {
  if (uri === 'foaf:Agent' || uri === FOAF_NS + 'Agent') return 'public'
  if (uri === 'acl:AuthenticatedAgent' || uri === ACL_NS + 'AuthenticatedAgent') return 'authenticated'
  return null
}
function extractAuthorizations(doc) {
  let nodes = Array.isArray(doc) ? doc : (doc['@graph'] ? (Array.isArray(doc['@graph']) ? doc['@graph'] : [doc['@graph']]) : [doc])
  const auths = []
  for (const n of nodes) {
    if (!n || typeof n !== 'object' || !isAuthorization(n)) continue
    auths.push({
      id: n['@id'] || null,
      agents: aclProp(n, 'agent'),
      classes: aclProp(n, 'agentClass').map(classifyAgentClass).filter(Boolean),
      modes: new Set(aclProp(n, 'mode').map(normaliseMode).filter(Boolean)),
      hasDefault: aclProp(n, 'default').length > 0
    })
  }
  return auths
}

// --- WAC-Allow header → effective summary (works signed-out) ---

function parseWacAllow(header) {
  const out = { user: new Set(), public: new Set() }
  if (!header) return out
  for (const part of header.split(',')) {
    const m = part.trim().match(/^(\w+)\s*=\s*"([^"]*)"/)
    if (!m) continue
    const set = m[1] === 'user' ? out.user : m[1] === 'public' ? out.public : null
    if (set) for (const mode of m[2].split(/\s+/).filter(Boolean)) set.add(mode)
  }
  return out
}

// --- network ---

async function headSummary(url) {
  try {
    const r = await authFetch(url, { method: 'HEAD' })
    const wac = r.headers.get('wac-allow')
    return { available: !!wac, status: r.status, ...parseWacAllow(wac) }
  } catch (e) {
    return { available: false, error: e.message, user: new Set(), public: new Set() }
  }
}

// Probe a single .acl: returns { exists, doc?, auths?, status, forbidden }.
async function probeAcl(aclUrl) {
  try {
    const r = await authFetch(aclUrl, { headers: { Accept: 'application/ld+json' } })
    if (r.ok) {
      const doc = await r.json().catch(() => null)
      if (!doc) return { exists: true, status: r.status, auths: [], parseError: true }
      return { exists: true, status: r.status, doc, auths: extractAuthorizations(doc) }
    }
    if (r.status === 404) return { exists: false, status: 404 }
    if (r.status === 401 || r.status === 403) return { exists: null, status: r.status, forbidden: true }
    return { exists: null, status: r.status }
  } catch (e) {
    return { exists: null, error: e.message }
  }
}

// Walk target → root, probing each .acl. The effective ACL is the target's
// own .acl if present (via accessTo), else the nearest ancestor whose .acl
// carries acl:default authorizations. Ancestors with an .acl above the winner
// are marked "shadowed" — they'd apply if the winner didn't exist.
async function buildChain(target) {
  const nodes = []
  let cur = target
  let first = true
  let winnerIdx = -1
  while (cur) {
    const aclUrl = aclUrlFor(cur)
    const probe = await probeAcl(aclUrl)
    const node = {
      url: cur, aclUrl, isTarget: cur === target, isContainer: isContainer(cur),
      via: first ? 'accessTo' : 'default',
      exists: probe.exists, status: probe.status, forbidden: probe.forbidden,
      doc: probe.doc, auths: probe.auths || [], parseError: probe.parseError
    }
    if (winnerIdx < 0 && node.exists) {
      // Own acl always wins for the resource. An ancestor wins only if it has
      // default-bearing authorizations (otherwise its rules don't cascade down).
      const cascades = first || node.auths.some(a => a.hasDefault)
      if (cascades) { node.winner = true; winnerIdx = nodes.length }
      else node.noCascade = true     // has an .acl, but none of it inherits down
    } else if (winnerIdx >= 0 && node.exists) {
      node.shadowed = true
    }
    nodes.push(node)
    first = false
    cur = parentOf(cur)
  }
  return nodes
}

// --- inspect a target ---

async function inspect(url) {
  state.target = url
  state.editor = null
  state.error = null
  state.loading = true
  state.summary = null
  state.chain = []
  render()
  try {
    const [summary, chain] = await Promise.all([headSummary(url), buildChain(url)])
    state.summary = summary
    state.chain = chain
  } catch (e) {
    state.error = e.message
  } finally {
    state.loading = false
    render()
  }
}

function winnerNode() { return state.chain.find(n => n.winner) || null }

// =====================================================================
// Render
// =====================================================================

function render() {
  const app = document.getElementById('app')
  const bar = document.getElementById('url')
  if (bar && state.target && bar.value.trim() !== state.target) bar.value = state.target

  if (!state.target) { app.innerHTML = welcome(); return }
  if (state.loading) { app.innerHTML = `<div class="card muted">Inspecting <code>${escapeHtml(shortName(state.target))}</code>…</div>`; return }

  let html = ''
  html += effectiveSection()
  html += chainSection()
  app.innerHTML = html

  // chain navigation
  app.querySelectorAll('[data-go]').forEach(el => el.addEventListener('click', e => {
    e.preventDefault(); inspect(el.dataset.go)
  }))
  app.querySelectorAll('[data-edit]').forEach(el => el.addEventListener('click', e => {
    e.preventDefault(); openEditor(el.dataset.edit)
  }))
  if (state.editor && state.editor.open) mountEditor()
}

function welcome() {
  return `<div class="card welcome">
    <h2>Inspect access on your pod</h2>
    <p>Enter a resource or container URL above. webacl shows <b>who can do what</b>,
       and the full <b>inheritance chain</b> from that resource up to your pod root —
       which <code>.acl</code> is actually in force, and where it comes from.</p>
    <p class="muted">Effective access is read from the <code>WAC-Allow</code> header and works
       even signed out. Seeing the rule chain (and editing) needs sign-in with
       <b>Control</b> on the resource.</p>
    <button class="go ghost" data-go="${escapeHtml(defaultUrl())}">Start at ${escapeHtml(defaultUrl())}</button>
  </div>`
}

function modeDots(set, available) {
  return MODES.map(m => {
    const on = set && set.has(m.toLowerCase())
    const cls = on ? 'on' : (available ? 'off' : 'unk')
    return `<span class="mode ${cls}" title="${m}${on ? '' : ' — no'}">${m[0]}</span>`
  }).join('')
}

function effectiveSection() {
  const s = state.summary
  const target = state.target
  let rows = ''
  if (s && s.available) {
    const youLabel = loggedIn() ? 'You' : 'You (signed out)'
    rows = `
      <div class="eff-row"><span class="who"><span class="ico">🌐</span> Public — anyone</span>${modeDots(s.public, true)}</div>
      <div class="eff-row"><span class="who"><span class="ico">👤</span> ${escapeHtml(youLabel)}</span>${modeDots(s.user, true)}</div>`
  } else {
    rows = `<div class="eff-row muted">No <code>WAC-Allow</code> header${s && s.status ? ` (HTTP ${s.status})` : ''} — effective access unavailable.</div>`
  }
  const kind = effectiveKind(s)
  return `<div class="card">
    <div class="card-head">
      <div>
        <div class="eyebrow">Effective access</div>
        <h2 class="target">${escapeHtml(shortName(target))} <span class="badge ${kind.cls}">${kind.label}</span></h2>
        <a class="full-url" href="${escapeHtml(target)}" target="_blank" rel="noopener">${escapeHtml(target)}</a>
      </div>
    </div>
    <div class="eff-grid">
      <div class="eff-head"><span class="who"></span><span class="mode">R</span><span class="mode">W</span><span class="mode">A</span><span class="mode">C</span></div>
      ${rows}
    </div>
  </div>`
}

function effectiveKind(s) {
  if (!s || !s.available) return { cls: 'unk', label: 'unknown' }
  if (s.public.has('read')) return { cls: 'public', label: 'Public' }
  if (s.user.has('read')) return { cls: 'shared', label: 'Shared' }
  return { cls: 'private', label: 'Private' }
}

function chainSection() {
  if (state.error) return `<div class="card error">Couldn't inspect: ${escapeHtml(state.error)}</div>`
  const anyForbidden = state.chain.some(n => n.forbidden)
  const winner = winnerNode()

  const items = state.chain.map(n => chainNode(n)).join('')
  let note = ''
  if (anyForbidden && !loggedIn()) {
    note = `<div class="chain-note muted">Some <code>.acl</code> files are private. <b>Sign in</b> with Control access to see the full chain.</div>`
  } else if (!winner && !anyForbidden) {
    note = `<div class="chain-note muted">No <code>.acl</code> found anywhere up to the root — the server's default policy applies.</div>`
  }

  return `<div class="card">
    <div class="eyebrow">Inheritance chain <span class="muted">— resource ↑ to pod root</span></div>
    <ol class="chain">${items}</ol>
    ${note}
  </div>`
}

function chainNode(n) {
  let tag, tagCls, body = ''
  if (n.winner) { tag = n.isTarget ? 'in force · own' : 'in force · inherited'; tagCls = 'winner' }
  else if (n.shadowed) { tag = 'overridden'; tagCls = 'shadow' }
  else if (n.noCascade) { tag = 'own only · no inherit'; tagCls = 'shadow' }
  else if (n.forbidden) { tag = `private (${n.status})`; tagCls = 'forbidden' }
  else if (n.exists === false) { tag = 'no .acl'; tagCls = 'none' }
  else { tag = n.status ? `HTTP ${n.status}` : '—'; tagCls = 'none' }

  if (n.exists && n.auths && n.auths.length) {
    body = `<div class="auths">${n.auths.map(a => authRow(a, n.isContainer)).join('')}</div>`
  } else if (n.exists && n.auths) {
    body = `<div class="auths muted">empty .acl (no authorizations)</div>`
  }

  const canEdit = loggedIn() && (n.exists !== null) // allow editing/creating where not forbidden-unknown
  const editBtn = canEdit ? `<button class="mini" data-edit="${escapeHtml(n.url)}">${n.exists ? 'Edit' : 'Add .acl'}</button>` : ''
  const rootMark = parentOf(n.url) ? '' : '<span class="rootmark" title="pod root">root</span>'

  return `<li class="cnode ${tagCls}${n.isTarget ? ' is-target' : ''}">
    <div class="cnode-head">
      <span class="cn-name">
        ${n.isTarget ? '<span class="here">▸</span>' : ''}
        <a href="#" data-go="${escapeHtml(n.url)}">${escapeHtml(shortName(n.url))}</a>
        ${rootMark}
      </span>
      <span class="cn-tags">
        <span class="ctag ${tagCls}">${tag}</span>
        ${editBtn}
      </span>
    </div>
    ${body}
  </li>`
}

function agentLabel(a) {
  if (a.classes.includes('public')) return { ico: '🌐', text: 'Public (anyone)' }
  if (a.classes.includes('authenticated')) return { ico: '👥', text: 'Authenticated (any login)' }
  if (a.agents.length) {
    const me = a.agents.includes(meWebId())
    const list = a.agents.map(x => shortWebId(x)).join(', ')
    return { ico: me ? '👤' : '🪪', text: list + (me ? ' (you)' : '') }
  }
  return { ico: '∅', text: 'no subject' }
}
function shortWebId(w) {
  try { const u = new URL(w); return u.host + (u.hash ? '' : u.pathname.replace(/\/$/, '')) } catch { return w }
}
function authRow(a, isContainer) {
  const who = agentLabel(a)
  const scope = a.hasDefault ? (isContainer ? 'children' : 'default') : 'this'
  return `<div class="auth">
    <span class="auth-who" title="${escapeHtml(who.text)}"><span class="ico">${who.ico}</span> ${escapeHtml(who.text)}</span>
    <span class="auth-modes">${MODES.map(m => `<span class="mode ${a.modes.has(m) ? 'on' : 'off'}">${m[0]}</span>`).join('')}</span>
    <span class="auth-scope" title="${a.hasDefault ? 'applies to contained resources (acl:default)' : 'applies to this resource (acl:accessTo)'}">${scope}</span>
  </div>`
}

// =====================================================================
// Editor — reuses explorer's card / serialise / save model
// =====================================================================

function openEditor(targetUrl) {
  if (!loggedIn()) { toast('Sign in to edit access.'); return }
  // Find the node we clicked; seed from its own auths, or from the inherited
  // winner if this node has no own .acl (saving then creates an override).
  const node = state.chain.find(n => n.url === targetUrl)
  let seedAuths = [], inheritedFrom = null
  if (node && node.exists && node.auths) {
    seedAuths = node.auths
  } else {
    const w = winnerNode()
    if (w && w.url !== targetUrl) { seedAuths = w.auths; inheritedFrom = w.url }
  }
  state.editor = {
    open: true, target: targetUrl, aclUrl: aclUrlFor(targetUrl), saving: false,
    inheritedFrom,
    items: seedAuths.map(a => {
      let subject
      if (a.classes.includes('public')) subject = { type: 'public', value: '' }
      else if (a.classes.includes('authenticated')) subject = { type: 'authenticated', value: '' }
      else subject = { type: 'agent', value: a.agents[0] || '' }
      return { subject, modes: new Set(a.modes), default: a.hasDefault, extraAgents: a.agents.slice(1), extraClasses: a.classes.slice(1) }
    })
  }
  render()
}
function closeEditor() { state.editor = null; render() }

function mountEditor() {
  if (document.getElementById('acl-editor')) return
  const ed = state.editor
  const isCont = isContainer(ed.target)
  const overlay = document.createElement('div')
  overlay.id = 'acl-editor'
  overlay.className = 'sheet-overlay'
  overlay.innerHTML = `
    <div class="sheet">
      <div class="sheet-head">
        <div>
          <div class="eyebrow">Permissions</div>
          <h3>${escapeHtml(shortName(ed.target))}</h3>
        </div>
        <button class="mini" id="ed-close">✕</button>
      </div>
      ${ed.inheritedFrom ? `<div class="ed-banner">Inherited from <code>${escapeHtml(shortName(ed.inheritedFrom))}</code> — saving creates an explicit override here.</div>` : `<div class="ed-banner muted"><code>${escapeHtml(ed.aclUrl)}</code></div>`}
      <div id="ed-body"></div>
      <div class="sheet-actions">
        <button class="mini" id="ed-add">+ Add authorization</button>
        <span class="spacer"></span>
        <button class="mini" id="ed-cancel">Cancel</button>
        <button class="go" id="ed-save">Save</button>
      </div>
    </div>`
  document.body.appendChild(overlay)
  overlay.addEventListener('click', e => { if (e.target === overlay) closeEditor() })
  document.getElementById('ed-close').onclick = closeEditor
  document.getElementById('ed-cancel').onclick = closeEditor
  document.getElementById('ed-add').onclick = () => { ed.items.push({ subject: { type: 'agent', value: '' }, modes: new Set(['Read']), default: false, extraAgents: [], extraClasses: [] }); renderCards() }
  document.getElementById('ed-save').onclick = saveAcl
  renderCards()
}

function renderCards() {
  const body = document.getElementById('ed-body')
  if (!body) return
  const ed = state.editor
  const isCont = isContainer(ed.target)
  body.innerHTML = ''
  if (!ed.items.length) { body.innerHTML = `<div class="muted ed-empty">No authorizations. Add one to grant access.</div>`; return }
  ed.items.forEach((item, idx) => body.appendChild(renderCard(item, idx, isCont)))
}

function renderCard(item, idx, isCont) {
  const card = document.createElement('div')
  card.className = 'ed-card'
  const showAgent = item.subject.type === 'agent'
  card.innerHTML = `
    <div class="ed-row">
      <select class="ed-type">
        <option value="agent">Specific WebID</option>
        <option value="public">Public (anyone)</option>
        <option value="authenticated">Authenticated (any login)</option>
      </select>
      <input class="ed-webid" type="text" placeholder="https://example.com/profile/card#me" style="${showAgent ? '' : 'display:none'}">
      <button class="mini danger ed-del" title="Remove">✕</button>
    </div>
    <div class="ed-row ed-modes"></div>
    ${isCont ? `<label class="ed-default"><input type="checkbox" class="ed-def"> applies to contained resources (<code>acl:default</code>)</label>` : ''}`
  const sel = card.querySelector('.ed-type'); sel.value = item.subject.type
  const inp = card.querySelector('.ed-webid'); inp.value = item.subject.value || ''
  sel.onchange = () => { item.subject.type = sel.value; inp.style.display = sel.value === 'agent' ? '' : 'none'; if (sel.value !== 'agent') item.subject.value = '' }
  inp.oninput = () => { item.subject.value = inp.value.trim() }
  const modes = card.querySelector('.ed-modes')
  for (const m of MODES) {
    const lab = document.createElement('label')
    lab.className = 'ed-mode' + (item.modes.has(m) ? ' on' : '')
    const cb = document.createElement('input'); cb.type = 'checkbox'; cb.checked = item.modes.has(m)
    cb.onchange = () => { cb.checked ? item.modes.add(m) : item.modes.delete(m); lab.classList.toggle('on', cb.checked) }
    lab.append(cb, document.createTextNode(' ' + m))
    modes.appendChild(lab)
  }
  if (isCont) { const def = card.querySelector('.ed-def'); def.checked = item.default; def.onchange = () => item.default = def.checked }
  card.querySelector('.ed-del').onclick = () => { state.editor.items.splice(idx, 1); renderCards() }
  return card
}

function serialiseAcl() {
  const ed = state.editor
  const target = ed.target
  const isCont = isContainer(target)
  const graph = ed.items.map((item, i) => {
    const node = { '@id': `#auth${i}`, '@type': 'acl:Authorization', 'acl:accessTo': { '@id': target } }
    if (item.subject.type === 'public') {
      node['acl:agentClass'] = [{ '@id': FOAF_NS + 'Agent' }]
    } else if (item.subject.type === 'authenticated') {
      node['acl:agentClass'] = [{ '@id': ACL_NS + 'AuthenticatedAgent' }]
    } else {
      const agents = [item.subject.value, ...item.extraAgents].filter(Boolean)
      if (agents.length) node['acl:agent'] = agents.map(a => ({ '@id': a }))
    }
    node['acl:mode'] = [...item.modes].map(m => ({ '@id': ACL_NS + m }))
    if (item.default && isCont) node['acl:default'] = { '@id': target }
    return node
  })
  return { '@context': { acl: ACL_NS, foaf: FOAF_NS }, '@graph': graph }
}

function validateAcl() {
  const items = state.editor.items
  for (let i = 0; i < items.length; i++) {
    const it = items[i]
    if (it.modes.size === 0) return `Card ${i + 1}: choose at least one mode.`
    if (it.subject.type === 'agent' && !it.subject.value) return `Card ${i + 1}: enter a WebID.`
    if (it.subject.type === 'agent' && !/^https?:\/\//.test(it.subject.value)) return `Card ${i + 1}: WebID must start with http(s)://`
  }
  if (!items.some(it => it.modes.has('Control'))) {
    if (!confirm('No authorization has Control. You will not be able to edit this ACL again. Continue?')) return 'cancelled'
  }
  return null
}

async function saveAcl() {
  const ed = state.editor
  if (ed.saving) return
  const err = validateAcl()
  if (err) { if (err !== 'cancelled') toast(err); return }
  ed.saving = true
  const btn = document.getElementById('ed-save'); btn.disabled = true; btn.textContent = 'Saving…'
  try {
    const r = await authFetch(ed.aclUrl, { method: 'PUT', headers: { 'Content-Type': 'application/ld+json' }, body: JSON.stringify(serialiseAcl(), null, 2) })
    if (!r.ok) throw new Error(`PUT ${ed.aclUrl} → ${r.status}`)
    const target = state.target
    closeEditor()
    toast('Saved permissions')
    inspect(target)
  } catch (e) {
    btn.disabled = false; btn.textContent = 'Save'; ed.saving = false
    toast(`Couldn't save: ${e.message}`)
  }
}

// --- toast ---
let toastTimer = null
function toast(msg, ms = 3200) {
  const el = document.getElementById('toast')
  el.textContent = msg; el.hidden = false
  clearTimeout(toastTimer)
  toastTimer = setTimeout(() => { el.hidden = true }, ms)
}

// --- events / init ---

document.getElementById('bar').addEventListener('submit', e => {
  e.preventDefault()
  const v = normaliseUrl(document.getElementById('url').value)
  if (v) inspect(v)
})

document.addEventListener('xlogin', () => { if (state.target) inspect(state.target); else render() })
document.addEventListener('xlogout', () => { if (state.target) inspect(state.target); else render() })

;(function init() {
  // intent: another app (e.g. explorer) handed us a url to inspect
  const i = window.intent && window.intent.receive && window.intent.receive()
  if (i && i.value) { inspect(normaliseUrl(i.value)); return }
  render()
})()
