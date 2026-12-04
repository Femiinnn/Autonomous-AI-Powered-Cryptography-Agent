/* ═══════════════════════════════════════════════════════════════════════════
   CryptoAgent Workstation Controller
   Connects Cytoscape Investigation Graph, Cryptanalysis Engines, Penetration
   Testing Modules, Execution Telemetry, and Investigation Details Panel.
   ═══════════════════════════════════════════════════════════════════════════ */

(function () {
  'use strict';

  const csrfToken = () => document.querySelector('meta[name="csrf-token"]')?.getAttribute('content') || '';
  const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const nowTime = () => new Date().toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
  const fmtBytes = (b) => (b < 1024 ? `${b} B` : b < 1048576 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1048576).toFixed(1)} MB`);

  const state = {
    activeView: 'dashboard',
    uploadedFiles: [],
    findings: [],
    reconRows: [],
    networkRows: [],
    historyRows: [],
    lastResult: null,
    lastCode: '',
    lastReport: '',
    lastParams: {},
    telemetryTimer: null,
    confirmCallback: null,
  };

  /* ── Shared API Helper ──────────────────────────────────────────────────── */
  async function apiJson(url, options = {}) {
    const headers = Object.assign({ 'X-CSRF-Token': csrfToken() }, options.headers || {});
    if (options.body && typeof options.body === 'object' && !(options.body instanceof FormData)) {
      headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(options.body);
    }
    const resp = await fetch(url, Object.assign({}, options, { headers }));
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || data.error) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  /* ── Terminal Log Writer ────────────────────────────────────────────────── */
  function appendLog(message, level = 'info', customTs = null) {
    const ts = customTs || nowTime();
    ['terminal', 'dash-terminal-preview'].forEach((boxId) => {
      const box = document.getElementById(boxId);
      if (!box) return;
      const line = document.createElement('div');
      line.className = 'term-line';
      line.innerHTML = `<span class="term-ts">[${esc(ts)}]</span><span class="term-msg ${esc(level)}">${esc(message)}</span>`;
      box.appendChild(line);
      while (box.children.length > 250) box.removeChild(box.firstChild);
      box.scrollTop = box.scrollHeight;
    });
  }

  function classifyLogLevel(msg) {
    const m = String(msg || '').toLowerCase();
    if (m.includes('error') || m.includes('failed') || m.includes('blocked')) return 'err';
    if (m.includes('warn') || m.includes('timeout')) return 'warn';
    if (m.includes('verified') || m.includes('decoded') || m.includes('completed') || m.includes('flag')) return 'ok';
    if (m.includes('step') || m.includes('classif') || m.includes('extract') || m.includes('execut')) return 'step';
    return 'info';
  }

  /* ── Right-Side Investigation Results Panel (#9) ────────────────────────── */
  function inspectItem(item) {
    if (!item) return;
    const shell = document.getElementById('app-shell');
    if (shell && shell.classList.contains('inspector-collapsed')) {
      shell.classList.remove('inspector-collapsed');
    }

    const sev = String(item.severity || 'INFO').toUpperCase();
    const sevEl = document.getElementById('insp-severity');
    if (sevEl) {
      sevEl.className = `badge sev-${['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].includes(sev) ? sev : 'INFO'}`;
      sevEl.textContent = sev;
    }

    const st = String(item.status || 'completed').toLowerCase();
    const stEl = document.getElementById('insp-status');
    if (stEl) {
      const cls = st.includes('fail') || st.includes('err') ? 'st-failed' : st.includes('run') ? 'st-running' : st.includes('pend') ? 'st-pending' : 'st-completed';
      stEl.className = `badge ${cls}`;
      stEl.textContent = item.status || 'Completed';
    }

    document.getElementById('insp-timestamp').textContent = item.timestamp || nowTime();
    document.getElementById('insp-name').textContent = item.name || item.title || 'Investigation Node';
    document.getElementById('insp-category').textContent = item.category || 'Security Analysis';
    document.getElementById('insp-subtitle').textContent = item.source || 'Contextual Inspector';
    document.getElementById('insp-description').textContent = item.description || 'No description provided.';
    document.getElementById('insp-evidence').textContent = typeof item.evidence === 'object'
      ? JSON.stringify(item.evidence, null, 2)
      : (item.evidence || 'No structured evidence captured.');
    document.getElementById('insp-exec-details').textContent = item.executionDetails || 'Executed via CryptoAgent backend module.';
    document.getElementById('insp-related').textContent = item.related || 'No additional cross-linked findings.';
    document.getElementById('insp-remediation').textContent = item.remediation || 'Review cryptographic parameters and enforce verified key management practices.';
  }

  /* ── Workspace Navigation & Shell Controls ──────────────────────────────── */
  function switchView(viewName) {
    state.activeView = viewName;
    document.querySelectorAll('#sidebar-nav .nav-item').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewName);
    });
    document.querySelectorAll('.workspace-view').forEach((sec) => {
      sec.classList.toggle('active', sec.id === `view-${viewName}`);
    });
    if (viewName === 'dashboard' && GraphCtrl.cy) {
      setTimeout(() => { GraphCtrl.cy.resize(); GraphCtrl.cy.fit(undefined, 28); }, 60);
    }
    if (viewName === 'monitoring') {
      fetchTelemetry();
    }
  }

  document.querySelectorAll('#sidebar-nav .nav-item').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });
  document.getElementById('btn-open-crypto-ws')?.addEventListener('click', () => switchView('crypto'));
  document.getElementById('btn-open-pentest-ws')?.addEventListener('click', () => switchView('pentest'));
  document.getElementById('btn-jump-monitoring')?.addEventListener('click', () => switchView('monitoring'));

  document.getElementById('btn-toggle-sidebar')?.addEventListener('click', () => {
    document.getElementById('app-shell')?.classList.toggle('sidebar-collapsed');
    if (GraphCtrl.cy) setTimeout(() => GraphCtrl.cy.resize(), 180);
  });
  const toggleInspector = () => {
    document.getElementById('app-shell')?.classList.toggle('inspector-collapsed');
    if (GraphCtrl.cy) setTimeout(() => GraphCtrl.cy.resize(), 180);
  };
  document.getElementById('btn-toggle-inspector')?.addEventListener('click', toggleInspector);
  document.getElementById('btn-close-inspector')?.addEventListener('click', () => {
    document.getElementById('app-shell')?.classList.add('inspector-collapsed');
  });

  /* ── Confirmation Dialog (#10) ──────────────────────────────────────────── */
  function askConfirm(title, message, onProceed) {
    document.getElementById('confirm-title').textContent = title;
    document.getElementById('confirm-message').textContent = message;
    state.confirmCallback = onProceed;
    document.getElementById('confirm-modal')?.classList.remove('hidden');
  }
  document.getElementById('confirm-cancel')?.addEventListener('click', () => {
    state.confirmCallback = null;
    document.getElementById('confirm-modal')?.classList.add('hidden');
  });
  document.getElementById('confirm-proceed')?.addEventListener('click', () => {
    const cb = state.confirmCallback;
    state.confirmCallback = null;
    document.getElementById('confirm-modal')?.classList.add('hidden');
    if (typeof cb === 'function') cb();
  });

  /* ── Keyboard Shortcuts ─────────────────────────────────────────────────── */
  document.addEventListener('keydown', (e) => {
    if (e.key === '/' && document.activeElement.tagName !== 'INPUT' && document.activeElement.tagName !== 'TEXTAREA') {
      e.preventDefault();
      document.getElementById('global-search')?.focus();
    } else if (e.key === 'Escape') {
      document.getElementById('confirm-modal')?.classList.add('hidden');
      if (window.innerWidth <= 1260) {
        document.getElementById('app-shell')?.classList.add('inspector-collapsed');
      }
    } else if (e.altKey && ['1', '2', '3', '4', '5'].includes(e.key)) {
      e.preventDefault();
      switchView(['dashboard', 'crypto', 'pentest', 'monitoring', 'reports'][Number(e.key) - 1]);
    } else if ((e.ctrlKey || e.metaKey) && e.key === 'Enter' && state.activeView === 'crypto') {
      e.preventDefault();
      document.getElementById('btn-submit')?.click();
    }
  });

  /* ── Cytoscape.js Interactive Investigation Graph (#4) ──────────────────── */
  const GraphCtrl = {
    cy: null,
    collapsedParents: new Set(),
    dashOffset: 0,
    baseNodes: [
      { data: { id: 'root', label: 'Investigation Target', kind: 'stage', status: 'pending', category: 'Target Scope', ts: '--:--:--', description: 'Entry challenge text, uploaded files, or target URL.' } },
      { data: { id: 'stage_params', label: 'Parameter Extraction', kind: 'stage', status: 'pending', category: 'Pre-Analysis', ts: '--:--:--', description: 'Extracts N, e, c, ECC points, IVs, hashes, and statistical entropy.' } },
      { data: { id: 'stage_crypto', label: 'Cryptographic Analysis', kind: 'stage', status: 'pending', category: 'LangGraph Classify', ts: '--:--:--', description: 'Classifies primitive and ranks viable cryptanalytic vectors.' } },
      { data: { id: 'stage_pentest', label: 'Web & Network Audit', kind: 'stage', status: 'pending', category: 'Security Assessment', ts: '--:--:--', description: 'Scope-gated TLS, header, JWT, OAuth/SAML, and socket checks.' } },
      { data: { id: 'stage_exec', label: 'Exploit & Sandbox', kind: 'stage', status: 'pending', category: 'Execution', ts: '--:--:--', description: 'Generates and runs Python/Sage solver scripts inside isolated sandbox.' } },
      { data: { id: 'stage_findings', label: 'Verified Results', kind: 'stage', status: 'pending', category: 'Verification', ts: '--:--:--', description: 'Validated plaintext, flags, CWEs, and exportable reports.' } },
    ],
    baseEdges: [
      { data: { id: 'e_r_p', source: 'root', target: 'stage_params', active: 'false' } },
      { data: { id: 'e_p_c', source: 'stage_params', target: 'stage_crypto', active: 'false' } },
      { data: { id: 'e_r_pt', source: 'root', target: 'stage_pentest', active: 'false' } },
      { data: { id: 'e_c_e', source: 'stage_crypto', target: 'stage_exec', active: 'false' } },
      { data: { id: 'e_e_f', source: 'stage_exec', target: 'stage_findings', active: 'false' } },
      { data: { id: 'e_pt_f', source: 'stage_pentest', target: 'stage_findings', active: 'false' } },
    ],

    init() {
      const container = document.getElementById('investigation-cy');
      if (!container) return;
      if (typeof cytoscape === 'undefined') {
        container.innerHTML = '<div style="padding:24px;color:var(--text-muted);font-size:12px;">Cytoscape.js library unavailable offline. Structural telemetry remains active in tables below.</div>';
        return;
      }

      this.cy = cytoscape({
        container,
        elements: [...this.baseNodes, ...this.baseEdges],
        style: [
          {
            selector: 'node',
            style: {
              'background-color': '#101d28',
              'border-color': '#273b4f',
              'border-width': 1.5,
              'label': 'data(label)',
              'color': '#e2e8f0',
              'font-family': 'Inter, sans-serif',
              'font-size': 11,
              'text-valign': 'center',
              'text-halign': 'center',
              'text-wrap': 'wrap',
              'text-max-width': 130,
              'width': 142,
              'height': 42,
              'shape': 'round-rectangle',
              'padding': '6px',
            },
          },
          {
            selector: 'node[kind="child"]',
            style: { 'width': 132, 'height': 34, 'font-size': 10, 'background-color': '#0b141d' },
          },
          { selector: 'node[status="running"]', style: { 'border-color': '#22b8cf', 'border-width': 2.5, 'background-color': '#102631' } },
          { selector: 'node[status="completed"]', style: { 'border-color': '#10b981', 'background-color': '#0d221c' } },
          { selector: 'node[status="warning"]', style: { 'border-color': '#f59e0b', 'background-color': '#21190c' } },
          { selector: 'node[status="failed"]', style: { 'border-color': '#ef4444', 'background-color': '#241015' } },
          { selector: 'node:selected', style: { 'border-color': '#38bdf8', 'border-width': 3 } },
          {
            selector: 'edge',
            style: {
              'width': 1.6,
              'line-color': '#2b4257',
              'target-arrow-color': '#2b4257',
              'target-arrow-shape': 'triangle',
              'curve-style': 'bezier',
              'arrow-scale': 0.85,
            },
          },
          {
            selector: 'edge[active="true"]',
            style: {
              'width': 2.2,
              'line-color': '#22b8cf',
              'target-arrow-color': '#22b8cf',
              'line-style': 'dashed',
              'line-dash-pattern': [6, 4],
            },
          },
          {
            selector: 'edge[active="done"]',
            style: { 'line-color': '#10b981', 'target-arrow-color': '#10b981' },
          },
        ],
        layout: { name: 'breadthfirst', directed: true, padding: 24, spacingFactor: 1.15 },
      });

      this.cy.on('tap', 'node', (evt) => {
        const d = evt.target.data();
        inspectItem({
          name: d.label,
          category: d.category || 'Investigation Node',
          status: d.status || 'pending',
          severity: d.severity || (d.status === 'failed' ? 'HIGH' : d.status === 'warning' ? 'MEDIUM' : 'INFO'),
          timestamp: d.ts || nowTime(),
          description: d.description || 'Interactive node in investigation graph.',
          evidence: d.evidence || `Node ID: ${d.id}\nStage Kind: ${d.kind || 'stage'}`,
          executionDetails: d.executionDetails || `Graph node status: ${d.status || 'pending'} at ${d.ts || '--:--:--'}`,
          related: d.related || '',
          remediation: d.remediation || 'Continue pipeline execution or inspect child findings.',
          source: 'Investigation Graph',
        });
      });

      this.cy.on('dbltap', 'node', (evt) => {
        this.toggleParent(evt.target.id());
      });

      this.updateCounts();
      this.animateEdges();
    },

    animateEdges() {
      if (this.cy) {
        this.dashOffset = (this.dashOffset - 1) % 20;
        this.cy.edges('[active="true"]').style('line-dash-offset', this.dashOffset);
      }
      requestAnimationFrame(() => this.animateEdges());
    },

    updateCounts() {
      if (!this.cy) return;
      const meta = document.getElementById('graph-node-count');
      if (meta) meta.textContent = `${this.cy.nodes().length} nodes · ${this.cy.edges().length} edges`;
      const tsEl = document.getElementById('graph-last-update');
      if (tsEl) tsEl.textContent = `Updated: ${nowTime()}`;
    },

    setNodeStatus(nodeId, status, extra = {}) {
      if (!this.cy) return;
      const node = this.cy.getElementById(nodeId);
      if (node.length) {
        node.data('status', status);
        node.data('ts', nowTime());
        Object.entries(extra).forEach(([k, v]) => node.data(k, v));
        this.cy.edges().forEach((edge) => {
          if (edge.target().id() === nodeId || edge.source().id() === nodeId) {
            if (status === 'running') edge.data('active', 'true');
            else if (status === 'completed') edge.data('active', 'done');
          }
        });
        this.updateCounts();
      }
    },

    addChildNode(parentId, id, label, data = {}) {
      if (!this.cy) return;
      const safeId = String(id).replace(/[^a-zA-Z0-9_-]/g, '_');
      if (this.cy.getElementById(safeId).length) {
        this.setNodeStatus(safeId, data.status || 'completed', Object.assign({ label }, data));
        return;
      }
      this.cy.add([
        {
          group: 'nodes',
          data: Object.assign({
            id: safeId,
            label,
            kind: 'child',
            parentStage: parentId,
            status: 'completed',
            ts: nowTime(),
          }, data),
        },
        {
          group: 'edges',
          data: { id: `edge_${parentId}_${safeId}`, source: parentId, target: safeId, active: data.status === 'running' ? 'true' : 'done' },
        },
      ]);
      this.relayout();
    },

    toggleParent(parentId) {
      if (!this.cy) return;
      const children = this.cy.nodes(`[parentStage="${parentId}"]`);
      if (!children.length) return;
      const hidden = this.collapsedParents.has(parentId);
      children.style('display', hidden ? 'element' : 'none');
      children.connectedEdges().style('display', hidden ? 'element' : 'none');
      if (hidden) this.collapsedParents.delete(parentId);
      else this.collapsedParents.add(parentId);
    },

    relayout() {
      if (!this.cy) return;
      this.cy.layout({ name: 'breadthfirst', directed: true, padding: 24, spacingFactor: 1.15, animate: true, animationDuration: 220 }).run();
      this.updateCounts();
    },

    reset() {
      if (!this.cy) return;
      this.cy.elements().remove();
      this.cy.add([...this.baseNodes, ...this.baseEdges]);
      this.collapsedParents.clear();
      this.relayout();
    },
  };

  document.getElementById('btn-cy-zoom-in')?.addEventListener('click', () => GraphCtrl.cy && GraphCtrl.cy.zoom(GraphCtrl.cy.zoom() * 1.2));
  document.getElementById('btn-cy-zoom-out')?.addEventListener('click', () => GraphCtrl.cy && GraphCtrl.cy.zoom(GraphCtrl.cy.zoom() * 0.82));
  document.getElementById('btn-cy-fit')?.addEventListener('click', () => GraphCtrl.cy && GraphCtrl.cy.fit(undefined, 28));
  document.getElementById('btn-cy-reset')?.addEventListener('click', () => GraphCtrl.relayout());
  document.getElementById('btn-cy-expand')?.addEventListener('click', () => {
    if (!GraphCtrl.cy) return;
    GraphCtrl.cy.elements().style('display', 'element');
    GraphCtrl.collapsedParents.clear();
    GraphCtrl.relayout();
  });
  document.getElementById('btn-cy-collapse')?.addEventListener('click', () => {
    if (!GraphCtrl.cy) return;
    GraphCtrl.cy.nodes('[kind="child"]').forEach((n) => {
      n.style('display', 'none');
      n.connectedEdges().style('display', 'none');
      const p = n.data('parentStage');
      if (p) GraphCtrl.collapsedParents.add(p);
    });
    GraphCtrl.cy.fit(undefined, 28);
  });

  /* ── Shared Findings & History Registry ─────────────────────────────────── */
  function pushFinding(f) {
    const entry = {
      id: `f_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      severity: String(f.severity || 'INFO').toUpperCase(),
      title: f.title || f.name || 'Security Observation',
      category: f.category || 'Assessment',
      cwe: f.cwe || f.cve || '—',
      evidence: f.evidence || f.description || '',
      description: f.description || f.evidence || '',
      remediation: f.remediation || f.suggested_fix || 'Validate cryptographic implementation and remediate exposed configuration.',
      executionDetails: f.executionDetails || '',
      timestamp: f.timestamp || nowTime(),
    };
    state.findings.unshift(entry);
    renderFindingsTables();
    GraphCtrl.addChildNode(f.graphParent || 'stage_findings', entry.id, entry.title.slice(0, 32), {
      status: entry.severity === 'CRITICAL' || entry.severity === 'HIGH' ? 'failed' : entry.severity === 'MEDIUM' ? 'warning' : 'completed',
      severity: entry.severity,
      category: entry.category,
      description: entry.description,
      evidence: entry.evidence,
      remediation: entry.remediation,
      executionDetails: entry.executionDetails,
    });
  }

  function renderFindingsTables() {
    const q = (document.getElementById('global-search')?.value || '').trim().toLowerCase();
    const ptSev = document.getElementById('pt-sev-filter')?.value || 'ALL';

    const filteredAll = state.findings.filter((f) => {
      if (!q) return true;
      return `${f.title} ${f.category} ${f.cwe} ${f.evidence} ${f.severity}`.toLowerCase().includes(q);
    });

    document.getElementById('kpi-findings').textContent = String(state.findings.length);
    document.getElementById('dash-findings-count').textContent = `${filteredAll.length} findings`;

    const dashBody = document.getElementById('dash-findings-tbody');
    if (dashBody) {
      if (!filteredAll.length) {
        dashBody.innerHTML = '<tr><td colspan="4" style="color:var(--text-muted);text-align:center;padding:16px;">No matching findings.</td></tr>';
      } else {
        dashBody.innerHTML = filteredAll.slice(0, 30).map((f) => `
          <tr class="clickable-row" data-fid="${esc(f.id)}">
            <td><span class="badge sev-${esc(f.severity)}">${esc(f.severity)}</span></td>
            <td>${esc(f.title)}</td>
            <td style="color:var(--text-secondary);">${esc(f.category)}</td>
            <td class="tech" style="color:var(--text-muted);">${esc(f.timestamp)}</td>
          </tr>`).join('');
      }
    }

    const ptFiltered = filteredAll.filter((f) => ptSev === 'ALL' || f.severity === ptSev);
    const ptBody = document.getElementById('pt-vuln-tbody');
    if (ptBody) {
      if (!ptFiltered.length) {
        ptBody.innerHTML = '<tr><td colspan="5" style="color:var(--text-muted);text-align:center;padding:16px;">No findings match current filter.</td></tr>';
      } else {
        ptBody.innerHTML = ptFiltered.map((f) => `
          <tr class="clickable-row" data-fid="${esc(f.id)}">
            <td><span class="badge sev-${esc(f.severity)}">${esc(f.severity)}</span></td>
            <td><strong>${esc(f.title)}</strong></td>
            <td class="tech">${esc(f.cwe)}</td>
            <td style="color:var(--text-secondary);max-width:260px;">${esc(String(f.evidence).slice(0, 120))}</td>
            <td style="color:var(--text-secondary);max-width:240px;">${esc(String(f.remediation).slice(0, 110))}</td>
          </tr>`).join('');
      }
    }

    document.querySelectorAll('tr[data-fid]').forEach((row) => {
      row.addEventListener('click', () => {
        const hit = state.findings.find((x) => x.id === row.dataset.fid);
        if (hit) inspectItem(hit);
      });
    });
  }

  function pushHistory(row) {
    state.historyRows.unshift(row);
    const tbody = document.getElementById('history-tbody');
    document.getElementById('hist-count').textContent = `${state.historyRows.length} runs`;
    if (!tbody) return;
    tbody.innerHTML = state.historyRows.map((r, idx) => `
      <tr class="clickable-row" data-hidx="${idx}">
        <td class="tech">${esc(r.timestamp)}</td>
        <td>${esc(r.type)}</td>
        <td class="mono">${esc(r.target)}</td>
        <td><span class="badge ${r.ok ? 'st-completed' : 'st-failed'}">${esc(r.outcome)}</span></td>
        <td class="tech">${esc(r.duration)}</td>
      </tr>`).join('');
    tbody.querySelectorAll('tr[data-hidx]').forEach((tr) => {
      tr.addEventListener('click', () => {
        const h = state.historyRows[Number(tr.dataset.hidx)];
        if (h) inspectItem({
          name: `${h.type}: ${h.target}`,
          category: 'Investigation History',
          severity: h.ok ? 'INFO' : 'MEDIUM',
          status: h.ok ? 'completed' : 'failed',
          timestamp: h.timestamp,
          description: h.outcome,
          evidence: h.details || h.target,
          executionDetails: `Elapsed: ${h.duration}`,
        });
      });
    });
  }

  document.getElementById('global-search')?.addEventListener('input', () => renderFindingsTables());
  document.getElementById('pt-sev-filter')?.addEventListener('change', () => renderFindingsTables());

  /* ── Cryptography Workspace Controls (#5) ───────────────────────────────── */
  const ta = document.getElementById('challenge-text');
  ta?.addEventListener('input', () => {
    document.getElementById('char-count').textContent = `${ta.value.length.toLocaleString()} chars`;
  });

  document.getElementById('attack-filter-input')?.addEventListener('input', (e) => {
    const q = e.target.value.trim().toLowerCase();
    document.querySelectorAll('#attack-wrap .chip-btn').forEach((btn) => {
      btn.classList.toggle('hidden', q && !btn.textContent.toLowerCase().includes(q));
    });
  });

  function bindChipGroup(selector) {
    const box = document.querySelector(selector);
    if (!box) return;
    box.addEventListener('click', (e) => {
      const btn = e.target.closest('.chip-btn');
      if (!btn) return;
      box.querySelectorAll('.chip-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
    });
  }
  bindChipGroup('#cat-grid');
  bindChipGroup('#attack-wrap');

  const selectedCategory = () => document.querySelector('#cat-grid .chip-btn.active')?.dataset.val || 'auto';
  const selectedAttack = () => document.querySelector('#attack-wrap .chip-btn.active')?.dataset.val || 'auto';

  /* Engine subtabs */
  document.getElementById('crypto-engine-tabs')?.addEventListener('click', (e) => {
    const btn = e.target.closest('.subtab-btn');
    if (!btn) return;
    document.querySelectorAll('#crypto-engine-tabs .subtab-btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    document.querySelectorAll('.ctab-pane').forEach((p) => p.classList.add('hidden'));
    document.getElementById(`ctab-${btn.dataset.ctab}`)?.classList.remove('hidden');
  });

  /* File Upload with 16-Point Pre-Checks */
  const uploadZone = document.getElementById('upload-zone');
  const fileInput = document.getElementById('file-input');
  const DANGEROUS_EXTS = ['exe', 'bat', 'cmd', 'ps1', 'vbs', 'sh', 'php', 'phtml', 'dll', 'so', 'msi', 'scr', 'svg', 'html', 'htm', 'js', 'jar', 'war', 'jsp', 'asp', 'aspx', 'cgi'];

  function renderFileList() {
    const wrap = document.getElementById('file-list-wrap');
    const box = document.getElementById('file-items-container');
    const lbl = document.getElementById('file-count-label');
    if (!wrap || !box) return;
    if (!state.uploadedFiles.length) {
      wrap.classList.add('hidden');
      box.innerHTML = '';
      return;
    }
    wrap.classList.remove('hidden');
    lbl.textContent = `${state.uploadedFiles.length} file(s) attached`;
    box.innerHTML = state.uploadedFiles.map((f, i) => `
      <span class="file-chip">
        <span>${esc(f.name)} (${fmtBytes(f.size)})</span>
        <button type="button" class="btn btn-sm" data-rm="${i}" style="padding:0 4px;border:none;">×</button>
      </span>`).join('');
    box.querySelectorAll('button[data-rm]').forEach((b) => {
      b.addEventListener('click', () => {
        state.uploadedFiles.splice(Number(b.dataset.rm), 1);
        renderFileList();
      });
    });
  }

  function addFiles(files) {
    Array.from(files || []).forEach((f) => {
      if (state.uploadedFiles.length >= 10) {
        appendLog(`Upload limit reached (10 files max). Skipped '${f.name}'.`, 'warn');
        return;
      }
      if (f.size > 10 * 1024 * 1024) {
        appendLog(`Rejected '${f.name}': exceeds 10 MB limit.`, 'err');
        return;
      }
      const parts = f.name.toLowerCase().split('.');
      if (parts.length > 1 && parts.slice(1).some((ext) => DANGEROUS_EXTS.includes(ext))) {
        appendLog(`Security Guard blocked executable/script extension in '${f.name}'.`, 'err');
        return;
      }
      if (!state.uploadedFiles.some((x) => x.name === f.name && x.size === f.size)) {
        state.uploadedFiles.push(f);
      }
    });
    renderFileList();
  }

  uploadZone?.addEventListener('click', () => fileInput?.click());
  fileInput?.addEventListener('change', () => { if (fileInput.files) { addFiles(fileInput.files); fileInput.value = ''; } });
  document.getElementById('file-clear-all')?.addEventListener('click', () => { state.uploadedFiles = []; renderFileList(); });
  ['dragenter', 'dragover'].forEach((ev) => uploadZone?.addEventListener(ev, (e) => { e.preventDefault(); uploadZone.classList.add('drag'); }));
  ['dragleave', 'drop'].forEach((ev) => uploadZone?.addEventListener(ev, () => uploadZone.classList.remove('drag')));
  uploadZone?.addEventListener('drop', (e) => { e.preventDefault(); if (e.dataTransfer?.files) addFiles(e.dataTransfer.files); });

  /* Render Parameter Table & Execution Telemetry */
  function renderExtractedParams(params = {}, ranked = [], chars = null) {
    state.lastParams = params || {};
    const tbody = document.getElementById('crypto-params-tbody');
    const meta = document.getElementById('param-count-meta');
    const hypBox = document.getElementById('crypto-hypotheses-box');

    const rows = Object.entries(params || {}).filter(([, v]) => v !== null && v !== undefined && String(v) !== '');
    if (chars && chars.entropy !== undefined) {
      rows.push(['shannon_entropy', Number(chars.entropy).toFixed(4)]);
    }
    meta.textContent = `${rows.length} extracted`;
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="2" style="color:var(--text-muted);text-align:center;">No explicit parameters parsed from input.</td></tr>';
    } else {
      tbody.innerHTML = rows.map(([k, v]) => {
        const valStr = typeof v === 'object' ? JSON.stringify(v) : String(v);
        return `<tr><td class="tech" style="color:var(--accent-cyan);font-weight:600;">${esc(k)}</td><td class="mono" style="word-break:break-all;">${esc(valStr.slice(0, 180))}${valStr.length > 180 ? '...' : ''}</td></tr>`;
      }).join('');
    }

    // Dynamic Attack Execution spec fields
    const nVal = params.N || params.n;
    const eVal = params.e;
    document.getElementById('exec-meta-mod').textContent = nVal ? `Extracted (${String(nVal).length} digits)` : (params.p ? 'ECC Curve Prime' : 'None');
    document.getElementById('exec-meta-exp').textContent = eVal ? String(eVal).slice(0, 24) : '—';

    if (hypBox && ranked && ranked.length) {
      hypBox.innerHTML = '<strong>Ranked Strategies:</strong> ' + ranked.slice(0, 4).map((h) =>
        `<span class="badge st-pending" style="margin:2px;">${esc(h.attack || h.strategy || h.name)} (${esc(h.confidence || h.score || '')})</span>`
      ).join('');
    }

    if (rows.length) {
      GraphCtrl.setNodeStatus('stage_params', 'completed', { evidence: JSON.stringify(params, null, 2) });
      rows.slice(0, 4).forEach(([k, v]) => {
        GraphCtrl.addChildNode('stage_params', `param_${k}`, `${k}: ${String(v).slice(0, 18)}`, {
          category: 'Extracted Parameter',
          evidence: `${k} = ${typeof v === 'object' ? JSON.stringify(v) : v}`,
          description: `Extracted mathematical parameter '${k}' from challenge context.`,
        });
      });
    }
  }

  function renderHashLayers(hi) {
    const card = document.getElementById('hash-card');
    const inner = document.getElementById('hash-card-inner');
    const sub = document.getElementById('hash-card-sub');
    if (!hi || (!hi.summary && !(hi.layers && hi.layers.length))) return;
    card.classList.remove('hidden');
    sub.textContent = hi.is_double_encoded ? 'Double encoding layers detected' : `${hi.total_layers || 0} layer(s) analyzed`;
    const rows = (hi.layers || []).map((l) => `
      <tr>
        <td class="tech">L${esc(l.layer)}</td>
        <td>${esc(l.encoding || l.type)}</td>
        <td class="mono">${esc(l.is_hash ? (l.hash_algos || []).join(', ') : (l.decoded || '—'))}</td>
        <td><span class="badge st-completed">${esc(l.confidence || 'Detected')}</span></td>
      </tr>`).join('');
    inner.innerHTML = `<div class="table-wrap"><table class="data-table"><thead><tr><th>Layer</th><th>Encoding</th><th>Decoded / Hash Candidates</th><th>Confidence</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  /* Extract & Rank Button (/api/attack_ranking) */
  document.getElementById('btn-rank-params')?.addEventListener('click', async () => {
    const text = ta.value.trim();
    if (!text) { ta.focus(); return; }
    try {
      GraphCtrl.setNodeStatus('stage_params', 'running');
      const d = await apiJson('/api/attack_ranking', { method: 'POST', body: { challenge: text } });
      renderExtractedParams(d.extracted_parameters || {}, d.ranked_hypotheses || [], d.characteristics || null);
      if (d.ranked_hypotheses?.length) {
        const top = d.ranked_hypotheses[0];
        document.getElementById('exec-meta-algo').textContent = top.category || selectedCategory();
        document.getElementById('exec-meta-attack').textContent = top.attack || top.strategy || 'Ranked Strategy';
      }
      appendLog(`Extracted ${Object.keys(d.extracted_parameters || {}).length} parameter(s) and ranked ${d.ranked_hypotheses?.length || 0} attack strategies.`, 'ok');
    } catch (err) {
      GraphCtrl.setNodeStatus('stage_params', 'failed', { evidence: err.message });
      appendLog(`Parameter extraction error: ${err.message}`, 'err');
    }
  });

  /* Direct Cryptanalysis Engine Bindings */
  async function runDirectEndpoint(url, bodyObj, outId, algoLabel) {
    const out = document.getElementById(outId);
    if (!out) return;
    out.classList.remove('hidden');
    out.textContent = 'Running analysis...';
    const rawInput = (bodyObj.text || bodyObj.challenge || bodyObj.hash || ta.value || '').trim();
    const enrichedPayload = Object.assign({
      category: selectedCategory(),
      attack: selectedAttack(),
      nc_target: document.getElementById('nc-target')?.value?.trim() || '',
    }, bodyObj);
    appendLog(`[payload_built] ${url} (len=${rawInput.length}, category=${enrichedPayload.category}, attack=${enrichedPayload.attack})`, 'step');
    const t0 = performance.now();
    try {
      const data = await apiJson(url, { method: 'POST', body: enrichedPayload });
      const elapsed = ((performance.now() - t0) / 1000).toFixed(2);
      out.textContent = JSON.stringify(data, null, 2);
      document.getElementById('exec-meta-algo').textContent = algoLabel;
      document.getElementById('exec-meta-attack').textContent = data.attack || data.method || data.cipher || data.top_match?.cipher || algoLabel;
      document.getElementById('exec-meta-status').textContent = data.status || 'Completed';
      document.getElementById('exec-meta-time').textContent = `${elapsed} seconds`;
      document.getElementById('kpi-elapsed').textContent = `${elapsed}s`;

      let recovered = data.flag || data.decrypted || data.plaintext || data.decoded_result || '';
      if (recovered && String(recovered).trim() === rawInput) {
        recovered = '';
      }
      if (recovered) {
        document.getElementById('flag-text').textContent = String(recovered);
        document.getElementById('flag-verify-status').textContent = `Verification status: Recovered via ${algoLabel}`;
        document.getElementById('copy-btn')?.classList.remove('hidden');
        pushFinding({
          severity: 'INFO',
          title: `${algoLabel}: ${data.attack || data.top_match?.cipher || 'Recovered Output'}`,
          category: 'Cryptanalysis',
          cwe: data.cwe || algoLabel,
          evidence: String(recovered),
          description: data.explanation || `Recovered output using direct ${algoLabel} engine.`,
          executionDetails: `Endpoint: ${url} | Time: ${elapsed}s`,
          graphParent: 'stage_crypto',
        });
      } else {
        document.getElementById('flag-text').textContent = 'No decoded plaintext or flag recovered.';
        document.getElementById('flag-verify-status').textContent = 'No cipher transformation matched (raw input rejected from output)';
        document.getElementById('copy-btn')?.classList.add('hidden');
      }
      pushHistory({ timestamp: nowTime(), type: algoLabel, target: url, outcome: recovered ? 'Solved' : (data.status || 'No Match'), duration: `${elapsed}s`, ok: true, details: JSON.stringify(data).slice(0, 400) });
      appendLog(`[response_sent] ${algoLabel} finished in ${elapsed}s (decoded=${Boolean(recovered)}).`, 'ok');
    } catch (err) {
      out.textContent = `Error: ${err.message}`;
      appendLog(`${algoLabel} failed: ${err.message}`, 'err');
    }
  }

  document.getElementById('btn-direct-rsa')?.addEventListener('click', () => {
    if (!ta.value.trim()) { ta.focus(); return; }
    runDirectEndpoint('/api/rsa', { text: ta.value }, 'out-direct-rsa', 'RSA');
  });
  document.getElementById('btn-direct-ecc')?.addEventListener('click', () => {
    if (!ta.value.trim()) { ta.focus(); return; }
    runDirectEndpoint('/api/ecc', { text: ta.value }, 'out-direct-ecc', 'ECC');
  });
  document.getElementById('btn-direct-xor')?.addEventListener('click', () => {
    if (!ta.value.trim()) { ta.focus(); return; }
    runDirectEndpoint('/api/classical', { text: ta.value }, 'out-direct-xor', 'XOR / Classical');
  });
  document.getElementById('btn-direct-aes')?.addEventListener('click', () => {
    if (!ta.value.trim()) { ta.focus(); return; }
    runDirectEndpoint('/api/symmetric', { text: ta.value }, 'out-direct-aes', 'AES / Symmetric');
  });
  document.getElementById('btn-direct-hash')?.addEventListener('click', () => {
    const val = document.getElementById('direct-hash-input').value.trim() || ta.value.trim();
    if (!val) return;
    runDirectEndpoint('/api/hash_crack', { hash: val }, 'out-direct-hash', 'Hash Analysis');
  });
  document.getElementById('btn-run-lll')?.addEventListener('click', () => {
    const v = document.getElementById('pg-lll-input').value.trim();
    if (v) runDirectEndpoint('/api/lattice', { text: v }, 'pg-lll-output', 'Lattice LLL');
  });
  document.getElementById('btn-direct-z3')?.addEventListener('click', () => {
    const v = ta.value.trim() || document.getElementById('pg-lll-input').value.trim();
    if (v) runDirectEndpoint('/api/symbolic_solve', { challenge: v }, 'pg-lll-output', 'Z3 Symbolic');
  });
  document.getElementById('btn-direct-math')?.addEventListener('click', () => {
    const v = ta.value.trim() || document.getElementById('pg-lll-input').value.trim();
    if (v) runDirectEndpoint('/api/advanced_math', { text: v }, 'pg-lll-output', 'Advanced Math');
  });
  document.getElementById('btn-run-untwist')?.addEventListener('click', () => {
    const v = document.getElementById('pg-mt-input').value.trim();
    if (v) runDirectEndpoint('/api/prng', { text: `outputs = [${v}]` }, 'pg-mt-output', 'PRNG / MT19937');
  });

  document.getElementById('btn-run-batch')?.addEventListener('click', async () => {
    const raw = document.getElementById('pg-batch-input').value.trim();
    const out = document.getElementById('pg-batch-output');
    if (!raw) return;
    let challenges;
    try { challenges = JSON.parse(raw); } catch (e) { out.innerHTML = `<span style="color:var(--sev-critical);">Invalid JSON list: ${esc(e.message)}</span>`; return; }
    try {
      const d = await apiJson('/api/batch_solve', { method: 'POST', body: { challenges, max_workers: 4 } });
      const rows = (d.triage_leaderboard || []).map((i) => `
        <tr>
          <td><span class="badge ${i.status === 'SOLVED' ? 'st-completed' : 'st-pending'}">${esc(i.status)}</span></td>
          <td>${esc(i.name)}</td>
          <td>${esc(i.category)} · ${esc(i.vulnerability)}</td>
          <td class="mono">${esc(i.flag || '—')}</td>
          <td class="tech">${esc(i.latency_ms)}ms</td>
        </tr>`).join('');
      out.innerHTML = `<div class="panel-meta" style="margin-bottom:6px;">Solved ${d.solved_count}/${d.total_challenges} in ${d.duration_seconds}s</div><div class="table-wrap"><table class="data-table"><thead><tr><th>Status</th><th>Challenge</th><th>Vector</th><th>Flag</th><th>Latency</th></tr></thead><tbody>${rows}</tbody></table></div>`;
    } catch (err) {
      out.innerHTML = `<span style="color:var(--sev-critical);">${esc(err.message)}</span>`;
    }
  });

  /* Verify Plaintext Button (/api/verify) */
  document.getElementById('btn-verify-flag')?.addEventListener('click', async () => {
    const candidate = document.getElementById('flag-text').textContent.trim();
    if (!candidate || candidate === 'Awaiting execution...') return;
    try {
      const d = await apiJson('/api/verify', { method: 'POST', body: { text: candidate } });
      document.getElementById('flag-verify-status').textContent = d.extracted_flag
        ? `Verified Flag Pattern: ${d.extracted_flag}`
        : `Plaintext Check: ${JSON.stringify(d.validation || {})}`;
    } catch (err) {
      document.getElementById('flag-verify-status').textContent = `Verification error: ${err.message}`;
    }
  });

  /* ── LangGraph Agent Execution (/solve + SSE /stream/<job_id>) ──────────── */
  const stepIds = { classify: 's-classify', generate: 's-generate', execute: 's-execute', result: 's-result' };
  function updateStagePill(key, status) {
    const el = document.getElementById(stepIds[key]);
    if (!el) return;
    el.className = `badge ${status === 'running' ? 'st-running' : status === 'completed' ? 'st-completed' : status === 'failed' ? 'st-failed' : 'st-pending'}`;
  }
  function guessStep(msg) {
    const m = String(msg || '').toLowerCase();
    if (m.includes('classif') || m.includes('step 1')) return 'classify';
    if (m.includes('generat') || m.includes('step 2')) return 'generate';
    if (m.includes('execut') || m.includes('step 3')) return 'execute';
    if (m.includes('flag') || m.includes('step 4')) return 'result';
    return null;
  }

  document.getElementById('btn-submit')?.addEventListener('click', async () => {
    const text = ta.value.trim();
    const ncVal = document.getElementById('nc-target')?.value?.trim() || '';
    const bountyVal = document.getElementById('bounty-url')?.value?.trim() || '';
    if (!text && !state.uploadedFiles.length && !bountyVal) {
      ta.focus();
      return;
    }

    const btn = document.getElementById('btn-submit');
    btn.disabled = true;
    document.getElementById('btn-text').textContent = 'Running...';
    document.getElementById('kpi-pipeline-state').textContent = 'RUNNING';
    document.getElementById('kpi-pipeline-sub').textContent = `Category: ${selectedCategory()} · Strategy: ${selectedAttack()}`;
    document.getElementById('crypto-exec-status-badge').className = 'badge st-running';
    document.getElementById('crypto-exec-status-badge').textContent = 'Executing';
    document.getElementById('exec-meta-status').textContent = 'Running';
    document.getElementById('exec-meta-algo').textContent = selectedCategory();
    document.getElementById('exec-meta-attack').textContent = selectedAttack();
    ['classify', 'generate', 'execute', 'result'].forEach((k) => updateStagePill(k, 'pending'));

    GraphCtrl.reset();
    GraphCtrl.setNodeStatus('root', 'completed', { evidence: text.slice(0, 500) });
    GraphCtrl.setNodeStatus('stage_params', 'running');
    const tStart = performance.now();

    const fd = new FormData();
    fd.append('csrf_token', csrfToken());
    fd.append('challenge', text);
    fd.append('category', selectedCategory());
    fd.append('attack', selectedAttack());
    if (ncVal) fd.append('nc_target', ncVal);
    if (bountyVal) fd.append('bounty_url', bountyVal);
    state.uploadedFiles.forEach((f) => fd.append('challenge_files', f));

    let jobId;
    try {
      const d = await apiJson('/solve', { method: 'POST', body: fd });
      jobId = d.job_id;
      appendLog(`Launched LangGraph investigation job ${jobId}`, 'step');
    } catch (err) {
      appendLog(`Launch blocked/failed: ${err.message}`, 'err');
      btn.disabled = false;
      document.getElementById('btn-text').textContent = 'Launch Agent';
      document.getElementById('kpi-pipeline-state').textContent = 'FAILED';
      return;
    }

    let activeStep = null;
    const sse = new EventSource(`/stream/${jobId}`);
    sse.onmessage = (e) => {
      const msg = JSON.parse(e.data);
      if (msg.type === 'ping') return;
      if (msg.type === 'log') {
        const st = guessStep(msg.message);
        if (st) {
          if (activeStep && activeStep !== st) updateStagePill(activeStep, 'completed');
          activeStep = st;
          updateStagePill(st, 'running');
          document.getElementById('pipeline-sub').textContent = msg.message.slice(0, 80);
          if (st === 'classify') GraphCtrl.setNodeStatus('stage_crypto', 'running');
          if (st === 'generate' || st === 'execute') { GraphCtrl.setNodeStatus('stage_crypto', 'completed'); GraphCtrl.setNodeStatus('stage_exec', 'running'); }
        }
        appendLog(msg.message, classifyLogLevel(msg.message), msg.timestamp);
      } else if (msg.type === 'result') {
        sse.close();
        ['classify', 'generate', 'execute', 'result'].forEach((k) => updateStagePill(k, 'completed'));
        const elapsed = msg.execution_time_seconds ?? ((performance.now() - tStart) / 1000).toFixed(2);
        state.lastResult = msg;
        state.lastCode = msg.code || '';
        state.lastReport = msg.solution_report || '';

        let decoded = msg.decoded_result || msg.flag || '';
        if (decoded && String(decoded).trim() === text) {
          decoded = '';
        }
        const algoName = (msg.rsa_info?.attack && 'RSA') || (msg.ecc_info?.attack && 'ECC') || (msg.symmetric_info?.cipher) || (msg.prng_info?.generator) || (msg.lattice_info?.cipher) || selectedCategory();
        const atkName = msg.rsa_info?.attack || msg.ecc_info?.attack || msg.symmetric_info?.attack || msg.prng_info?.attack || msg.classical_info?.top_match?.cipher || selectedAttack();

        renderExtractedParams(msg.extracted_parameters || {}, msg.ranked_hypotheses || []);
        if (msg.hash_info) renderHashLayers(msg.hash_info);

        document.getElementById('exec-meta-algo').textContent = algoName || 'Auto';
        document.getElementById('exec-meta-attack').textContent = atkName || 'Auto-Detect';
        document.getElementById('exec-meta-status').textContent = decoded ? 'Completed' : 'Completed (No Flag)';
        document.getElementById('exec-meta-time').textContent = `${elapsed} seconds`;
        document.getElementById('kpi-elapsed').textContent = `${elapsed}s`;
        document.getElementById('kpi-pipeline-state').textContent = decoded ? 'VERIFIED' : 'FINISHED';
        document.getElementById('crypto-exec-status-badge').className = `badge ${decoded ? 'st-completed' : 'st-pending'}`;
        document.getElementById('crypto-exec-status-badge').textContent = decoded ? 'Completed' : 'Finished';

        document.getElementById('flag-text').textContent = decoded || 'No decoded plaintext or flag recovered.';
        document.getElementById('flag-verify-status').textContent = decoded ? 'Verification status: Recovered via backend execution' : 'Verification status: Unrecovered';
        if (decoded) document.getElementById('copy-btn')?.classList.remove('hidden');

        const codeEl = document.getElementById('exploit-code');
        if (codeEl) {
          codeEl.textContent = msg.code?.trim() || '# Deterministic pre-analysis solved challenge without generated script.';
          if (typeof Prism !== 'undefined') Prism.highlightElement(codeEl);
        }
        if (msg.solution_report) {
          document.getElementById('report-text').textContent = msg.solution_report;
        }

        const cands = (msg.classical_info?.all_decoded_results || msg.classical_info?.ranked_candidates || []).filter((c) => c && c.decrypted);
        const allWrap = document.getElementById('all-results-wrap');
        if (allWrap && cands.length) {
          allWrap.classList.remove('hidden');
          allWrap.innerHTML = `<div class="field-lbl">Candidate Decodings (${cands.length})</div>` +
            cands.slice(0, 5).map((c) => `<div class="spec-cell" style="margin-bottom:4px;"><div class="spec-k">${esc(c.cipher)}</div><div class="spec-v">${esc(c.decrypted)}</div></div>`).join('');
        }

        GraphCtrl.setNodeStatus('stage_crypto', 'completed');
        GraphCtrl.setNodeStatus('stage_exec', 'completed');
        GraphCtrl.setNodeStatus('stage_findings', decoded ? 'completed' : 'warning', { evidence: decoded || msg.stdout || 'Completed' });

        if (decoded) {
          pushFinding({
            severity: 'INFO',
            title: `Recovered Output (${algoName})`,
            category: 'Cryptanalysis Result',
            cwe: atkName,
            evidence: decoded,
            description: msg.rsa_info?.status || msg.ecc_info?.explanation || `Recovered via ${atkName}`,
            executionDetails: `Job ID: ${jobId} | Elapsed: ${elapsed}s`,
            graphParent: 'stage_findings',
          });
        }
        if (msg.bug_bounty_info?.result) renderBountyAssessment(msg.bug_bounty_info.result);
        pushHistory({ timestamp: nowTime(), type: 'LangGraph Agent', target: algoName, outcome: decoded ? 'Flag Recovered' : 'No Flag', duration: `${elapsed}s`, ok: Boolean(decoded), details: decoded || msg.stdout });

        state.uploadedFiles = [];
        renderFileList();
        btn.disabled = false;
        document.getElementById('btn-text').textContent = 'Launch Agent';
      } else if (msg.type === 'error') {
        sse.close();
        appendLog(`Agent error: ${msg.message}`, 'err');
        GraphCtrl.setNodeStatus('stage_exec', 'failed', { evidence: msg.message });
        document.getElementById('kpi-pipeline-state').textContent = 'FAILED';
        btn.disabled = false;
        document.getElementById('btn-text').textContent = 'Launch Agent';
      } else if (msg.type === 'done') {
        sse.close();
        btn.disabled = false;
        document.getElementById('btn-text').textContent = 'Launch Agent';
      }
    };
    sse.onerror = () => {
      sse.close();
      btn.disabled = false;
      document.getElementById('btn-text').textContent = 'Launch Agent';
    };
  });

  /* Clear Input & Output */
  document.getElementById('btn-clear-input')?.addEventListener('click', () => {
    ta.value = '';
    document.getElementById('char-count').textContent = '0 chars';
    document.getElementById('nc-target').value = '';
    state.uploadedFiles = [];
    renderFileList();
    apiJson('/api/cleanup', { method: 'POST' }).catch(() => {});
  });
  document.getElementById('btn-clear-output')?.addEventListener('click', () => {
    GraphCtrl.reset();
    document.getElementById('flag-text').textContent = 'Awaiting execution...';
    document.getElementById('exploit-code').textContent = '# Cleared.';
    document.getElementById('crypto-params-tbody').innerHTML = '<tr><td colspan="2" style="color:var(--text-muted);text-align:center;">Cleared.</td></tr>';
    apiJson('/api/cleanup', { method: 'POST' }).catch(() => {});
  });

  /* Copy & Export Actions */
  document.getElementById('copy-btn')?.addEventListener('click', () => {
    navigator.clipboard.writeText(document.getElementById('flag-text').textContent || '');
  });
  document.getElementById('code-copy')?.addEventListener('click', () => {
    navigator.clipboard.writeText(document.getElementById('exploit-code').textContent || '');
  });
  document.getElementById('report-copy')?.addEventListener('click', () => {
    navigator.clipboard.writeText(document.getElementById('report-text').textContent || '');
  });
  document.getElementById('btn-download-report-md')?.addEventListener('click', () => {
    const content = document.getElementById('report-text').textContent || '';
    const blob = new Blob([content], { type: 'text/markdown;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `cryptoagent-report-${Date.now()}.md`;
    a.click();
  });

  document.getElementById('writeup-export-btn')?.addEventListener('click', async () => {
    const rep = document.getElementById('report-text').textContent || state.lastReport;
    if (!rep) return;
    try {
      const d = await apiJson('/api/export_writeup', { method: 'POST', body: { report: rep, title: selectedCategory() } });
      document.getElementById('report-text').textContent = d.writeup_markdown || rep;
      appendLog(`Exported Markdown writeup to ${d.path}`, 'ok');
    } catch (err) { appendLog(`Writeup export failed: ${err.message}`, 'err'); }
  });

  document.getElementById('poc-export-btn')?.addEventListener('click', async () => {
    try {
      const d = await apiJson('/api/export_poc', {
        method: 'POST',
        body: {
          code: state.lastCode || document.getElementById('exploit-code').textContent || '',
          parameters: state.lastParams || {},
          flag: document.getElementById('flag-text').textContent || '',
          category: selectedCategory(),
          vulnerability: document.getElementById('exec-meta-attack').textContent || 'Cryptanalysis',
        },
      });
      if (d.poc_code) {
        const codeEl = document.getElementById('exploit-code');
        codeEl.textContent = d.poc_code;
        if (typeof Prism !== 'undefined') Prism.highlightElement(codeEl);
      }
      appendLog(`Exported standalone PoC script to ${d.path}`, 'ok');
    } catch (err) { appendLog(`PoC export failed: ${err.message}`, 'err'); }
  });

  /* ── Penetration Testing Workspace (#6) ─────────────────────────────────── */
  function pushReconRow(module, target, statusText, details) {
    state.reconRows.unshift({ module, target, statusText, details, ts: nowTime() });
    const tbody = document.getElementById('pt-recon-tbody');
    if (tbody) {
      tbody.innerHTML = state.reconRows.map((r) => `
        <tr>
          <td><strong>${esc(r.module)}</strong></td>
          <td class="mono">${esc(r.target)}</td>
          <td><span class="badge st-completed">${esc(r.statusText)}</span></td>
          <td style="color:var(--text-secondary);">${esc(r.details)}</td>
          <td class="tech">${esc(r.ts)}</td>
        </tr>`).join('');
    }
  }

  function renderBountyAssessment(data) {
    if (!data) return;
    document.getElementById('bounty-grade-badge').textContent = `Grade: ${data.grade || '?'}`;
    const gateAllowed = Boolean(data.scope_gate?.allowed);
    const gateEl = document.getElementById('scope-gate-pill');
    gateEl.className = `badge ${gateAllowed ? 'st-completed' : 'sev-MEDIUM'}`;
    gateEl.textContent = gateAllowed ? 'Scope Gate: Confirmed' : 'Scope Gate: Unverified';

    pushReconRow('URL Security Audit', data.url || 'Target', `Grade ${data.grade || '?'} (HTTP ${data.status_code || 'N/A'})`, `${data.findings_count || 0} finding(s) | TLS: ${data.tls_info?.tls_version || 'N/A'}`);

    state.networkRows = [
      { surface: data.url || 'Endpoint', proto: data.tls_info?.tls_version || 'HTTP', obs: `Cipher/Transport status HTTP ${data.status_code || 'N/A'}`, st: gateAllowed ? 'Scope Verified' : 'Passive' },
    ];
    document.getElementById('pt-network-tbody').innerHTML = state.networkRows.map((n) => `
      <tr>
        <td class="mono">${esc(n.surface)}</td>
        <td class="tech">${esc(n.proto)}</td>
        <td>${esc(n.obs)}</td>
        <td><span class="badge st-completed">${esc(n.st)}</span></td>
      </tr>`).join('');

    GraphCtrl.setNodeStatus('stage_pentest', 'completed', { evidence: `${data.url} -> Grade ${data.grade}` });
    (data.findings || []).forEach((f) => {
      pushFinding({
        severity: f.severity || 'LOW',
        title: f.title || 'Security Finding',
        category: 'Penetration Testing',
        cwe: f.cwe || '—',
        evidence: f.poc_token || f.secret || f.description || '',
        description: f.description || '',
        remediation: f.mitigation || f.remediation || 'Harden header/TLS/cryptographic configuration.',
        executionDetails: `Target: ${data.url || ''} | Grade: ${data.grade || '?'}`,
        graphParent: 'stage_pentest',
      });
    });

    const repBtn = document.getElementById('bounty-report-btn');
    if (data.bug_bounty_report && repBtn) {
      repBtn.classList.remove('hidden');
      repBtn.onclick = () => {
        document.getElementById('report-text').textContent = data.bug_bounty_report;
        switchView('reports');
      };
    }
  }

  document.getElementById('btn-validate-scope')?.addEventListener('click', async () => {
    const target = document.getElementById('bounty-url').value.trim();
    const program_name = document.getElementById('bounty-program').value.trim();
    const in_scope_line = document.getElementById('bounty-scope').value.trim();
    if (!target) { document.getElementById('bounty-url').focus(); return; }
    try {
      const d = await apiJson('/api/bug_bounty/scope_check', {
        method: 'POST',
        body: { target, program_name, in_scope_line, intended_action: 'passive_audit' },
      });
      const gateEl = document.getElementById('scope-gate-pill');
      gateEl.className = `badge ${d.allowed ? 'st-completed' : 'sev-HIGH'}`;
      gateEl.textContent = d.allowed ? 'Scope Gate: Verified' : `Blocked: ${(d.missing_fields || []).join(', ') || 'Out of Scope'}`;
      pushReconRow('AGENTS.md Scope Gate', target, d.allowed ? 'Allowed' : 'Blocked', d.reason || '');
      appendLog(`Scope check for ${target}: ${d.allowed ? 'ALLOWED' : 'BLOCKED'} (${d.reason})`, d.allowed ? 'ok' : 'warn');
    } catch (err) { appendLog(`Scope check error: ${err.message}`, 'err'); }
  });

  document.getElementById('btn-audit-bounty')?.addEventListener('click', async () => {
    const url = document.getElementById('bounty-url').value.trim();
    if (!url) { document.getElementById('bounty-url').focus(); return; }
    const btn = document.getElementById('btn-audit-bounty');
    btn.disabled = true;
    GraphCtrl.setNodeStatus('stage_pentest', 'running');
    try {
      const d = await apiJson('/api/bug_bounty/audit_url', {
        method: 'POST',
        body: { url, program_name: document.getElementById('bounty-program').value.trim(), in_scope_line: document.getElementById('bounty-scope').value.trim() },
      });
      renderBountyAssessment(d);
      pushHistory({ timestamp: nowTime(), type: 'Passive URL Audit', target: url, outcome: `Grade ${d.grade} (${d.findings_count || 0} findings)`, duration: 'live', ok: true });
    } catch (err) {
      GraphCtrl.setNodeStatus('stage_pentest', 'failed', { evidence: err.message });
      appendLog(`Passive audit error: ${err.message}`, 'err');
    } finally { btn.disabled = false; }
  });

  /* Intrusive Operations with Confirmation Modal */
  document.getElementById('btn-pt-socket-probe')?.addEventListener('click', () => {
    const target = document.getElementById('bounty-url').value.trim() || document.getElementById('nc-target').value.trim();
    if (!target) { document.getElementById('bounty-url').focus(); return; }
    askConfirm('Confirm Active Socket Probe', `Connect to '${target}' via TCP socket to capture banners and service prompts? Only proceed on authorized hosts.`, async () => {
      try {
        const d = await apiJson('/api/socket_probe', { method: 'POST', body: { target } });
        pushReconRow('TCP Socket Probe', target, d.connected ? 'Open' : 'Closed', JSON.stringify(d).slice(0, 140));
        inspectItem({ name: `Socket Probe: ${target}`, category: 'Network Reconnaissance', status: d.connected ? 'completed' : 'warning', severity: 'INFO', evidence: JSON.stringify(d, null, 2), description: 'Direct TCP banner & prompt probe.' });
      } catch (err) { appendLog(`Socket probe error: ${err.message}`, 'err'); }
    });
  });

  document.getElementById('btn-pt-interactive-probe')?.addEventListener('click', () => {
    const target = document.getElementById('bounty-url').value.trim() || document.getElementById('nc-target').value.trim();
    if (!target) { document.getElementById('bounty-url').focus(); return; }
    askConfirm('Confirm Interactive Oracle Probe', `Send structured probe inputs to remote socket '${target}'? Ensure explicit scope authorization first.`, async () => {
      try {
        const d = await apiJson('/api/interactive_probe', { method: 'POST', body: { target } });
        pushReconRow('Interactive Oracle Probe', target, d.status || 'Probed', JSON.stringify(d).slice(0, 140));
        inspectItem({ name: `Interactive Probe: ${target}`, category: 'Oracle Analysis', status: 'completed', severity: 'INFO', evidence: JSON.stringify(d, null, 2), description: 'Automated interactive remote service probe.' });
      } catch (err) { appendLog(`Interactive probe error: ${err.message}`, 'err'); }
    });
  });

  document.getElementById('btn-pt-timing-audit')?.addEventListener('click', () => {
    const url = document.getElementById('bounty-url').value.trim();
    if (!url) { document.getElementById('bounty-url').focus(); return; }
    askConfirm('Confirm Timing Side-Channel Check', `Send repeated probe requests to '${url}' for Welch's t-test timing leakage measurement? Check program rules for probing restrictions.`, async () => {
      try {
        const d = await apiJson('/api/timing_audit', { method: 'POST', body: { url } });
        pushReconRow('Timing Side-Channel', url, d.vulnerable ? 'Leakage Signal' : 'No Signal', JSON.stringify(d).slice(0, 140));
        if (d.vulnerable) pushFinding({ severity: 'MEDIUM', title: 'Potential Timing Side-Channel', category: 'Authentication Testing', cwe: 'CWE-208', evidence: JSON.stringify(d, null, 2), graphParent: 'stage_pentest' });
      } catch (err) { appendLog(`Timing audit error: ${err.message}`, 'err'); }
    });
  });

  /* JWT, Artifact & Federated Identity Audits */
  document.getElementById('btn-forge-confusion')?.addEventListener('click', async () => {
    const token = document.getElementById('pg-jwt-input').value.trim();
    const out = document.getElementById('pg-jwt-output');
    if (!token) return;
    try {
      const d = await apiJson('/api/bug_bounty/jwt_audit', { method: 'POST', body: { token } });
      out.classList.remove('hidden');
      out.textContent = JSON.stringify(d, null, 2);
      (d.findings || []).forEach((f) => pushFinding({ severity: f.severity || 'HIGH', title: f.title, category: 'JWT Inspection', cwe: f.cwe || 'CWE-347', evidence: f.poc_token || f.secret || f.description, description: f.description, graphParent: 'stage_pentest' }));
    } catch (err) { out.classList.remove('hidden'); out.textContent = `Error: ${err.message}`; }
  });

  document.getElementById('btn-forge-none')?.addEventListener('click', () => {
    const token = document.getElementById('pg-jwt-input').value.trim();
    const out = document.getElementById('pg-jwt-output');
    const parts = token.split('.');
    if (parts.length < 2) return;
    try {
      const dec = decodeURIComponent(escape(atob(parts[1].replace(/-/g, '+').replace(/_/g, '/'))));
      const b64u = (s) => btoa(unescape(encodeURIComponent(s))).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
      const forged = `${b64u(JSON.stringify({ alg: 'none', typ: 'JWT' }))}.${b64u(dec)}.`;
      out.classList.remove('hidden');
      out.textContent = `Decoded Payload:\n${dec}\n\nUnsigned alg:none Test Token:\n${forged}`;
    } catch (err) { out.classList.remove('hidden'); out.textContent = `Decode error: ${err.message}`; }
  });

  document.getElementById('btn-analyze-artifact')?.addEventListener('click', async () => {
    const artifact = document.getElementById('pg-jwt-input').value.trim();
    const out = document.getElementById('pg-jwt-output');
    if (!artifact) return;
    try {
      const d = await apiJson('/api/bug_bounty/analyze_artifact', { method: 'POST', body: { artifact, target_endpoint: document.getElementById('bounty-url').value.trim() || 'https://target.local' } });
      out.classList.remove('hidden');
      out.textContent = JSON.stringify(d, null, 2);
    } catch (err) { out.classList.remove('hidden'); out.textContent = `Error: ${err.message}`; }
  });

  document.getElementById('btn-run-oauth-audit')?.addEventListener('click', async () => {
    const target = document.getElementById('pg-oauth-input').value.trim();
    const out = document.getElementById('pg-oauth-output');
    if (!target) return;
    try {
      const d = await apiJson('/api/federated_audit', { method: 'POST', body: { target } });
      const res = d.result || {};
      const rows = (res.findings || []).map((f) => `<tr><td><span class="badge sev-${esc((f.severity || 'LOW').toUpperCase())}">${esc(f.severity)}</span></td><td>${esc(f.title)}</td><td class="tech">${esc(f.cwe || '—')}</td></tr>`).join('');
      out.innerHTML = rows ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Severity</th><th>Finding</th><th>CWE</th></tr></thead><tbody>${rows}</tbody></table></div>` : '<span class="panel-meta">No OAuth/SAML flaws identified.</span>';
      (res.findings || []).forEach((f) => pushFinding({ severity: f.severity || 'MEDIUM', title: f.title, category: 'Authentication Testing', cwe: f.cwe || 'CWE-287', description: f.description, evidence: target, graphParent: 'stage_pentest' }));
    } catch (err) { out.innerHTML = `<span style="color:var(--sev-critical);">${esc(err.message)}</span>`; }
  });

  /* ── Execution Monitoring & Telemetry (#7) ──────────────────────────────── */
  async function fetchTelemetry() {
    try {
      const d = await apiJson('/api/telemetry');
      document.getElementById('kpi-running').textContent = String(d.running_count ?? 0);
      document.getElementById('kpi-completed').textContent = String(d.completed_count ?? 0);
      document.getElementById('mon-running').textContent = String(d.running_count ?? 0);
      document.getElementById('mon-completed').textContent = String(d.completed_count ?? 0);
      document.getElementById('mon-failed').textContent = String(d.failed_count ?? 0);
      document.getElementById('mon-server-time').textContent = `Server: ${d.server_time || '--:--:--'}`;
      document.getElementById('sandbox-mode-label').textContent = d.sandbox?.fallback || 'Native';

      const r = d.resources || {};
      const memPct = r.memory_used_percent !== null && r.memory_used_percent !== undefined ? r.memory_used_percent : 0;
      document.getElementById('mon-mem-pct').textContent = r.memory_used_percent !== null && r.memory_used_percent !== undefined ? `${memPct}%` : 'N/A';
      document.getElementById('mon-mem-bar').style.width = `${memPct}%`;
      document.getElementById('mon-threads').textContent = `${r.active_threads || 1} / ${r.cpu_cores || 1} cores`;
      document.getElementById('mon-uptime').textContent = `Uptime: ${r.uptime_seconds || 0}s`;

      const ops = d.operations || [];
      document.getElementById('mon-ops-count').textContent = `${ops.length} operations`;
      const opsBody = document.getElementById('mon-ops-tbody');
      if (opsBody) {
        opsBody.innerHTML = ops.length ? ops.map((op) => `
          <tr>
            <td class="tech">${esc(op.timestamp)}</td>
            <td><strong>${esc(op.name)}</strong></td>
            <td><span class="badge ${op.status === 'failed' ? 'st-failed' : 'st-completed'}">${esc(op.status)}</span></td>
            <td class="tech">${esc(op.duration_s)}s</td>
            <td style="color:var(--text-secondary);">${esc(op.summary)}</td>
          </tr>`).join('') : '<tr><td colspan="5" style="color:var(--text-muted);text-align:center;">No operations logged yet.</td></tr>';
      }

      const activeJobs = d.active_jobs || [];
      document.getElementById('mon-active-summary').textContent = `${activeJobs.length} active jobs`;
      document.getElementById('mon-active-jobs-list').innerHTML = activeJobs.length
        ? activeJobs.map((j) => `<div class="spec-cell" style="margin-bottom:6px;"><span class="badge st-running">RUNNING</span> <span class="mono">${esc(j.job_id)}</span> — ${esc(j.phase)} (started ${esc(j.started_at)})</div>`).join('')
        : 'No active background LangGraph tasks running.';
    } catch (_) { /* ignore transient poll errors */ }
  }

  document.getElementById('btn-refresh-telemetry')?.addEventListener('click', fetchTelemetry);
  document.getElementById('btn-clear-terminal-view')?.addEventListener('click', () => {
    document.getElementById('terminal').innerHTML = '';
    appendLog('Terminal display cleared by analyst.', 'info');
  });

  async function runBenchmarkSuite() {
    switchView('monitoring');
    const out = document.getElementById('mon-benchmark-out');
    out.classList.remove('hidden');
    out.textContent = 'Running 16-discipline cryptanalysis benchmark suite...';
    try {
      const d = await apiJson('/api/benchmark', { method: 'POST', body: {} });
      out.textContent = JSON.stringify(d, null, 2);
      fetchTelemetry();
    } catch (err) { out.textContent = `Benchmark error: ${err.message}`; }
  }
  document.getElementById('btn-run-benchmark')?.addEventListener('click', runBenchmarkSuite);
  document.getElementById('nav-quick-benchmark')?.addEventListener('click', runBenchmarkSuite);
  document.getElementById('nav-quick-cleanup')?.addEventListener('click', async () => {
    try {
      const d = await apiJson('/api/cleanup', { method: 'POST' });
      appendLog(`Workspace temp purged (${(d.cleaned?.inputs || []).length} inputs, ${(d.cleaned?.outputs || []).length} outputs).`, 'ok');
    } catch (err) { appendLog(`Cleanup error: ${err.message}`, 'err'); }
  });

  /* ── Init LLM Status, Graph & Telemetry Poll ────────────────────────────── */
  fetch('/api/models')
    .then((r) => r.json())
    .then((d) => {
      if (d?.active_model) {
        document.getElementById('active-model-name').textContent = d.active_model;
        const fbCount = (d.all_models ? d.all_models.length : 1) - 1;
        document.getElementById('fallback-count-badge').textContent = fbCount > 0 ? `(+${fbCount})` : '';
      }
    })
    .catch(() => { document.getElementById('active-model-name').textContent = 'Local Engines Only'; });

  GraphCtrl.init();
  fetchTelemetry();
  state.telemetryTimer = setInterval(() => {
    if (!document.hidden) fetchTelemetry();
  }, 5000);
})();
