#!/usr/bin/env python3
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse


REPO_ROOT = Path(__file__).resolve().parent
OUT_DIR = REPO_ROOT / "out"
LOCAL_BG = REPO_ROOT / "assets" / "background.png"
# Optional user-specific fallback background is intentionally disabled
# to avoid environment-specific paths in repository code.
USER_BG = Path("")


def pick_background_path() -> Path:
    if LOCAL_BG.exists():
        return LOCAL_BG
    if USER_BG.exists():
        return USER_BG
    return Path("")


class Handler(BaseHTTPRequestHandler):
    def _json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _text(self, status: int, body: str, content_type: str = "text/html; charset=utf-8") -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/health":
            self._json(200, {"ok": True})
            return
        if path == "/api/files":
            files = []
            if OUT_DIR.exists():
                for p in sorted(OUT_DIR.glob("blk*.json")):
                    files.append(p.name)
            self._json(200, {"ok": True, "files": files})
            return
        if path == "/api/report":
            query = parse_qs(parsed.query)
            file_name = query.get("file", [""])[0]
            if not file_name or "/" in file_name or "\\" in file_name:
                self._json(400, {"ok": False, "error": "invalid_file"})
                return
            target = OUT_DIR / file_name
            if not target.exists():
                self._json(404, {"ok": False, "error": "not_found"})
                return
            try:
                payload = json.loads(target.read_text(encoding="utf-8"))
            except Exception:
                self._json(500, {"ok": False, "error": "invalid_json"})
                return
            self._json(200, {"ok": True, "report": payload})
            return
        if path == "/api/background":
            bg = pick_background_path()
            if bg and bg.exists():
                data = bg.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            self.send_response(404)
            self.end_headers()
            return
        if path == "/" or path == "/index.html":
            self._text(200, INDEX_HTML)
            return
        self._text(404, "Not found", "text/plain; charset=utf-8")

    def log_message(self, format: str, *args) -> None:
        return


INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Sherlock Chain Visualizer</title>
  <style>
    :root {
      --panel-bg: rgba(12, 14, 20, 0.84);
      --border: rgba(255,255,255,0.14);
      --text: #f2f4f8;
      --muted: #99a2b0;
      --accent: #66d9ff;
      --good: #70e28b;
      --warn: #ffd369;
      --bad: #ff7b7b;
      --chip: rgba(255,255,255,0.08);
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Inter, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      color: var(--text);
      background: radial-gradient(1200px 600px at 72% 50%, rgba(220,230,255,0.14), rgba(0,0,0,0) 48%), #050609;
      min-height: 100vh;
    }
    body.bg {
      background-image: linear-gradient(to right, rgba(3,5,8,0.92) 0%, rgba(3,5,8,0.90) 57%, rgba(3,5,8,0.56) 69%, rgba(3,5,8,0.22) 100%), url('/api/background');
      background-size: cover;
      background-position: center;
    }
    .shell {
      min-height: 100vh;
      display: grid;
      grid-template-columns: minmax(360px, 40%) 1fr;
      align-items: stretch;
    }
    .left-panel {
      backdrop-filter: blur(8px);
      background: linear-gradient(180deg, rgba(8, 11, 18, 0.9), rgba(8, 11, 18, 0.78));
      border-right: 1px solid var(--border);
      box-shadow: 0 0 30px rgba(0, 0, 0, 0.38);
      padding: 18px;
      display: flex;
      flex-direction: column;
      gap: 12px;
      max-height: 100vh;
      overflow: hidden;
    }
    .right-empty {
      /* Keep right side fully clear to preserve the artwork area. */
      position: relative;
    }
    .brand {
      border: 1px solid var(--border);
      border-radius: 14px;
      background: linear-gradient(160deg, rgba(255,255,255,0.06), rgba(255,255,255,0.02));
      padding: 12px;
    }
    .brand h1 {
      margin: 0;
      font-size: 18px;
      letter-spacing: 0.02em;
    }
    .brand p {
      margin: 4px 0 0;
      color: var(--muted);
      font-size: 12px;
    }
    .controls, .stats, .tx-list, .tx-detail {
      border: 1px solid var(--border);
      border-radius: 12px;
      background: rgba(255,255,255,0.04);
      padding: 12px;
    }
    .how-it-works {
      border: 1px solid var(--border);
      border-radius: 12px;
      background: rgba(255,255,255,0.03);
      padding: 12px;
    }
    .how-it-works.floating {
      position: absolute;
      left: 18px;
      bottom: 22px;
      width: min(340px, calc(100% - 36px));
      max-height: 52vh;
      overflow: auto;
      backdrop-filter: blur(5px);
      background: rgba(8, 11, 18, 0.72);
    }
    .controls h2, .stats h2, .tx-list h2, .tx-detail h2 {
      margin: 0 0 10px;
      font-size: 14px;
      color: var(--muted);
      letter-spacing: 0.02em;
      text-transform: uppercase;
    }
    .how-it-works h2 {
      margin: 0;
      font-size: 14px;
      color: var(--muted);
      letter-spacing: 0.02em;
      text-transform: uppercase;
    }
    select, input {
      width: 100%;
      margin: 6px 0;
      border: 1px solid var(--border);
      color: var(--text);
      background: #121621;
      border-radius: 8px;
      padding: 8px 10px;
    }
    .stats-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 10px;
      margin-bottom: 8px;
    }
    .stat-tile {
      border: 1px solid var(--border);
      border-radius: 10px;
      background: rgba(255,255,255,0.03);
      padding: 10px;
    }
    .stat-label {
      font-size: 11px;
      color: var(--muted);
      letter-spacing: .05em;
      text-transform: uppercase;
    }
    .stat-value {
      margin-top: 4px;
      font-size: 24px;
      font-weight: 700;
      line-height: 1.05;
      color: #f6f8ff;
    }
    .chip {
      display: inline-block;
      border-radius: 999px;
      padding: 4px 10px;
      margin: 3px;
      font-size: 12px;
      background: var(--chip);
      border: 1px solid var(--border);
    }
    .chip:hover {
      border-color: rgba(140, 200, 255, 0.45);
      background: rgba(102, 217, 255, 0.12);
    }
    .tx-list {
      flex: 1;
      overflow: auto;
    }
    .tx-meta {
      font-size: 12px;
      color: var(--muted);
      margin-bottom: 8px;
    }
    .tx-item {
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 10px;
      margin-bottom: 8px;
      cursor: pointer;
      font-size: 12px;
      background: rgba(0,0,0,0.2);
      transition: border-color .12s ease, transform .12s ease, background .12s ease;
    }
    .tx-item:hover {
      border-color: var(--accent);
      background: rgba(40,55,80,0.24);
      transform: translateY(-1px);
    }
    .tx-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 6px;
    }
    .tx-id {
      font-weight: 700;
      letter-spacing: 0.02em;
      color: #dce7ff;
    }
    .class-badge {
      border-radius: 999px;
      border: 1px solid var(--border);
      padding: 2px 8px;
      font-size: 11px;
      white-space: nowrap;
      text-transform: capitalize;
    }
    .class-badge.coinjoin { color: var(--bad); background: rgba(255,123,123,0.1); }
    .class-badge.consolidation { color: var(--warn); background: rgba(255,211,105,0.12); }
    .class-badge.self_transfer { color: var(--good); background: rgba(112,226,139,0.12); }
    .class-badge.simple_payment { color: #9dc8ff; background: rgba(157,200,255,0.12); }
    .class-badge.batch_payment { color: #d7b6ff; background: rgba(215,182,255,0.14); }
    .class-badge.unknown { color: var(--muted); background: rgba(255,255,255,0.06); }
    .tx-fired {
      color: #b9c7e7;
      line-height: 1.35;
    }
    .tx-fired strong {
      color: #eef3ff;
      font-weight: 600;
    }
    pre {
      margin: 0;
      white-space: pre-wrap;
      font-size: 12px;
      color: #dbe2ef;
    }
    .modal-overlay {
      position: fixed;
      inset: 0;
      background: rgba(2, 4, 8, 0.72);
      backdrop-filter: blur(4px);
      display: none;
      align-items: center;
      justify-content: center;
      z-index: 1000;
      padding: 18px;
    }
    .modal-overlay.open {
      display: flex;
    }
    .modal {
      width: min(960px, 94vw);
      max-height: 86vh;
      border: 1px solid var(--border);
      border-radius: 14px;
      background: rgba(10, 14, 22, 0.96);
      box-shadow: 0 30px 80px rgba(0, 0, 0, 0.5);
      overflow: hidden;
      display: grid;
      grid-template-rows: auto 1fr;
    }
    .modal-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      border-bottom: 1px solid var(--border);
      padding: 12px 14px;
      background: rgba(255,255,255,0.03);
    }
    .modal-title {
      font-size: 13px;
      color: var(--muted);
      letter-spacing: 0.03em;
      text-transform: uppercase;
    }
    .modal-close {
      border: 1px solid var(--border);
      border-radius: 8px;
      background: rgba(255,255,255,0.04);
      color: var(--text);
      padding: 6px 10px;
      font-size: 12px;
      cursor: pointer;
    }
    .modal-close:hover {
      border-color: rgba(140, 200, 255, 0.45);
      background: rgba(102, 217, 255, 0.12);
    }
    .modal-body {
      padding: 14px;
      overflow: auto;
    }
    .modal-body pre {
      font-size: 12px;
      line-height: 1.45;
    }
    .flow {
      margin: 10px 0 0;
      padding: 0;
      list-style: none;
      display: grid;
      gap: 8px;
    }
    .flow li {
      display: grid;
      grid-template-columns: 20px 1fr;
      gap: 8px;
      align-items: start;
      font-size: 12px;
      color: #d5ddf0;
      line-height: 1.4;
    }
    .flow i {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 20px;
      height: 20px;
      border-radius: 999px;
      border: 1px solid var(--border);
      background: rgba(102, 217, 255, 0.08);
      color: #bfeeff;
      font-style: normal;
      font-size: 11px;
      font-weight: 700;
    }
    .legend {
      margin-top: 10px;
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }
    .legend .class-badge {
      font-size: 10px;
    }
    details.ui-guide {
      margin-top: 10px;
      border-top: 1px dashed rgba(255,255,255,0.16);
      padding-top: 10px;
    }
    details.ui-guide summary {
      cursor: pointer;
      color: #d8e0f5;
      font-size: 12px;
      user-select: none;
    }
    .ui-note {
      margin-top: 8px;
      font-size: 12px;
      color: var(--muted);
      line-height: 1.45;
    }
    @media (max-width: 1040px) {
      .shell { grid-template-columns: 1fr; }
      .right-empty {
        display: block;
        padding: 0 14px 14px;
      }
      .left-panel { border-right: none; max-height: none; min-height: 100vh; }
      .how-it-works.floating {
        position: static;
        width: auto;
        max-height: none;
      }
    }
  </style>
</head>
<body>
  <div class="shell">
    <aside class="left-panel">
      <section class="brand">
        <h1>Sherlock Visualizer</h1>
        <p>Explore chain-analysis signals block by block.</p>
      </section>

      <section class="controls">
        <h2>Data Selection</h2>
        <select id="fileSelect"></select>
        <select id="blockSelect"></select>
        <input id="filterInput" placeholder="Filter by txid / classification / heuristic" />
      </section>

      <section class="stats">
        <h2>Block Summary</h2>
        <div id="statsGrid" class="stats-grid"></div>
        <div id="heuristicChips"></div>
      </section>

      <section class="tx-list">
        <h2>Transactions</h2>
        <div id="txMeta" class="tx-meta"></div>
        <div id="txList"></div>
      </section>

      <section class="tx-detail">
        <h2>Transaction Details</h2>
        <pre id="txDetail">Click any transaction card to open details in a centered popup.</pre>
      </section>

    </aside>
    <div class="right-empty">
      <section class="how-it-works floating">
        <h2>How It Works</h2>
        <ul class="flow">
          <li><i>1</i><span>Load a block file and select a specific block from the dropdown.</span></li>
          <li><i>2</i><span>Review block-level signals: flagged count, fee pressure, and active heuristics.</span></li>
          <li><i>3</i><span>Filter transactions by txid, classification, or a heuristic keyword.</span></li>
          <li><i>4</i><span>Click any transaction card to inspect its full heuristic object.</span></li>
        </ul>
        <div class="legend">
          <span class="class-badge coinjoin">coinjoin</span>
          <span class="class-badge consolidation">consolidation</span>
          <span class="class-badge self_transfer">self transfer</span>
          <span class="class-badge simple_payment">simple payment</span>
          <span class="class-badge batch_payment">batch payment</span>
          <span class="class-badge unknown">unknown</span>
        </div>
        <details class="ui-guide">
          <summary>What is considered a flagged transaction?</summary>
          <div class="ui-note">A transaction is flagged when at least one heuristic reports <code>detected: true</code>. This helps you quickly focus on higher-signal activity first.</div>
        </details>
      </section>
    </div>
  </div>
  <div id="txModalOverlay" class="modal-overlay" role="dialog" aria-modal="true" aria-labelledby="txModalTitle">
    <div class="modal">
      <div class="modal-header">
        <div id="txModalTitle" class="modal-title">Transaction Details</div>
        <button id="txModalClose" class="modal-close" type="button">Close</button>
      </div>
      <div class="modal-body">
        <pre id="txModalBody"></pre>
      </div>
    </div>
  </div>

  <script>
    let report = null;
    let currentBlock = null;

    const fileSelect = document.getElementById('fileSelect');
    const blockSelect = document.getElementById('blockSelect');
    const filterInput = document.getElementById('filterInput');
    const txList = document.getElementById('txList');
    const txMeta = document.getElementById('txMeta');
    const txDetail = document.getElementById('txDetail');
    const txModalOverlay = document.getElementById('txModalOverlay');
    const txModalBody = document.getElementById('txModalBody');
    const txModalClose = document.getElementById('txModalClose');
    const statsGrid = document.getElementById('statsGrid');
    const heuristicChips = document.getElementById('heuristicChips');

    function openTxModal(tx) {
      txModalBody.textContent = JSON.stringify(tx, null, 2);
      txModalOverlay.classList.add('open');
    }

    function closeTxModal() {
      txModalOverlay.classList.remove('open');
    }

    fetch('/api/background').then(r => {
      if (r.ok) document.body.classList.add('bg');
    }).catch(() => {});

    async function loadFiles() {
      const res = await fetch('/api/files');
      const data = await res.json();
      fileSelect.innerHTML = '';
      if (!data.files || !data.files.length) {
        fileSelect.innerHTML = '<option>No out/*.json files found</option>';
        return;
      }
      for (const f of data.files) {
        const opt = document.createElement('option');
        opt.value = f;
        opt.textContent = f;
        fileSelect.appendChild(opt);
      }
      await loadReport(fileSelect.value);
    }

    async function loadReport(file) {
      const res = await fetch('/api/report?file=' + encodeURIComponent(file));
      const data = await res.json();
      report = data.report;
      blockSelect.innerHTML = '';
      report.blocks.forEach((b, i) => {
        const opt = document.createElement('option');
        opt.value = i;
        opt.textContent = `Block #${i + 1} - h:${b.block_height} - tx:${b.tx_count}`;
        blockSelect.appendChild(opt);
      });
      selectBlock(0);
    }

    function selectBlock(index) {
      currentBlock = report.blocks[index];
      const s = currentBlock.analysis_summary;
      statsGrid.innerHTML = `
        <div class="stat-tile">
          <div class="stat-label">Height</div>
          <div class="stat-value">${currentBlock.block_height}</div>
        </div>
        <div class="stat-tile">
          <div class="stat-label">Transactions</div>
          <div class="stat-value">${currentBlock.tx_count}</div>
        </div>
        <div class="stat-tile">
          <div class="stat-label">Flagged</div>
          <div class="stat-value">${s.flagged_transactions}</div>
        </div>
        <div class="stat-tile">
          <div class="stat-label">Fee median (sat/vB)</div>
          <div class="stat-value">${s.fee_rate_stats.median_sat_vb}</div>
        </div>
      `;
      heuristicChips.innerHTML = '';
      s.heuristics_applied.forEach(h => {
        const span = document.createElement('span');
        span.className = 'chip';
        span.textContent = h;
        heuristicChips.appendChild(span);
      });
      renderTxs();
    }

    function renderTxs() {
      const q = filterInput.value.trim().toLowerCase();
      txList.innerHTML = '';
      const txs = currentBlock.transactions.filter(tx => {
        if (!q) return true;
        if (tx.txid.includes(q)) return true;
        if (tx.classification.includes(q)) return true;
        return Object.entries(tx.heuristics).some(([k, v]) => k.includes(q) && v.detected);
      });
      txMeta.textContent = `${txs.length} transactions shown`;
      txs.forEach(tx => {
        const fired = Object.entries(tx.heuristics).filter(([_, v]) => v.detected).map(([k]) => k);
        const div = document.createElement('div');
        div.className = "tx-item";
        div.innerHTML = `
          <div class="tx-head">
            <span class="tx-id">${tx.txid.slice(0, 14)}...${tx.txid.slice(-10)}</span>
            <span class="class-badge ${tx.classification}">${tx.classification.replace('_', ' ')}</span>
          </div>
          <div class="tx-fired"><strong>Heuristics:</strong> ${fired.length ? fired.join(', ') : 'none'}</div>
        `;
        div.onclick = () => {
          txDetail.textContent = `Opened details for ${tx.txid.slice(0, 12)}... in popup`;
          openTxModal(tx);
        };
        txList.appendChild(div);
      });
    }

    txModalClose.addEventListener('click', closeTxModal);
    txModalOverlay.addEventListener('click', (e) => {
      if (e.target === txModalOverlay) closeTxModal();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && txModalOverlay.classList.contains('open')) {
        closeTxModal();
      }
    });

    fileSelect.addEventListener('change', () => loadReport(fileSelect.value));
    blockSelect.addEventListener('change', () => selectBlock(Number(blockSelect.value)));
    filterInput.addEventListener('input', renderTxs);
    loadFiles();
  </script>
</body>
</html>
"""


def main() -> int:
    port_raw = os.getenv("PORT", "3000")
    try:
        port = int(port_raw)
    except ValueError:
        print("Invalid PORT; expected integer", file=sys.stderr)
        return 1
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"http://127.0.0.1:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
