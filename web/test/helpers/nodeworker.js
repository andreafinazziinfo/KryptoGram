'use strict';
// Adattatore: espone un worker_threads di Node con l'interfaccia dei Web Worker usata da kdf-client.js
// (postMessage, onmessage({data}), onerror, terminate). Esegue il VERO web/kdf-worker.js.
const path = require('node:path');
const { Worker } = require('node:worker_threads');

const WORKER_PATH = path.join(__dirname, '..', '..', 'kdf-worker.js');

class NodeWebWorker {
  constructor(file = WORKER_PATH) {
    this.onmessage = null;
    this.onerror = null;
    this.w = new Worker(file);
    this.w.on('message', (data) => { if (this.onmessage) this.onmessage({ data }); });
    this.w.on('error', (error) => { if (this.onerror) this.onerror({ error, message: String(error && error.message), preventDefault() {} }); });
  }
  postMessage(msg) { this.w.postMessage(msg); }
  terminate() { return this.w.terminate(); }
}

module.exports = { NodeWebWorker, WORKER_PATH };
