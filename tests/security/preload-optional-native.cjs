'use strict';

/**
 * Test-only stand-in for optional native modules the Seed clients load
 * before they open TLS. The HTTPS call itself is the real script code.
 */

const fs = require('fs');
const Module = require('module');
const path = require('path');

const originalRequire = Module.prototype.require;
Module.prototype.require = function (id) {
  if (typeof id === 'string' && id.endsWith(`${path.sep}ruvector_cnn_wasm.js`)) {
    return {
      default: async () => {},
      EmbedderConfig: class EmbedderConfig {},
      WasmCnnEmbedder: class WasmCnnEmbedder {
        extract() {
          return new Float32Array(128);
        }
        cosine_similarity() {
          return 0;
        }
      },
    };
  }
  if (typeof id === 'string' && id.includes(`${path.sep}ruvllm${path.sep}`)) {
    const ctor = class {};
    const fn = () => 0;
    return new Proxy({}, {
      get(_target, prop) {
        if (prop === '__esModule') return true;
        if (prop === 'then') return undefined;
        return typeof prop === 'string' && /[A-Z]/.test(prop[0]) ? ctor : fn;
      },
    });
  }
  return originalRequire.apply(this, arguments);
};

const originalReadFileSync = fs.readFileSync;
fs.readFileSync = function (filePath, ...args) {
  if (String(filePath).endsWith('ruvector_cnn_wasm_bg.wasm')) {
    return Buffer.alloc(0);
  }
  return originalReadFileSync.call(this, filePath, ...args);
};
