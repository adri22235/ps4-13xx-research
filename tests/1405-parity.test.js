'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { compareModules } = require('../1405.js');

test('identical module files are reported as identical', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fw-parity-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const a = path.join(dir, 'reference.bin');
  const b = path.join(dir, 'candidate.bin');
  const bytes = Buffer.from([0, 1, 2, 3, 254, 255]);
  fs.writeFileSync(a, bytes);
  fs.writeFileSync(b, bytes);
  const result = compareModules(a, b);
  assert.equal(result.identical, true);
  assert.equal(result.sameSize, true);
  assert.equal(result.differingBytes, 0);
  assert.equal(result.reference.sha256, result.candidate.sha256);
});

test('different files report byte count and distinct hashes', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fw-parity-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const a = path.join(dir, 'reference.bin');
  const b = path.join(dir, 'candidate.bin');
  fs.writeFileSync(a, Buffer.from([1, 2, 3, 4]));
  fs.writeFileSync(b, Buffer.from([1, 9, 3, 8]));
  const result = compareModules(a, b);
  assert.equal(result.identical, false);
  assert.equal(result.sameSize, true);
  assert.equal(result.differingBytes, 2);
  assert.notEqual(result.reference.sha256, result.candidate.sha256);
});

test('different lengths are not treated as identical', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fw-parity-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const a = path.join(dir, 'reference.bin');
  const b = path.join(dir, 'candidate.bin');
  fs.writeFileSync(a, Buffer.from([1, 2, 3]));
  fs.writeFileSync(b, Buffer.from([1, 2, 3, 4]));
  const result = compareModules(a, b);
  assert.equal(result.identical, false);
  assert.equal(result.sameSize, false);
  assert.equal(result.differingBytes, null);
});
