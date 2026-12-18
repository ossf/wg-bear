/* Dependency-free checks for the static site. Run with: node --test website/tests/site.test.mjs */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const siteDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const html = readFileSync(join(siteDir, 'index.html'), 'utf8');

const attrValues = (name) =>
  [...html.matchAll(new RegExp(`\\b${name}="([^"]*)"`, 'g'))].map((match) => match[1]);
const ids = attrValues('id');

test('index.html has the expected document structure', () => {
  assert.match(html, /^<!DOCTYPE html>/i, 'missing <!DOCTYPE html>');
  assert.match(html, /<html lang="[^"]+">/, 'missing lang on <html>');
  assert.match(html, /<meta charset="[^"]+">/, 'missing charset meta');
  assert.match(html, /<meta name="viewport"/, 'missing viewport meta');
  assert.match(html, /<meta name="description"/, 'missing description meta');
  assert.match(html, /<title>[^<]+<\/title>/, 'missing <title>');

  const h1Count = (html.match(/<h1\b/g) ?? []).length;
  assert.equal(h1Count, 1, `expected exactly one <h1>, found ${h1Count}`);

  for (const img of html.match(/<img\b[^>]*>/g) ?? []) {
    assert.match(img, /\balt="/, `image without alt text: ${img}`);
  }
});

test('every local asset referenced by index.html exists', () => {
  const local = attrValues('href')
    .concat(attrValues('src'))
    .filter((value) => value && !/^(#|https?:|mailto:|data:|\/\/)/.test(value));

  assert.ok(local.length > 0, 'expected at least one local asset reference');

  for (const value of local) {
    const path = value.split(/[?#]/)[0];
    assert.ok(existsSync(join(siteDir, path)), `referenced file is missing: ${path}`);
  }
});

test('in-page links point at existing ids and ids are unique', () => {
  const duplicates = ids.filter((id, index) => ids.indexOf(id) !== index);
  assert.deepEqual(duplicates, [], `duplicate ids: ${duplicates.join(', ')}`);

  const anchors = attrValues('href')
    .filter((value) => value.startsWith('#'))
    .map((value) => value.slice(1));

  assert.ok(anchors.length > 0, 'expected at least one in-page link');

  for (const anchor of anchors) {
    assert.ok(ids.includes(anchor), `in-page link target is missing: #${anchor}`);
  }
});

test('script.js is valid JavaScript', () => {
  execFileSync(process.execPath, ['--check', join(siteDir, 'script.js')]);
});
