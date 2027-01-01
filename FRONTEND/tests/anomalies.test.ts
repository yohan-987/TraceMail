import test from 'node:test';
import assert from 'node:assert/strict';
import { splitAnomalies, isDisplayNameAnomaly } from '../src/lib/anomalies';

const list = [
  { type: 'spf_fail', message: 'SPF failed' },
  { type: 'display_name_brand_impersonation', message: 'Looks like a brand' },
  { type: 'reply_to_mismatch', message: 'Reply-To differs' },
  { type: 'message_id_missing', message: 'No Message-ID' },
  { message: 'untyped' },
];

test('splitAnomalies separates identity from technical anomalies', () => {
  const { identity, technical } = splitAnomalies(list);
  assert.deepEqual(identity.map((a) => a.type), ['display_name_brand_impersonation', 'reply_to_mismatch']);
  assert.deepEqual(technical.map((a) => a.message), ['SPF failed', 'No Message-ID', 'untyped']);
});

test('only display_name_* anomalies mark the display name', () => {
  assert.equal(isDisplayNameAnomaly(list[0]), false);
  assert.equal(isDisplayNameAnomaly(list[1]), true);
  assert.equal(isDisplayNameAnomaly(list[2]), false);
});
