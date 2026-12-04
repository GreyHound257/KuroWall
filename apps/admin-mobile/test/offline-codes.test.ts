import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { generateOfflineUnlockCode as generateMobileCode } from '../src/lib/offline-codes.ts';
import { generateOfflineUnlockCode as generateApiCode } from '../../api/src/security/crypto.ts';

test('KuroWall Admin offline code generator matches KuroWall Core HMAC-SHA256 output', () => {
  const secretHex = crypto.randomBytes(32).toString('hex');
  const deviceId = '6b9f74e8-0f5a-4d3b-9c88-112233445566';
  const ts = 1_760_000_123_000;

  const mobile = generateMobileCode(secretHex, deviceId, ts);
  const api = generateApiCode(secretHex, deviceId, ts);

  assert.equal(mobile.code.length, 8);
  assert.equal(mobile.code, api);
  assert.ok(mobile.secondsRemaining > 0 && mobile.secondsRemaining <= 300);
});
