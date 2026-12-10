import test from 'node:test';
import assert from 'node:assert/strict';
import { validateLoginRequest } from './auth-validation.js';

function run(body) {
  const req = { body };
  const res = {
    statusCode: 200,
    status(code) { this.statusCode = code; return this; },
    json(value) { this.body = value; return this; }
  };
  let nextCalled = false;
  validateLoginRequest(req, res, () => { nextCalled = true; });
  return { req, res, nextCalled };
}

test('login validation requires email and password and normalizes email', () => {
  for (const body of [{ password: 'x' }, { email: 'a@example.com' }, { email: 'bad', password: 'x' }]) {
    const result = run(body);
    assert.equal(result.res.statusCode, 400);
    assert.equal(result.res.body.success, false);
    assert.equal(result.nextCalled, false);
  }
  const valid = run({ email: '  A@Example.com ', password: ' pass ' });
  assert.equal(valid.nextCalled, true);
  assert.deepEqual(valid.req.validated.body, { email: 'a@example.com', password: ' pass ' });
});

test('login validation rejects bcrypt inputs longer than 72 bytes', () => {
  const result = run({ email: 'a@example.com', password: 'x'.repeat(73) });
  assert.equal(result.res.statusCode, 400);
});
