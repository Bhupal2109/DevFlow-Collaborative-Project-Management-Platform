import test from 'node:test';
import assert from 'node:assert/strict';
import { createAuthService, InvalidCredentialsError } from './auth.service.js';

const user = {
  id: 'user-1', name: 'A User', email: 'a@example.com', passwordHash: '$2b$12$hash', isActive: true
};

function setup({ foundUser = user, matches = true, config = { secret: 'test-secret', expiresIn: '45m' },
  findError, compareError, signError } = {}) {
  const calls = {};
  const service = createAuthService({
    db: { user: { findUnique: async (args) => {
      calls.query = args;
      if (findError) throw findError;
      return foundUser;
    } } },
    comparePassword: async (...args) => {
      calls.compare = args;
      if (compareError) throw compareError;
      return matches;
    },
    signToken: (...args) => {
      calls.sign = args;
      if (signError) throw signError;
      return 'signed-token';
    },
    getConfig: () => config
  });
  return { service, calls };
}

test('login verifies password and signs an HS256 token with configured expiry', async () => {
  const { service, calls } = setup();
  const result = await service.login({ email: 'a@example.com', password: 'correct' });

  assert.deepEqual(calls.query.where, { email: 'a@example.com' });
  assert.deepEqual(calls.compare, ['correct', user.passwordHash]);
  assert.deepEqual(calls.sign, [{ sub: user.id }, 'test-secret', { algorithm: 'HS256', expiresIn: '45m' }]);
  assert.deepEqual(result, { token: 'signed-token', user: { id: user.id, name: user.name, email: user.email } });
  assert.equal(JSON.stringify(result).includes(user.passwordHash), false);
});

test('login rejects a missing user and incorrect password with the same error', async () => {
  const missing = setup({ foundUser: null });
  const wrong = setup({ matches: false });
  await assert.rejects(missing.service.login({ email: 'a@example.com', password: 'x' }), InvalidCredentialsError);
  await assert.rejects(wrong.service.login({ email: 'a@example.com', password: 'x' }), InvalidCredentialsError);
  assert.equal(missing.calls.compare, undefined);
});

test('login rejects deactivated users', async () => {
  const { service } = setup({ foundUser: { ...user, isActive: false } });
  await assert.rejects(service.login({ email: 'a@example.com', password: 'correct' }), InvalidCredentialsError);
});

test('database failures propagate to shared error handling', async () => {
  const { service } = setup({ findError: new Error('database unavailable') });
  await assert.rejects(service.login({ email: 'a@example.com', password: 'x' }), /database unavailable/);
});

test('password compare and token signing failures become generic server errors', async () => {
  const compare = setup({ compareError: new Error('invalid hash') });
  const signing = setup({ signError: new Error('secret detail') });
  await assert.rejects(compare.service.login({ email: 'a@example.com', password: 'x' }), (error) => error.statusCode === 500);
  await assert.rejects(signing.service.login({ email: 'a@example.com', password: 'correct' }), (error) => {
    assert.equal(error.statusCode, 500);
    assert.equal(error.message.includes('secret detail'), false);
    return true;
  });
});
