import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import { prisma as defaultPrisma } from '../config/database.js';

export class InvalidCredentialsError extends Error {
  constructor() {
    super('Invalid email or password');
    this.name = 'InvalidCredentialsError';
    this.statusCode = 401;
  }
}

function internalAuthError() {
  const error = new Error('Unable to authenticate at this time');
  error.statusCode = 500;
  return error;
}

export function createAuthService({
  db = defaultPrisma,
  comparePassword = bcrypt.compare,
  signToken = jwt.sign,
  getConfig = () => ({ secret: process.env.JWT_SECRET, expiresIn: process.env.JWT_EXPIRES_IN || '1d' })
} = {}) {
  return {
    async login({ email, password }) {
      const user = await db.user.findUnique({
        where: { email },
        select: { id: true, name: true, email: true, passwordHash: true, isActive: true }
      });

      if (!user || user.isActive === false) throw new InvalidCredentialsError();

      let passwordMatches;
      try {
        passwordMatches = await comparePassword(password, user.passwordHash);
      } catch {
        // A malformed stored hash is an internal data problem, not a credential response.
        throw internalAuthError();
      }
      if (!passwordMatches) throw new InvalidCredentialsError();

      const { secret, expiresIn } = getConfig();
      try {
        const token = signToken({ sub: user.id }, secret, { algorithm: 'HS256', expiresIn });
        return {
          token,
          user: { id: user.id, name: user.name, email: user.email }
        };
      } catch {
        throw internalAuthError();
      }
    }
  };
}

export const authService = createAuthService();
