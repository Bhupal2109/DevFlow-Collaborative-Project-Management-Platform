import { InvalidCredentialsError, authService as defaultAuthService } from '../services/auth.service.js';

export function createAuthController({ authService = defaultAuthService } = {}) {
  return {
    async login(req, res, next) {
      try {
        const result = await authService.login(req.validated.body);
        return res.status(200).json({
          success: true,
          message: 'Login successful',
          data: result
        });
      } catch (error) {
        if (error instanceof InvalidCredentialsError) {
          return res.status(401).json({ success: false, message: 'Invalid email or password' });
        }
        return next(error);
      }
    }
  };
}

export const authController = createAuthController();
