import { z } from 'zod';
import { validateRequest } from './validate-request.js';

const loginBodySchema = z.object({
  email: z.string().trim().email().max(254).transform((email) => email.toLowerCase()),
  password: z.string().min(1).refine((password) => Buffer.byteLength(password, 'utf8') <= 72, {
    message: 'must be at most 72 bytes'
  })
});

export const validateLoginRequest = validateRequest({ body: loginBodySchema });
