import { Router } from 'express';
import { authController } from '../controllers/auth.controller.js';
import { validateLoginRequest } from '../middleware/auth-validation.js';

const router = Router();
router.post('/login', validateLoginRequest, authController.login);
export default router;
