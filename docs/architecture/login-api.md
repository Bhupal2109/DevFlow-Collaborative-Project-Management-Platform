# Login API

`POST /api/v1/auth/login` authenticates a user with an email address and password.

## Request

```http
POST /api/v1/auth/login
Content-Type: application/json
```

```json
{
  "email": "user@example.com",
  "password": "your-password"
}
```

Email is trimmed and matched case-insensitively. Password whitespace is preserved. Both fields are required; malformed email addresses and password inputs over 72 UTF-8 bytes are rejected with HTTP 400.

## Success

HTTP `200`:

```json
{
  "success": true,
  "message": "Login successful",
  "data": {
    "token": "<signed-jwt>",
    "user": {
      "id": "<user-id>",
      "name": "Example User",
      "email": "user@example.com"
    }
  }
}
```

The JWT is signed with HS256 using `JWT_SECRET` and expires according to `JWT_EXPIRES_IN`. Send it on protected requests as `Authorization: Bearer <token>`. Password hashes are never returned.

## Errors

Invalid input (HTTP `400`):

```json
{
  "success": false,
  "message": "Validation failed",
  "errors": [{ "field": "body.email", "message": "Invalid email", "code": "invalid_string" }]
}
```

An unknown email, incorrect password, or deactivated account has the same HTTP `401` response:

```json
{ "success": false, "message": "Invalid email or password" }
```

Database and token signing failures use the shared error handler and return HTTP `500`; production responses do not expose internal details.
