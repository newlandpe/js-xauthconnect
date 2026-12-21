# XAuthConnect for Node.js

[![CI](https://github.com/xauth-ecosystem/js-xauthconnect/actions/workflows/ci.yml/badge.svg)](https://github.com/xauth-ecosystem/js-xauthconnect/actions/workflows/ci.yml)
[![License: CSSM Unlimited License v2.0](https://img.shields.io/badge/License-CSSM%20Unlimited%20License%20v2.0-blue.svg?logo=opensourceinitiative)](LICENSE)

TypeScript-first OpenID Connect (OIDC) / OAuth 2.0 client for integrating Node.js (>= 20) applications with [`xauthd`](https://github.com/xauth-ecosystem/xauthd) (formerly XAuthConnect). Built on top of [`openid-client`](https://github.com/panva/openid-client) v6.

## Features

- **OIDC Discovery & Manual Metadata:** Auto-discovers endpoints from `issuer/.well-known/openid-configuration` (with trailing-slash normalization) or accepts explicit `serverMetadata`.
- **Stateless Authorization Requests:** Each `createAuthorizationUrl()` call generates isolated `state`, PKCE `codeVerifier` (`S256`), and OIDC `nonce` values safe for concurrent users.
- **ID Token Verification:** Validates RS256 signatures via JWKS (`verifyIdTokenSignature`, enabled by default) along with `iss`, `aud`, and `nonce`.
- **Dynamic Custom Scopes:** Defaults to `['openid', 'profile']` and exposes custom plugin scopes (such as `economy:balance`) via `user.getScope()`.
- **Token Management:** Supports token refresh, introspection, and revocation using `application/x-www-form-urlencoded` client authentication matching `xauthd`.

## Installation

```bash
npm install js-xauthconnect openid-client
```

Requires **Node.js 20+**. The package ships as native ESM (`"type": "module"`).

## Getting Started

### 1. Configuration

```typescript
import { XAuthConnect } from 'js-xauthconnect';

const xauth = new XAuthConnect({
    // Public web.issuer_url of your xauthd server
    issuer: 'https://auth.example.com',
    clientId: 'your-client-id',
    clientSecret: 'your-client-secret',
    redirectUri: 'https://your-app.example.com/callback',
    scope: ['openid', 'profile', 'economy:balance'],
    // Set true only for local HTTP development against non-TLS xauthd
    // allowInsecureRequests: true,
});

await xauth.initialize();
```

If your `xauthd` discovery document is not reachable from the app at startup, pass `serverMetadata` explicitly to skip OIDC discovery:

```typescript
const xauth = new XAuthConnect({
    issuer: 'https://auth.example.com',
    clientId: 'your-client-id',
    clientSecret: 'your-client-secret',
    redirectUri: 'https://your-app.example.com/callback',
    serverMetadata: {
        issuer: 'https://auth.example.com',
        authorization_endpoint: 'https://auth.example.com/authorize',
        token_endpoint: 'https://auth.example.com/token',
        userinfo_endpoint: 'https://auth.example.com/user',
        introspection_endpoint: 'https://auth.example.com/introspect',
        revocation_endpoint: 'https://auth.example.com/revoke',
        jwks_uri: 'https://auth.example.com/jwks',
    },
});

await xauth.initialize();
```

### 2. Authorization Flow (Express Example)

Store `state`, `codeVerifier`, and `nonce` in the user's session for each login attempt — do not share them across requests.

```typescript
import express from 'express';
import session from 'express-session';
import { XAuthConnect } from 'js-xauthconnect';

const app = express();
app.use(
    session({
        secret: 'your-super-secret-key',
        resave: false,
        saveUninitialized: false,
    }),
);

const xauth = new XAuthConnect({
    issuer: 'https://auth.example.com',
    clientId: 'your-client-id',
    clientSecret: 'your-client-secret',
    redirectUri: 'https://your-app.example.com/callback',
    scope: ['openid', 'profile', 'economy:balance'],
});

await xauth.initialize();

// 1. Redirect user to xauthd
app.get('/login', async (req, res) => {
    const auth = await xauth.createAuthorizationUrl();
    (req.session as any).oauth = {
        state: auth.state,
        codeVerifier: auth.codeVerifier,
        nonce: auth.nonce,
    };
    res.redirect(auth.url);
});

// 2. Handle callback
app.get('/callback', async (req, res) => {
    const oauth = (req.session as any).oauth;
    if (!oauth) {
        res.status(400).send('Missing OAuth session state.');
        return;
    }
    delete (req.session as any).oauth;

    try {
        const tokens = await xauth.handleCallback(req.originalUrl, {
            codeVerifier: oauth.codeVerifier,
            expectedState: oauth.state,
            expectedNonce: oauth.nonce,
        });

        const user = await xauth.getUserInfo(tokens);

        res.json({
            id: user.getId(),
            nickname: user.getNickname(),
            balance: user.getScope('economy:balance'),
            claims: user.toJSON(),
        });
    } catch (err) {
        console.error(err);
        res.status(500).send('An error occurred during authentication.');
    }
});

app.listen(3000, () => {
    console.log('Server is running on http://localhost:3000');
});
```

## API

### `XAuthConnect`

- `new XAuthConnect(config)`: Creates a new client instance.
- `async initialize()`: Runs OIDC discovery (or applies `serverMetadata`) and returns the `openid-client` `Configuration`. **Must be called before other methods.**
- `getConfiguration()`: Returns the initialized `openid-client` `Configuration` for advanced usage.
- `async createAuthorizationUrl(options?)`: Returns `{ url, state, codeVerifier, nonce? }` for a single login attempt. Generates a random `nonce` automatically when `openid` is included in the requested scopes.
- `async handleCallback(callbackUrl, options)`: Exchanges the authorization code for tokens and validates `state`, PKCE `code_verifier`, `nonce`, and the RS256 `id_token` signature via JWKS.
- `async getUserInfo(tokensOrAccessToken, expectedSubject?)`: Fetches UserInfo claims (validating `sub` when a `TokenResponse` or `expectedSubject` is given) and returns an `XAuthConnectUser`.
- `async refreshToken(refreshToken, parameters?)`: Exchanges a refresh token for a new token response.
- `async introspectToken(token, tokenTypeHint?)`: Calls the introspection endpoint.
- `async revokeToken(token, tokenTypeHint?)`: Revokes an access or refresh token.

### `XAuthConnectUser`

- `getId()`: Returns the `sub` claim.
- `getNickname()`: Returns the player name using the fallback order `preferred_username` -> `name` -> `nickname` -> `sub`.
- `getScope(scope)`: Returns a custom plugin scope claim (e.g. `economy:balance`).
- `toJSON()`: Returns a shallow copy of all UserInfo claims.

## Development

```bash
npm run typecheck
npm run build
npm test
```

## Contributing

Contributions are welcome and appreciated! Here's how you can contribute:

1. Fork the project on GitHub.
2. Create your feature branch (`git checkout -b feature/AmazingFeature`).
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`).
4. Push to the branch (`git push origin feature/AmazingFeature`).
5. Open a Pull Request.

Please make sure to update tests as appropriate and adhere to the existing coding style.

## License

This library is licensed under the CSSM Unlimited License v2.0 (CSSM-ULv2). See the [LICENSE](LICENSE) file for details.
