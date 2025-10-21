# XAuthConnect for Node.js

[![License: CSSM Unlimited License v2.0](https://img.shields.io/badge/License-CSSM%20Unlimited%20License%20v2.0-blue.svg?logo=opensourceinitiative)](LICENSE)

Modern, secure, and easy-to-use OpenID Connect (OIDC) client for integrating your Node.js applications with an XAuthConnect identity provider. Built with TypeScript and powered by the robust `panva/openid-client` library, this package provides a seamless and secure way to implement "Login with XAuthConnect".

This library uses OIDC Discovery to automatically find the necessary endpoints from a single `issuer` URL, simplifying your configuration.

## Why use this library?

- **Simple & Modern:** A clean, promise-based API that makes OIDC easy. Just provide your issuer URL, and the library handles the rest.
- **Secure by Default:** Implements the Authorization Code Flow with PKCE for enhanced security.
- **TypeScript Ready:** Fully typed for a better developer experience and fewer bugs.
- **Extensible:** Built on top of `panva/openid-client`, so you can always access the underlying client for advanced use cases.

## Installation

```bash
npm install js-xauthconnect openid-client
```

## Getting Started

### 1. Configuration

Create a configuration object. You only need to provide the `issuer` URL for your XAuthConnect server, and the library will discover the rest of the endpoints.

```typescript
import { XAuthConnect, XAuthConnectConfig } from 'js-xauthconnect';

const config: XAuthConnectConfig = {
    // The issuer URL is the base URL of your XAuthConnect server
    // The library will look for the OIDC discovery document at `/.well-known/openid-configuration`
    issuer: 'http://xauth-server.com/xauth', 
    clientId: 'your-client-id',
    clientSecret: 'your-client-secret',
    redirectUri: 'https://your-redirect-uri.com',
    scope: 'openid profile email',
};

const xauth = new XAuthConnect(config);
```

### 2. Authorization Flow

Here is a basic example using Express and `express-session`.

```typescript
import express from 'express';
import session from 'express-session';
import { generators } from 'openid-client';

const app = express();

app.use(session({
  secret: 'your-super-secret-key',
  resave: false,
  saveUninitialized: true,
}));

// Initialize the client once when your application starts
xauth.initialize().catch(console.error);

// 1. Redirect to the authorization server
app.get('/login', (req, res) => {
    const state = generators.random();
    (req.session as any).state = state;
    const authUrl = xauth.getAuthorizationUrl(state);
    res.redirect(authUrl);
});

// 2. Handle the callback
app.get('/callback', async (req, res) => {
    const state = (req.session as any).state;

    try {
        // 3. Exchange code for tokens
        const tokenSet = await xauth.handleCallback(req.originalUrl, state);

        // 4. Get user info
        const userInfo = await xauth.getUserInfo(tokenSet);
        const user = xauth.createResourceOwner(userInfo, tokenSet);

        res.send(`<h1>Welcome, ${user.getNickname()}</h1><pre>${JSON.stringify(user.toArray(), null, 2)}</pre>`);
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

(See the source code for full method signatures and types)

- `new XAuthConnect(config)`: Creates a new client instance.
- `async initialize()`: Discovers the OIDC issuer and initializes the client. **Must be called before any other methods.**
- `getAuthorizationUrl(state)`: Returns the authorization URL.
- `async handleCallback(url, state)`: Handles the callback and returns a `TokenSet`.
- `async getUserInfo(tokenSet)`: Fetches user info.
- `createResourceOwner(userInfo, tokenSet)`: Creates a `XAuthConnectUser` instance.
- `async introspectToken(token)`: Introspects a token.
- `async revokeToken(token)`: Revokes a token.
- `async refreshToken(tokenSet)`: Refreshes an access token.
- `getEndSessionUrl(idTokenHint)`: Returns the logout URL.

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
