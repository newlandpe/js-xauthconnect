import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createSign, generateKeyPairSync, type KeyObject } from 'node:crypto';
import { XAuthConnect, type CustomFetch, type ServerMetadata } from '../src/index.js';

const ISSUER = 'https://auth.example.com';
const CLIENT_ID = 'test-client-id';
const CLIENT_SECRET = 'test-client-secret';
const REDIRECT_URI = 'https://app.example.com/callback';

interface MockServerOptions {
    issuer?: string;
    signingKey?: KeyObject;
    signingKid?: string;
    userSub?: string;
    omitIdToken?: boolean;
}

function base64Url(input: Buffer | string): string {
    return Buffer.from(input).toString('base64url');
}

function signIdToken(
    privateKey: KeyObject,
    payload: Record<string, unknown>,
    kid = 'default',
): string {
    const header = base64Url(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid }));
    const body = base64Url(JSON.stringify(payload));
    const signingInput = `${header}.${body}`;
    const signer = createSign('RSA-SHA256');
    signer.update(signingInput);
    signer.end();
    const signature = signer.sign(privateKey).toString('base64url');
    return `${signingInput}.${signature}`;
}

function generateRsaPair(): { privateKey: KeyObject; publicJwk: Record<string, unknown> } {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const exported = publicKey.export({ format: 'jwk' });
    return {
        privateKey,
        publicJwk: {
            ...exported,
            alg: 'RS256',
            use: 'sig',
            kid: 'default',
        },
    };
}

function getHeader(headers: Record<string, string>, name: string): string | undefined {
    const target = name.toLowerCase();
    for (const [key, value] of Object.entries(headers)) {
        if (key.toLowerCase() === target) {
            return value;
        }
    }
    return undefined;
}

function parseFormBody(body: unknown): URLSearchParams {
    if (body instanceof URLSearchParams) {
        return body;
    }
    if (typeof body === 'string') {
        return new URLSearchParams(body);
    }
    if (body instanceof Uint8Array) {
        return new URLSearchParams(Buffer.from(body).toString('utf8'));
    }
    return new URLSearchParams();
}

function jsonResponse(data: unknown, status = 200): Response {
    return new Response(JSON.stringify(data), {
        status,
        headers: { 'content-type': 'application/json' },
    });
}

function createMockXAuthd(options: MockServerOptions = {}) {
    const issuer = (options.issuer ?? ISSUER).replace(/\/+$/, '');
    const keyPair = generateRsaPair();
    const signingKey = options.signingKey ?? keyPair.privateKey;
    const signingKid = options.signingKid ?? 'default';

    const requests: Array<{ method: string; url: string; contentType?: string }> = [];
    const authCodes = new Map<
        string,
        { codeChallenge: string; nonce?: string; sub: string; scope: string }
    >();
    const activeTokens = new Map<string, { sub: string; scope: string; exp: number; iat: number }>();
    const refreshTokens = new Map<string, { sub: string; scope: string }>();

    const metadata: ServerMetadata = {
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        userinfo_endpoint: `${issuer}/user`,
        introspection_endpoint: `${issuer}/introspect`,
        revocation_endpoint: `${issuer}/revoke`,
        jwks_uri: `${issuer}/jwks`,
        scopes_supported: ['openid', 'profile'],
        response_types_supported: ['code'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        id_token_signing_alg_values_supported: ['RS256'],
    };

    const issueCode = (params: {
        code?: string;
        codeChallenge: string;
        nonce?: string;
        sub?: string;
        scope?: string;
    }): string => {
        const code = params.code ?? `code-${authCodes.size + 1}`;
        authCodes.set(code, {
            codeChallenge: params.codeChallenge,
            nonce: params.nonce,
            sub: params.sub ?? 'Notch',
            scope: params.scope ?? 'openid profile economy:balance luckperms:group',
        });
        return code;
    };

    const customFetch: CustomFetch = async (url, fetchOptions) => {
        const contentType = getHeader(fetchOptions.headers, 'content-type');
        requests.push({ method: fetchOptions.method, url, contentType });

        const parsedUrl = new URL(url);

        if (fetchOptions.method === 'GET' && parsedUrl.pathname === '/.well-known/openid-configuration') {
            return jsonResponse(metadata);
        }

        if (fetchOptions.method === 'GET' && parsedUrl.pathname === '/jwks') {
            return jsonResponse({ keys: [keyPair.publicJwk] });
        }

        if (fetchOptions.method === 'POST' && parsedUrl.pathname === '/token') {
            assert.match(contentType ?? '', /^application\/x-www-form-urlencoded/i);
            const form = parseFormBody(fetchOptions.body);

            if (
                form.get('client_id') !== CLIENT_ID ||
                form.get('client_secret') !== CLIENT_SECRET
            ) {
                return jsonResponse({ error: 'invalid_client' }, 401);
            }

            const grantType = form.get('grant_type');
            const now = Math.floor(Date.now() / 1000);

            if (grantType === 'authorization_code') {
                const code = form.get('code') ?? '';
                const codeVerifier = form.get('code_verifier') ?? '';
                const record = authCodes.get(code);
                if (!record) {
                    return jsonResponse({ error: 'invalid_grant' }, 400);
                }

                const computedChallenge = createHash('sha256')
                    .update(codeVerifier)
                    .digest('base64url');
                if (computedChallenge !== record.codeChallenge) {
                    return jsonResponse(
                        { error: 'invalid_grant', error_description: 'PKCE verification failed' },
                        400,
                    );
                }

                authCodes.delete(code);

                const accessToken = `access-${activeTokens.size + 1}`;
                const refreshToken = `refresh-${refreshTokens.size + 1}`;
                activeTokens.set(accessToken, {
                    sub: record.sub,
                    scope: record.scope,
                    iat: now,
                    exp: now + 3600,
                });
                refreshTokens.set(refreshToken, { sub: record.sub, scope: record.scope });

                const tokenPayload: Record<string, unknown> = {
                    access_token: accessToken,
                    token_type: 'Bearer',
                    expires_in: 3600,
                    refresh_token: refreshToken,
                };

                if (!options.omitIdToken) {
                    tokenPayload.id_token = signIdToken(
                        signingKey,
                        {
                            sub: record.sub,
                            iss: issuer,
                            aud: CLIENT_ID,
                            iat: now,
                            exp: now + 3600,
                            ...(record.nonce !== undefined ? { nonce: record.nonce } : {}),
                        },
                        signingKid,
                    );
                }

                return jsonResponse(tokenPayload);
            }

            if (grantType === 'refresh_token') {
                const rt = form.get('refresh_token') ?? '';
                const record = refreshTokens.get(rt);
                if (!record) {
                    return jsonResponse({ error: 'invalid_grant' }, 400);
                }

                const accessToken = `access-${activeTokens.size + 1}`;
                const newRefreshToken = `refresh-${refreshTokens.size + 1}`;
                activeTokens.set(accessToken, {
                    sub: record.sub,
                    scope: record.scope,
                    iat: now,
                    exp: now + 3600,
                });
                refreshTokens.set(newRefreshToken, record);

                return jsonResponse({
                    access_token: accessToken,
                    token_type: 'Bearer',
                    expires_in: 3600,
                    refresh_token: newRefreshToken,
                });
            }

            return jsonResponse({ error: 'unsupported_grant_type' }, 400);
        }

        if (fetchOptions.method === 'GET' && parsedUrl.pathname === '/user') {
            const auth = getHeader(fetchOptions.headers, 'authorization') ?? '';
            if (!auth.startsWith('Bearer ')) {
                return jsonResponse({ error: 'invalid_token' }, 401);
            }
            const token = auth.slice('Bearer '.length);
            const record = activeTokens.get(token);
            if (!record) {
                return jsonResponse({ error: 'invalid_token' }, 401);
            }

            const sub = options.userSub ?? record.sub;
            return jsonResponse({
                sub,
                preferred_username: sub,
                name: sub,
                'economy:balance': 1500,
                'luckperms:group': 'vip',
            });
        }

        if (fetchOptions.method === 'POST' && parsedUrl.pathname === '/introspect') {
            assert.match(contentType ?? '', /^application\/x-www-form-urlencoded/i);
            const form = parseFormBody(fetchOptions.body);
            if (
                form.get('client_id') !== CLIENT_ID ||
                form.get('client_secret') !== CLIENT_SECRET
            ) {
                return jsonResponse({ error: 'invalid_client' }, 401);
            }

            const token = form.get('token') ?? '';
            const record = activeTokens.get(token);
            if (!record) {
                return jsonResponse({ active: false });
            }

            return jsonResponse({
                active: true,
                sub: record.sub,
                username: record.sub,
                exp: record.exp,
                iat: record.iat,
                scope: record.scope,
                client_id: CLIENT_ID,
            });
        }

        if (fetchOptions.method === 'POST' && parsedUrl.pathname === '/revoke') {
            assert.match(contentType ?? '', /^application\/x-www-form-urlencoded/i);
            const form = parseFormBody(fetchOptions.body);
            if (
                form.get('client_id') !== CLIENT_ID ||
                form.get('client_secret') !== CLIENT_SECRET
            ) {
                return jsonResponse({ error: 'invalid_client' }, 401);
            }

            const token = form.get('token') ?? '';
            activeTokens.delete(token);
            refreshTokens.delete(token);
            return new Response(null, { status: 200 });
        }

        return jsonResponse({ error: 'not_found' }, 404);
    };

    return { customFetch, metadata, requests, issueCode };
}

describe('XAuthConnect', () => {
    it('throws when methods are called before initialize()', async () => {
        const client = new XAuthConnect({
            issuer: ISSUER,
            clientId: CLIENT_ID,
            clientSecret: CLIENT_SECRET,
            redirectUri: REDIRECT_URI,
        });

        assert.throws(() => client.getConfiguration(), /not initialized/i);
        await assert.rejects(() => client.createAuthorizationUrl(), /not initialized/i);
        await assert.rejects(
            () =>
                client.handleCallback('/callback?code=1&state=s', {
                    codeVerifier: 'v',
                    expectedState: 's',
                }),
            /not initialized/i,
        );
        await assert.rejects(() => client.getUserInfo('token'), /not initialized/i);
        await assert.rejects(() => client.refreshToken('rt'), /not initialized/i);
        await assert.rejects(() => client.introspectToken('t'), /not initialized/i);
        await assert.rejects(() => client.revokeToken('t'), /not initialized/i);
    });

    it('normalizes trailing slashes on issuer during OIDC discovery', async () => {
        const mock = createMockXAuthd();
        const client = new XAuthConnect({
            issuer: `${ISSUER}///`,
            clientId: CLIENT_ID,
            clientSecret: CLIENT_SECRET,
            redirectUri: REDIRECT_URI,
            customFetch: mock.customFetch,
        });

        const cfg = await client.initialize();
        assert.equal(cfg.serverMetadata().issuer, ISSUER);
        assert.equal(cfg.serverMetadata().token_endpoint, `${ISSUER}/token`);
        assert.equal(mock.requests.length, 1);
        assert.equal(
            mock.requests[0].url,
            `${ISSUER}/.well-known/openid-configuration`,
        );
    });

    it('supports manual serverMetadata without calling discovery', async () => {
        const mock = createMockXAuthd();
        const client = new XAuthConnect({
            issuer: ISSUER,
            clientId: CLIENT_ID,
            clientSecret: CLIENT_SECRET,
            redirectUri: REDIRECT_URI,
            serverMetadata: {
                ...mock.metadata,
                issuer: `${ISSUER}/`,
            },
            customFetch: mock.customFetch,
        });

        const cfg = await client.initialize();
        assert.equal(cfg.serverMetadata().issuer, ISSUER);
        assert.equal(mock.requests.length, 0);
    });

    it('generates isolated PKCE, state, and nonce per authorization request', async () => {
        const mock = createMockXAuthd();
        const client = new XAuthConnect({
            issuer: ISSUER,
            clientId: CLIENT_ID,
            clientSecret: CLIENT_SECRET,
            redirectUri: REDIRECT_URI,
            customFetch: mock.customFetch,
        });
        await client.initialize();

        const [req1, req2] = await Promise.all([
            client.createAuthorizationUrl(),
            client.createAuthorizationUrl({ scope: 'openid profile economy:balance economy:balance' }),
        ]);

        assert.notEqual(req1.state, req2.state);
        assert.notEqual(req1.codeVerifier, req2.codeVerifier);
        assert.notEqual(req1.nonce, req2.nonce);
        assert.ok(req1.nonce);
        assert.ok(req2.nonce);

        const url1 = new URL(req1.url);
        assert.equal(url1.searchParams.get('scope'), 'openid profile');
        assert.equal(url1.searchParams.get('code_challenge_method'), 'S256');
        assert.equal(
            url1.searchParams.get('code_challenge'),
            createHash('sha256').update(req1.codeVerifier).digest('base64url'),
        );
        assert.equal(url1.searchParams.get('nonce'), req1.nonce);

        const url2 = new URL(req2.url);
        assert.equal(url2.searchParams.get('scope'), 'openid profile economy:balance');

        const nonOidc = await client.createAuthorizationUrl({ scope: ['profile', 'economy:balance'] });
        assert.equal(nonOidc.nonce, undefined);
        assert.equal(new URL(nonOidc.url).searchParams.get('nonce'), null);
    });

    it('completes authorization code grant with PKCE, nonce, and RS256 JWKS verification', async () => {
        const mock = createMockXAuthd();
        const client = new XAuthConnect({
            issuer: ISSUER,
            clientId: CLIENT_ID,
            clientSecret: CLIENT_SECRET,
            redirectUri: REDIRECT_URI,
            customFetch: mock.customFetch,
        });
        await client.initialize();

        const auth1 = await client.createAuthorizationUrl({
            scope: ['openid', 'profile', 'economy:balance'],
        });
        const code1 = mock.issueCode({
            codeChallenge: new URL(auth1.url).searchParams.get('code_challenge')!,
            nonce: auth1.nonce,
            sub: 'Steve',
        });

        const tokens1 = await client.handleCallback(
            `/callback?code=${encodeURIComponent(code1)}&state=${encodeURIComponent(auth1.state)}`,
            {
                codeVerifier: auth1.codeVerifier,
                expectedState: auth1.state,
                expectedNonce: auth1.nonce,
            },
        );

        assert.equal(tokens1.claims()?.sub, 'Steve');
        assert.equal(tokens1.claims()?.nonce, auth1.nonce);
        assert.equal(tokens1.claims()?.aud, CLIENT_ID);
        assert.equal(tokens1.claims()?.iss, ISSUER);
        assert.ok(mock.requests.some((r) => r.url === `${ISSUER}/jwks`));

        const auth2 = await client.createAuthorizationUrl();
        const code2 = mock.issueCode({
            codeChallenge: new URL(auth2.url).searchParams.get('code_challenge')!,
            nonce: auth2.nonce,
            sub: 'Alex',
        });
        const callbackUrl = new URL(REDIRECT_URI);
        callbackUrl.searchParams.set('code', code2);
        callbackUrl.searchParams.set('state', auth2.state);

        const tokens2 = await client.handleCallback(callbackUrl, {
            codeVerifier: auth2.codeVerifier,
            expectedState: auth2.state,
            expectedNonce: auth2.nonce,
        });
        assert.equal(tokens2.claims()?.sub, 'Alex');
    });

    it('rejects handleCallback() on state mismatch, nonce mismatch, and invalid ID token signature', async () => {
        const mock = createMockXAuthd();
        const client = new XAuthConnect({
            issuer: ISSUER,
            clientId: CLIENT_ID,
            clientSecret: CLIENT_SECRET,
            redirectUri: REDIRECT_URI,
            customFetch: mock.customFetch,
        });
        await client.initialize();

        const authState = await client.createAuthorizationUrl();
        const codeState = mock.issueCode({
            codeChallenge: new URL(authState.url).searchParams.get('code_challenge')!,
            nonce: authState.nonce,
        });
        await assert.rejects(() =>
            client.handleCallback(`/callback?code=${codeState}&state=wrong-state`, {
                codeVerifier: authState.codeVerifier,
                expectedState: authState.state,
                expectedNonce: authState.nonce,
            }),
        );

        const authNonce = await client.createAuthorizationUrl();
        const codeNonce = mock.issueCode({
            codeChallenge: new URL(authNonce.url).searchParams.get('code_challenge')!,
            nonce: 'tampered-nonce',
        });
        await assert.rejects(() =>
            client.handleCallback(`/callback?code=${codeNonce}&state=${authNonce.state}`, {
                codeVerifier: authNonce.codeVerifier,
                expectedState: authNonce.state,
                expectedNonce: authNonce.nonce,
            }),
        );

        const wrongKey = generateRsaPair();
        const badSigMock = createMockXAuthd({ signingKey: wrongKey.privateKey });
        const badSigClient = new XAuthConnect({
            issuer: ISSUER,
            clientId: CLIENT_ID,
            clientSecret: CLIENT_SECRET,
            redirectUri: REDIRECT_URI,
            customFetch: badSigMock.customFetch,
        });
        await badSigClient.initialize();

        const authSig = await badSigClient.createAuthorizationUrl();
        const codeSig = badSigMock.issueCode({
            codeChallenge: new URL(authSig.url).searchParams.get('code_challenge')!,
            nonce: authSig.nonce,
        });
        await assert.rejects(() =>
            badSigClient.handleCallback(`/callback?code=${codeSig}&state=${authSig.state}`, {
                codeVerifier: authSig.codeVerifier,
                expectedState: authSig.state,
                expectedNonce: authSig.nonce,
            }),
        );
    });

    it('fetches UserInfo with custom scopes and validates expected subject', async () => {
        const mock = createMockXAuthd();
        const client = new XAuthConnect({
            issuer: ISSUER,
            clientId: CLIENT_ID,
            clientSecret: CLIENT_SECRET,
            redirectUri: REDIRECT_URI,
            customFetch: mock.customFetch,
        });
        await client.initialize();

        const auth = await client.createAuthorizationUrl();
        const code = mock.issueCode({
            codeChallenge: new URL(auth.url).searchParams.get('code_challenge')!,
            nonce: auth.nonce,
            sub: 'Steve',
        });
        const tokens = await client.handleCallback(`/callback?code=${code}&state=${auth.state}`, {
            codeVerifier: auth.codeVerifier,
            expectedState: auth.state,
            expectedNonce: auth.nonce,
        });

        const userFromTokens = await client.getUserInfo(tokens);
        assert.equal(userFromTokens.getId(), 'Steve');
        assert.equal(userFromTokens.getNickname(), 'Steve');
        assert.equal(userFromTokens.getScope('economy:balance'), 1500);
        assert.equal(userFromTokens.getScope('luckperms:group'), 'vip');

        const userFromString = await client.getUserInfo(tokens.access_token);
        assert.equal(userFromString.getId(), 'Steve');

        await assert.rejects(() => client.getUserInfo(tokens.access_token, 'SomeoneElse'));

        const mismatchMock = createMockXAuthd({ userSub: 'Impostor' });
        const mismatchClient = new XAuthConnect({
            issuer: ISSUER,
            clientId: CLIENT_ID,
            clientSecret: CLIENT_SECRET,
            redirectUri: REDIRECT_URI,
            customFetch: mismatchMock.customFetch,
        });
        await mismatchClient.initialize();
        const mismatchAuth = await mismatchClient.createAuthorizationUrl();
        const mismatchCode = mismatchMock.issueCode({
            codeChallenge: new URL(mismatchAuth.url).searchParams.get('code_challenge')!,
            nonce: mismatchAuth.nonce,
            sub: 'Steve',
        });
        const mismatchTokens = await mismatchClient.handleCallback(
            `/callback?code=${mismatchCode}&state=${mismatchAuth.state}`,
            {
                codeVerifier: mismatchAuth.codeVerifier,
                expectedState: mismatchAuth.state,
                expectedNonce: mismatchAuth.nonce,
            },
        );
        await assert.rejects(() => mismatchClient.getUserInfo(mismatchTokens));
    });

    it('refreshes tokens via form-urlencoded POST', async () => {
        const mock = createMockXAuthd();
        const client = new XAuthConnect({
            issuer: ISSUER,
            clientId: CLIENT_ID,
            clientSecret: CLIENT_SECRET,
            redirectUri: REDIRECT_URI,
            customFetch: mock.customFetch,
        });
        await client.initialize();

        const auth = await client.createAuthorizationUrl();
        const code = mock.issueCode({
            codeChallenge: new URL(auth.url).searchParams.get('code_challenge')!,
            nonce: auth.nonce,
        });
        const tokens = await client.handleCallback(`/callback?code=${code}&state=${auth.state}`, {
            codeVerifier: auth.codeVerifier,
            expectedState: auth.state,
            expectedNonce: auth.nonce,
        });

        assert.ok(tokens.refresh_token);
        const refreshed = await client.refreshToken(tokens.refresh_token);
        assert.notEqual(refreshed.access_token, tokens.access_token);
        assert.ok(refreshed.refresh_token);
    });

    it('introspects active token and reports inactive after revocation', async () => {
        const mock = createMockXAuthd();
        const client = new XAuthConnect({
            issuer: ISSUER,
            clientId: CLIENT_ID,
            clientSecret: CLIENT_SECRET,
            redirectUri: REDIRECT_URI,
            customFetch: mock.customFetch,
        });
        await client.initialize();

        const auth = await client.createAuthorizationUrl();
        const code = mock.issueCode({
            codeChallenge: new URL(auth.url).searchParams.get('code_challenge')!,
            nonce: auth.nonce,
            sub: 'Steve',
        });
        const tokens = await client.handleCallback(`/callback?code=${code}&state=${auth.state}`, {
            codeVerifier: auth.codeVerifier,
            expectedState: auth.state,
            expectedNonce: auth.nonce,
        });

        const before = await client.introspectToken(tokens.access_token, 'access_token');
        assert.equal(before.active, true);
        assert.equal(before.sub, 'Steve');
        assert.equal(before.client_id, CLIENT_ID);

        await client.revokeToken(tokens.access_token, 'access_token');

        const after = await client.introspectToken(tokens.access_token, 'access_token');
        assert.equal(after.active, false);
    });

    it('blocks HTTP issuer by default and permits it with allowInsecureRequests: true', async () => {
        const httpIssuer = 'http://localhost:8080';
        const mock = createMockXAuthd({ issuer: httpIssuer });

        const secureClient = new XAuthConnect({
            issuer: httpIssuer,
            clientId: CLIENT_ID,
            clientSecret: CLIENT_SECRET,
            redirectUri: 'http://localhost:3000/callback',
            customFetch: mock.customFetch,
        });
        await assert.rejects(() => secureClient.initialize());

        const insecureClient = new XAuthConnect({
            issuer: httpIssuer,
            clientId: CLIENT_ID,
            clientSecret: CLIENT_SECRET,
            redirectUri: 'http://localhost:3000/callback',
            allowInsecureRequests: true,
            customFetch: mock.customFetch,
        });
        const cfg = await insecureClient.initialize();
        assert.equal(cfg.serverMetadata().issuer, httpIssuer);
    });
});
