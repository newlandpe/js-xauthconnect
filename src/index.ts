import * as client from 'openid-client';
import { XAuthConnectUser } from './XAuthConnectUser.js';

export { XAuthConnectUser };
export type {
    CustomFetch,
    IntrospectionResponse,
    ServerMetadata,
    UserInfoResponse,
} from 'openid-client';

export type TokenResponse = client.TokenEndpointResponse & client.TokenEndpointResponseHelpers;

export interface XAuthConnectConfig {
    issuer: string;
    clientId: string;
    clientSecret?: string;
    redirectUri: string;
    scope?: string | string[];
    allowInsecureRequests?: boolean;
    verifyIdTokenSignature?: boolean;
    timeout?: number;
    customFetch?: client.CustomFetch;
    serverMetadata?: client.ServerMetadata;
}

export interface AuthorizationUrlOptions {
    scope?: string | string[];
    state?: string;
    nonce?: string;
    codeVerifier?: string;
    extraParams?: Record<string, string>;
}

export interface AuthorizationRequest {
    url: string;
    state: string;
    codeVerifier: string;
    nonce?: string;
}

export interface CallbackOptions {
    codeVerifier: string;
    expectedState: string;
    expectedNonce?: string;
    idTokenExpected?: boolean;
}

const DEFAULT_SCOPES = ['openid', 'profile'];

function normalizeScopes(scope?: string | string[]): string[] {
    const raw =
        typeof scope === 'string'
            ? scope.split(/\s+/)
            : Array.isArray(scope)
              ? scope
              : DEFAULT_SCOPES;

    const seen = new Set<string>();
    for (const item of raw) {
        const trimmed = item.trim();
        if (trimmed.length > 0) {
            seen.add(trimmed);
        }
    }

    return seen.size > 0 ? Array.from(seen) : [...DEFAULT_SCOPES];
}

export class XAuthConnect {
    private readonly config: XAuthConnectConfig;
    private configuration: client.Configuration | undefined;

    constructor(config: XAuthConnectConfig) {
        this.config = config;
    }

    public getConfiguration(): client.Configuration {
        if (!this.configuration) {
            throw new Error('Client not initialized. Call initialize() first.');
        }
        return this.configuration;
    }

    public async initialize(): Promise<client.Configuration> {
        const normalizedIssuer = this.config.issuer.replace(/\/+$/, '');
        const clientAuth = this.config.clientSecret
            ? client.ClientSecretPost(this.config.clientSecret)
            : client.None();

        const execute: Array<(config: client.Configuration) => void> = [];
        if (this.config.allowInsecureRequests) {
            execute.push(client.allowInsecureRequests);
        }
        if (this.config.verifyIdTokenSignature !== false) {
            execute.push(client.enableNonRepudiationChecks);
        }

        if (this.config.serverMetadata) {
            const metadata: client.ServerMetadata = {
                ...this.config.serverMetadata,
                issuer: this.config.serverMetadata.issuer.replace(/\/+$/, ''),
            };
            const cfg = new client.Configuration(metadata, this.config.clientId, undefined, clientAuth);
            for (const fn of execute) {
                fn(cfg);
            }
            if (this.config.timeout !== undefined) {
                cfg.timeout = this.config.timeout;
            }
            if (this.config.customFetch) {
                cfg[client.customFetch] = this.config.customFetch;
            }
            this.configuration = cfg;
            return cfg;
        }

        const discoveryOptions: client.DiscoveryRequestOptions = {
            execute,
            ...(this.config.timeout !== undefined ? { timeout: this.config.timeout } : {}),
            ...(this.config.customFetch ? { [client.customFetch]: this.config.customFetch } : {}),
        };

        this.configuration = await client.discovery(
            new URL(normalizedIssuer),
            this.config.clientId,
            undefined,
            clientAuth,
            discoveryOptions,
        );

        return this.configuration;
    }

    public async createAuthorizationUrl(
        options?: AuthorizationUrlOptions,
    ): Promise<AuthorizationRequest> {
        const cfg = this.getConfiguration();
        const scopes = normalizeScopes(options?.scope ?? this.config.scope);
        const state = options?.state ?? client.randomState();
        const codeVerifier = options?.codeVerifier ?? client.randomPKCECodeVerifier();
        const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier);
        const hasOpenId = scopes.includes('openid');
        const nonce = options?.nonce ?? (hasOpenId ? client.randomNonce() : undefined);

        const params: Record<string, string> = {
            ...(options?.extraParams ?? {}),
            redirect_uri: this.config.redirectUri,
            scope: scopes.join(' '),
            code_challenge: codeChallenge,
            code_challenge_method: 'S256',
            state,
            ...(nonce !== undefined ? { nonce } : {}),
        };

        const url = client.buildAuthorizationUrl(cfg, params);

        return {
            url: url.href,
            state,
            codeVerifier,
            ...(nonce !== undefined ? { nonce } : {}),
        };
    }

    public async handleCallback(
        callbackUrl: string | URL,
        options: CallbackOptions,
    ): Promise<TokenResponse> {
        const cfg = this.getConfiguration();
        const currentUrl =
            callbackUrl instanceof URL ? callbackUrl : new URL(callbackUrl, this.config.redirectUri);

        return client.authorizationCodeGrant(cfg, currentUrl, {
            pkceCodeVerifier: options.codeVerifier,
            expectedState: options.expectedState,
            expectedNonce: options.expectedNonce,
            idTokenExpected: options.idTokenExpected,
        });
    }

    public async getUserInfo(
        tokensOrAccessToken: TokenResponse | string,
        expectedSubject?: string,
    ): Promise<XAuthConnectUser> {
        const cfg = this.getConfiguration();
        const accessToken =
            typeof tokensOrAccessToken === 'string'
                ? tokensOrAccessToken
                : tokensOrAccessToken.access_token;

        if (!accessToken) {
            throw new Error('Access token is missing.');
        }

        const subject =
            typeof tokensOrAccessToken === 'string'
                ? (expectedSubject ?? client.skipSubjectCheck)
                : (expectedSubject ?? tokensOrAccessToken.claims()?.sub ?? client.skipSubjectCheck);

        const info = await client.fetchUserInfo(cfg, accessToken, subject);
        return new XAuthConnectUser(info);
    }

    public async refreshToken(
        refreshToken: string,
        parameters?: Record<string, string>,
    ): Promise<TokenResponse> {
        return client.refreshTokenGrant(this.getConfiguration(), refreshToken, parameters);
    }

    public async introspectToken(
        token: string,
        tokenTypeHint?: 'access_token' | 'refresh_token',
    ): Promise<client.IntrospectionResponse> {
        return client.tokenIntrospection(
            this.getConfiguration(),
            token,
            tokenTypeHint ? { token_type_hint: tokenTypeHint } : undefined,
        );
    }

    public async revokeToken(
        token: string,
        tokenTypeHint?: 'access_token' | 'refresh_token',
    ): Promise<void> {
        return client.tokenRevocation(
            this.getConfiguration(),
            token,
            tokenTypeHint ? { token_type_hint: tokenTypeHint } : undefined,
        );
    }
}
