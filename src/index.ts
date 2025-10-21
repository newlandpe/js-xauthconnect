import { Issuer, Client, generators, TokenSet, UserinfoResponse } from 'openid-client';
import { XAuthConnectUser } from './XAuthConnectUser';

export interface XAuthConnectConfig {
    issuer: string;
    clientId: string;
    clientSecret: string;
    redirectUri: string;
    scope: string;
    postLogoutRedirectUri?: string;
}

export class XAuthConnect {
    public client: Client | undefined;
    private issuer: Issuer<Client> | undefined;
    private config: XAuthConnectConfig;
    private codeVerifier: string | undefined;

    constructor(config: XAuthConnectConfig) {
        this.config = config;
    }

    public async initialize(): Promise<void> {
        try {
            this.issuer = await Issuer.discover(this.config.issuer);
            this.client = new this.issuer.Client({
                client_id: this.config.clientId,
                client_secret: this.config.clientSecret,
                redirect_uris: [this.config.redirectUri],
                response_types: ['code'],
            });
        } catch (error) {
            console.error('Failed to initialize XAuthConnect client:', error);
            throw error;
        }
    }

    public getAuthorizationUrl(state?: string): string {
        if (!this.client) {
            throw new Error('Client not initialized. Call initialize() first.');
        }

        this.codeVerifier = generators.codeVerifier();
        const codeChallenge = generators.codeChallenge(this.codeVerifier);

        const params = {
            scope: this.config.scope,
            redirect_uri: this.config.redirectUri,
            code_challenge: codeChallenge,
            code_challenge_method: 'S256',
            state: state ?? generators.state(),
        };

        return this.client.authorizationUrl(params);
    }

    public async handleCallback(url: string, state?: string): Promise<TokenSet> {
        if (!this.client) {
            throw new Error('Client not initialized. Call initialize() first.');
        }
        if (!this.codeVerifier) {
            throw new Error('Code Verifier not found. Ensure getAuthorizationUrl was called.');
        }

        const params = this.client.callbackParams(url);

        return this.client.callback(this.config.redirectUri, params, {
            code_verifier: this.codeVerifier,
            state,
        });
    }

    public async getUserInfo(tokenSet: TokenSet): Promise<UserinfoResponse> {
        if (!this.client) {
            throw new Error('Client not initialized. Call initialize() first.');
        }
        if (!tokenSet.access_token) {
            throw new Error('Access token is missing from the TokenSet.');
        }
        return this.client.userinfo(tokenSet.access_token);
    }

    public createResourceOwner(response: UserinfoResponse, tokenSet: TokenSet): XAuthConnectUser {
        return new XAuthConnectUser(response);
    }

    public async introspectToken(token: string): Promise<any> {
        if (!this.client) {
            throw new Error('Client not initialized. Call initialize() first.');
        }
        return this.client.introspect(token);
    }

    public async revokeToken(token: string): Promise<void> {
        if (!this.client) {
            throw new Error('Client not initialized. Call initialize() first.');
        }
        return this.client.revoke(token);
    }

    public async refreshToken(tokenSet: TokenSet): Promise<TokenSet> {
        if (!this.client) {
            throw new Error('Client not initialized. Call initialize() first.');
        }
        return this.client.refresh(tokenSet);
    }

    public getEndSessionUrl(idTokenHint: string): string {
        if (!this.client) {
            throw new Error('Client not initialized. Call initialize() first.');
        }
        return this.client.endSessionUrl({
            id_token_hint: idTokenHint,
            post_logout_redirect_uri: this.config.postLogoutRedirectUri,
        });
    }
}