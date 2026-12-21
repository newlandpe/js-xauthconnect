import type { UserInfoResponse } from 'openid-client';

export class XAuthConnectUser {
    private readonly response: UserInfoResponse;

    constructor(response: UserInfoResponse) {
        this.response = response;
    }

    public getId(): string | undefined {
        return typeof this.response.sub === 'string' ? this.response.sub : undefined;
    }

    public getNickname(): string | undefined {
        for (const claim of ['preferred_username', 'name', 'nickname', 'sub'] as const) {
            const value = this.response[claim];
            if (typeof value === 'string') {
                return value;
            }
        }
        return undefined;
    }

    public getScope(scope: string): unknown {
        return this.response[scope];
    }

    public toJSON(): UserInfoResponse {
        return { ...this.response };
    }
}
