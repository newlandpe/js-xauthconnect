import { UserinfoResponse } from 'openid-client';

export class XAuthConnectUser {
    protected response: UserinfoResponse;

    constructor(response: UserinfoResponse) {
        this.response = response;
    }

    public getId(): string | undefined {
        return this.response.sub;
    }

    public getNickname(): string | undefined {
        return this.response.nickname;
    }

    public toArray(): UserinfoResponse {
        return this.response;
    }
}
