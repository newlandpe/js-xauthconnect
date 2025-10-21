import { XAuthConnect, XAuthConnectConfig } from './src/index';
import { generators } from 'openid-client';

// Example usage with an issuer URL
const config: XAuthConnectConfig = {
    // The issuer URL is the base URL of your XAuthConnect server's OIDC discovery document
    issuer: 'http://xauth-server.com/xauth', 
    clientId: 'your-client-id',
    clientSecret: 'your-client-secret',
    redirectUri: 'https://your-redirect-uri.com',
    scope: 'openid profile email',
};

const xauth = new XAuthConnect(config);

async function main() {
    await xauth.initialize();

    const state = generators.random();
    const authUrl = xauth.getAuthorizationUrl(state);
    console.log('Authorization URL:', authUrl);

    // In a real application, you would redirect the user to the authUrl.
    // After the user authenticates, they will be redirected to your redirect_uri.
    // You would then handle the callback.

    // Example of handling a callback (replace with actual URL from the redirect)
    // const callbackUrl = 'https://your-redirect-uri.com?code=...&state=...';
    // const tokenSet = await xauth.handleCallback(callbackUrl, state);
    // console.log('TokenSet:', tokenSet);

    // const userInfo = await xauth.getUserInfo(tokenSet);
    // const user = xauth.createResourceOwner(userInfo, tokenSet);
    // console.log('User:', user.toArray());
}

main().catch(console.error);