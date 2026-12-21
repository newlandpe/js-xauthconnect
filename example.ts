import { XAuthConnect } from './src/index.js';

const xauth = new XAuthConnect({
    // Public web.issuer_url of your xauthd server
    issuer: 'https://auth.example.com',
    clientId: 'your-client-id',
    clientSecret: 'your-client-secret',
    redirectUri: 'https://your-app.example.com/callback',
    scope: ['openid', 'profile', 'economy:balance'],
});

async function main() {
    await xauth.initialize();

    const auth = await xauth.createAuthorizationUrl();
    console.log('Authorization URL:', auth.url);
    console.log('Store in session:', {
        state: auth.state,
        codeVerifier: auth.codeVerifier,
        nonce: auth.nonce,
    });

    // After the user returns to redirectUri, pass the callback URL (or Express req.originalUrl)
    // along with the values stored in the user's session:
    //
    // const tokens = await xauth.handleCallback(callbackUrl, {
    //     codeVerifier: auth.codeVerifier,
    //     expectedState: auth.state,
    //     expectedNonce: auth.nonce,
    // });
    //
    // const user = await xauth.getUserInfo(tokens);
    // console.log('ID:', user.getId());
    // console.log('Nickname:', user.getNickname());
    // console.log('Balance:', user.getScope('economy:balance'));
}

main().catch(console.error);
