import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { XAuthConnectUser } from '../src/XAuthConnectUser.js';

describe('XAuthConnectUser', () => {
    it('returns sub from getId() and undefined when missing', () => {
        const user = new XAuthConnectUser({ sub: 'player-123' });
        assert.equal(user.getId(), 'player-123');

        const missing = new XAuthConnectUser({ sub: undefined as unknown as string });
        assert.equal(missing.getId(), undefined);
    });

    it('resolves getNickname() using preferred_username -> name -> nickname -> sub fallback', () => {
        assert.equal(
            new XAuthConnectUser({
                sub: 'sub-user',
                nickname: 'legacy-nick',
                name: 'Display Name',
                preferred_username: 'preferred-user',
            }).getNickname(),
            'preferred-user',
        );

        assert.equal(
            new XAuthConnectUser({
                sub: 'sub-user',
                nickname: 'legacy-nick',
                name: 'Display Name',
            }).getNickname(),
            'Display Name',
        );

        assert.equal(
            new XAuthConnectUser({
                sub: 'sub-user',
                nickname: 'legacy-nick',
            }).getNickname(),
            'legacy-nick',
        );

        assert.equal(new XAuthConnectUser({ sub: 'sub-user' }).getNickname(), 'sub-user');

        assert.equal(
            new XAuthConnectUser({ sub: undefined as unknown as string }).getNickname(),
            undefined,
        );
    });

    it('returns custom plugin scopes via getScope()', () => {
        const user = new XAuthConnectUser({
            sub: 'steve',
            'economy:balance': 1500,
            'luckperms:group': 'vip',
            'stats:meta': { kills: 10, deaths: 2 },
        });

        assert.equal(user.getScope('economy:balance'), 1500);
        assert.equal(user.getScope('luckperms:group'), 'vip');
        assert.deepEqual(user.getScope('stats:meta'), { kills: 10, deaths: 2 });
        assert.equal(user.getScope('missing:scope'), undefined);
    });

    it('returns a defensive shallow copy from toJSON() and supports JSON.stringify()', () => {
        const claims = {
            sub: 'alex',
            preferred_username: 'Alex',
            'economy:balance': 42,
        };
        const user = new XAuthConnectUser(claims);
        const copy = user.toJSON();

        assert.deepEqual(copy, claims);
        assert.notEqual(copy, claims);

        (copy as Record<string, unknown>).preferred_username = 'Mutated';
        assert.equal(user.getNickname(), 'Alex');
        assert.deepEqual(JSON.parse(JSON.stringify(user)), claims);
    });
});
