<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth\Test;

use Horde\Auth\AuthResultFail;
use Horde\Auth\AuthResultSuccess;
use Horde\Auth\Capability;
use Horde\Auth\CredentialValidator;
use Horde\Auth\Ldap;
use Horde\Auth\UserEntry;
use Horde\Auth\Test\Fixtures\ModernLdapAdapter;
use Horde\Ldap\LdapClient;
use Horde\Ldap\LdapConnection;
use Horde\Ldap\LdapConnectionConfig;
use Horde\Ldap\LdapDn;
use Horde\Ldap\LdapEntry;
use Horde\Ldap\LdapPasswordBind;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(Ldap::class)]
class NewLdapTest extends TestCase
{
    private ModernLdapAdapter $adapter;
    private LdapPasswordBind $bind;

    protected function setUp(): void
    {
        $this->adapter = new ModernLdapAdapter([
            new LdapEntry(LdapDn::fromString('uid=bob,dc=example,dc=com'), [
                'objectClass' => ['posixAccount'],
                'uid' => ['bob'],
                'mail' => ['bob@example.com'],
            ]),
            new LdapEntry(LdapDn::fromString('uid=alice,dc=example,dc=com'), [
                'objectClass' => ['posixAccount'],
                'uid' => ['alice'],
                'mail' => ['alice@example.com'],
                'shadowMax' => ['90'],
            ]),
        ]);
        $this->bind = LdapPasswordBind::forDn('cn=service,dc=example,dc=com', 'service');
    }

    private function driver(): Ldap
    {
        return new Ldap(
            ldap: LdapClient::over(
                new LdapConnection(
                    $this->adapter,
                    LdapConnectionConfig::forHost('localhost'),
                ),
            ),
            baseDn: 'dc=example,dc=com',
            serviceBind: $this->bind,
        );
    }

    public function testUsesModernCredentialAndDirectoryCapabilities(): void
    {
        $driver = $this->driver();

        self::assertInstanceOf(CredentialValidator::class, $driver);
        self::assertTrue($driver->getCapabilities()->has(Capability::CanListPaged));
        self::assertTrue($driver->getCapabilities()->has(Capability::CanSearchPaged));
    }

    public function testValidatesWithUserBindAndReturnsMetadata(): void
    {
        $result = $this->driver()->validate('alice', ['password' => 'secret']);

        self::assertInstanceOf(AuthResultSuccess::class, $result);
        self::assertSame('uid=alice,dc=example,dc=com', $result->getNativeKey());
        self::assertSame('alice@example.com', $result->get('mail'));
        self::assertSame('90', $result->get('shadowMax'));
    }

    public function testInvalidCredentialsAndUnknownUsersFail(): void
    {
        $driver = $this->driver();

        $bad = $driver->validate('alice', ['password' => 'wrong']);
        self::assertInstanceOf(AuthResultFail::class, $bad);
        self::assertSame('bad_credentials', $bad->get('reason'));

        $missing = $driver->validate('missing', ['password' => 'secret']);
        self::assertInstanceOf(AuthResultFail::class, $missing);
        self::assertSame('unknown_user', $missing->get('reason'));
    }

    public function testListSearchExistenceAndPaging(): void
    {
        $driver = $this->driver();

        self::assertTrue($driver->exists('alice'));
        self::assertFalse($driver->exists('missing'));
        self::assertSame(['alice', 'bob'], $this->ids($driver->list()));
        self::assertSame(['alice'], $this->ids($driver->search('ali')));
        self::assertSame(['bob'], $this->ids($driver->list(1, 1)));
    }

    public function testUsesNativeLdapPaging(): void
    {
        $driver = new Ldap(
            ldap: LdapClient::over(new LdapConnection(
                $this->adapter,
                LdapConnectionConfig::forHost('localhost'),
            )),
            baseDn: 'dc=example,dc=com',
            serviceBind: $this->bind,
            pageSize: 1,
        );

        self::assertSame(['alice', 'bob'], $this->ids($driver->list()));
        self::assertGreaterThanOrEqual(2, count(array_filter(
            $this->adapter->calls,
            static fn(string $call): bool => $call === 'search',
        )));
    }

    /**
     * @param iterable<UserEntry> $entries
     * @return list<string>
     */
    private function ids(iterable $entries): array
    {
        $ids = [];
        foreach ($entries as $entry) {
            $ids[] = $entry->getUserId();
        }
        return $ids;
    }
}
