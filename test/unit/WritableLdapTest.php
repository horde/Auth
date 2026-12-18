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
use Horde\Auth\PasswordManager;
use Horde\Auth\Test\Fixtures\ModernLdapAdapter;
use Horde\Auth\UserEntry;
use Horde\Auth\UserLifecycleManager;
use Horde\Auth\WritableLdap;
use Horde\Ldap\LdapClient;
use Horde\Ldap\LdapConnection;
use Horde\Ldap\LdapConnectionConfig;
use Horde\Ldap\LdapDn;
use Horde\Ldap\LdapEntry;
use Horde\Ldap\LdapPasswordBind;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use RuntimeException;

#[CoversClass(WritableLdap::class)]
class WritableLdapTest extends TestCase
{
    private ModernLdapAdapter $adapter;

    protected function setUp(): void
    {
        $this->adapter = new ModernLdapAdapter([
            new LdapEntry(LdapDn::fromString('uid=alice,dc=example,dc=com'), [
                'objectClass' => ['posixAccount'],
                'uid' => ['alice'],
                'cn' => ['Alice'],
                'mail' => ['alice@example.com'],
            ]),
        ]);
    }

    private function makeDriver(): WritableLdap
    {
        return new WritableLdap(
            ldap: LdapClient::over(new LdapConnection(
                $this->adapter,
                LdapConnectionConfig::forHost('localhost'),
            )),
            baseDn: 'dc=example,dc=com',
            serviceBind: LdapPasswordBind::forDn('cn=service,dc=example,dc=com', 'service'),
        );
    }

    public function testImplementsCorrectInterfaces(): void
    {
        $driver = $this->makeDriver();

        self::assertInstanceOf(UserLifecycleManager::class, $driver);
        self::assertInstanceOf(PasswordManager::class, $driver);
    }

    public function testAddUserStoresEntryAndReturnsUser(): void
    {
        $entry = $this->makeDriver()->addUser('bob', [
            'password' => 'secret',
            'cn' => 'Bob',
            'mail' => 'bob@example.com',
        ]);

        self::assertInstanceOf(UserEntry::class, $entry);
        self::assertSame('bob', $entry->getUserId());
        self::assertSame('Bob', $entry->get('cn'));
        self::assertNull($entry->get('password'));
        self::assertTrue($this->makeDriver()->exists('alice'));
        self::assertCount(2, $this->adapter->entries);
    }

    public function testRemoveUserDeletesEntry(): void
    {
        $this->makeDriver()->removeUser('alice');

        self::assertFalse($this->makeDriver()->exists('alice'));
    }

    public function testRemoveUserThrowsWhenNotFound(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('not found');

        $this->makeDriver()->removeUser('ghost');
    }

    public function testRenameUserChangesRdn(): void
    {
        $driver = $this->makeDriver();
        $driver->renameUser('alice', 'renamed');

        self::assertFalse($driver->exists('alice'));
        self::assertTrue($driver->exists('renamed'));
    }

    public function testUpdateUserModifiesAttributes(): void
    {
        $driver = $this->makeDriver();
        $driver->updateUser('alice', ['cn' => 'Updated Alice', 'mail' => 'new@example.com']);

        $entry = $this->adapter->entries[0];
        self::assertSame('Updated Alice', $entry->first('cn'));
        self::assertSame('new@example.com', $entry->first('mail'));
    }

    public function testChangePasswordFailsWithWrongOldPassword(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Old password is incorrect');

        $this->makeDriver()->changePassword('alice', 'wrong', 'newpass');
    }

    public function testResetPasswordReturnsNewPassword(): void
    {
        $password = $this->makeDriver()->resetPassword('alice');

        self::assertNotSame('', $password);
    }

    public function testResetPasswordThrowsWhenNotFound(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('not found');

        $this->makeDriver()->resetPassword('ghost');
    }
}
