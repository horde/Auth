<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Jon Parise <jon@horde.org>
 * @author   Marco Ferrante, University of Genova (I)
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

use Horde\Ldap\LdapAddRequest;
use Horde\Ldap\LdapClient;
use Horde\Ldap\LdapDeleteRequest;
use Horde\Ldap\LdapDn;
use Horde\Ldap\LdapEntry;
use Horde\Ldap\LdapFilter;
use Horde\Ldap\LdapModifyDNRequest;
use Horde\Ldap\LdapModifyRequest;
use Horde\Ldap\LdapPasswordBind;
use Horde\Ldap\LdapBindContext;
use RuntimeException;

/**
 * Writable LDAP frontend using the modern Horde LDAP client.
 */
class WritableLdap extends Ldap implements
    UserCreate,
    UserDelete,
    UserRename,
    UserUpdate,
    PasswordChange,
    PasswordReset,
    UserLifecycleManager,
    PasswordManager
{
    public function __construct(
        LdapClient $ldap,
        string|LdapDn $baseDn,
        LdapBindContext $serviceBind,
        string $uidAttribute = 'uid',
        array $objectClass = ['posixAccount'],
        private readonly string $encryption = 'ssha',
        string|LdapFilter|null $filter = null,
        string $backend = 'ldap',
        bool $sorted = true,
        int $pageSize = 500,
    ) {
        parent::__construct(
            $ldap,
            $baseDn,
            $serviceBind,
            $uidAttribute,
            $objectClass,
            $filter,
            $backend,
            $sorted,
            $pageSize,
        );
    }

    public function addUser(string $userId, array $attributes = []): UserEntry
    {
        $dn = LdapDn::fromRdn($this->uidAttribute, $userId, $this->base());
        $entryAttributes = [
            $this->uidAttribute => [$userId],
            'userPassword' => [PasswordUtility::crypt((string) ($attributes['password'] ?? ''), $this->encryption, '', true)],
            'objectClass' => array_values($this->objectClass),
            'cn' => [(string) ($attributes['cn'] ?? $userId)],
        ];
        foreach (['sn', 'mail'] as $name) {
            if (isset($attributes[$name])) {
                $entryAttributes[$name] = [(string) $attributes[$name]];
            }
        }

        $this->ldap->add(new LdapEntry($dn, $entryAttributes), $this->serviceBind);

        return new UserEntry($userId, $this->backend, array_diff_key($attributes, ['password' => true]));
    }

    public function removeUser(string $userId): void
    {
        $entry = $this->findUser($userId);
        if ($entry === null) {
            throw new RuntimeException("User '$userId' not found");
        }
        $this->ldap->delete(new LdapDeleteRequest($entry), $this->serviceBind);
    }

    public function renameUser(string $oldId, string $newId): void
    {
        $entry = $this->findUser($oldId);
        if ($entry === null) {
            throw new RuntimeException("User '$oldId' not found");
        }
        $newDn = LdapDn::fromRdn($this->uidAttribute, $newId, $this->base());
        $this->ldap->modifyDn(new LdapModifyDNRequest($entry, $newDn), $this->serviceBind);
    }

    public function updateUser(string $userId, array $attributes): void
    {
        $entry = $this->findUser($userId);
        if ($entry === null) {
            throw new RuntimeException("User '$userId' not found");
        }

        $desired = $entry->attributes();
        foreach ($attributes as $name => $value) {
            $desired[$name] = [(string) $value];
        }
        if (isset($attributes['password'])) {
            $desired['userPassword'] = [
                PasswordUtility::crypt((string) $attributes['password'], $this->encryption, '', true),
            ];
            unset($desired['password']);
        }
        $request = LdapModifyRequest::fromDiff(
            $entry,
            new LdapEntry($entry->dn(), $desired),
        );
        $this->ldap->modify($request, $this->serviceBind);
    }

    public function changePassword(string $userId, string $oldPassword, string $newPassword): void
    {
        $result = $this->validate($userId, ['password' => $oldPassword]);
        if ($result instanceof AuthResultFail) {
            throw new RuntimeException('Old password is incorrect');
        }
        $this->updateUser($userId, ['password' => $newPassword]);
    }

    public function resetPassword(string $userId): string
    {
        if (!$this->exists($userId)) {
            throw new RuntimeException("User '$userId' not found");
        }
        $password = PasswordUtility::generateRandom();
        $this->updateUser($userId, ['password' => $password]);

        return $password;
    }

    public function getCapabilities(): CapabilitySet
    {
        return CapabilitySet::from([
            ...parent::getCapabilities()->all(),
            Capability::CanCreateUsers,
            Capability::CanDeleteUsers,
            Capability::CanRenameUsers,
            Capability::CanUpdateUsers,
            Capability::CanChangePassword,
            Capability::CanResetPassword,
        ]);
    }
}
