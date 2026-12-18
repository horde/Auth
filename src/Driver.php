<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

use Psr\Http\Message\ServerRequestInterface;

/**
 * Reference aggregate for independently supplied authentication capabilities.
 */
final class Driver implements
    CredentialValidator,
    Transparent,
    UserLookup,
    UserList,
    UserSearch,
    UserCreate,
    UserDelete,
    UserRename,
    UserUpdate,
    PasswordChange,
    PasswordReset,
    PasswordHashReceive,
    PasswordHashExpose,
    UserDirectory,
    UserLifecycleManager,
    PasswordManager,
    CapabilityAware
{
    private readonly CredentialValidator $credential;
    private readonly Transparent $transparent;
    private readonly UserLookup $lookup;
    private readonly UserList $list;
    private readonly UserSearch $search;
    private readonly UserCreate $create;
    private readonly UserDelete $delete;
    private readonly UserRename $rename;
    private readonly UserUpdate $update;
    private readonly PasswordChange $changePassword;
    private readonly PasswordReset $resetPassword;
    private readonly PasswordHashReceive $receivePasswordHash;
    private readonly PasswordHashExpose $exposePasswordHash;
    private readonly CapabilitySet $capabilities;

    /**
     * @param iterable<object> $implementations
     */
    public function __construct(iterable $implementations = [], ?CapabilitySet $exposedCapabilities = null)
    {
        $slots = [
            CredentialValidator::class => new NullCredential(),
            Transparent::class => new NullTransparent(),
            UserLookup::class => new NullUserLookup(),
            UserList::class => new NullUserList(),
            UserSearch::class => new NullUserSearch(),
            UserCreate::class => new NullUserCreate(),
            UserDelete::class => new NullUserDelete(),
            UserRename::class => new NullUserRename(),
            UserUpdate::class => new NullUserUpdate(),
            PasswordChange::class => new NullPasswordChange(),
            PasswordReset::class => new NullPasswordReset(),
            PasswordHashReceive::class => new NullPasswordHashReceive(),
            PasswordHashExpose::class => new NullPasswordHashExpose(),
        ];
        $capabilities = [];

        foreach ($implementations as $implementation) {
            foreach (array_keys($slots) as $interface) {
                if ($implementation instanceof $interface) {
                    if (!$this->isNullImplementation($slots[$interface])) {
                        throw new \InvalidArgumentException("Multiple implementations supplied for {$interface}");
                    }
                    $slots[$interface] = $implementation;
                }
            }
            if ($implementation instanceof CapabilityAware) {
                $capabilities = [...$capabilities, ...$implementation->getCapabilities()->all()];
            }
        }

        $this->credential = $slots[CredentialValidator::class];
        $this->transparent = $slots[Transparent::class];
        $this->lookup = $slots[UserLookup::class];
        $this->list = $slots[UserList::class];
        $this->search = $slots[UserSearch::class];
        $this->create = $slots[UserCreate::class];
        $this->delete = $slots[UserDelete::class];
        $this->rename = $slots[UserRename::class];
        $this->update = $slots[UserUpdate::class];
        $this->changePassword = $slots[PasswordChange::class];
        $this->resetPassword = $slots[PasswordReset::class];
        $this->receivePasswordHash = $slots[PasswordHashReceive::class];
        $this->exposePasswordHash = $slots[PasswordHashExpose::class];

        $effective = CapabilitySet::from($capabilities);
        if ($exposedCapabilities !== null) {
            $effective = $effective->intersect($exposedCapabilities);
        }
        $this->capabilities = $effective;
    }

    public function validate(string $userId, array $credentials): AuthResultSuccess|AuthResultFail
    {
        $this->require(Capability::CanAuthenticate);
        return $this->credential->validate($userId, $credentials);
    }

    public function extractIdentity(ServerRequestInterface $request): ?AuthResultSuccess
    {
        $this->require(Capability::CanAuthenticateTransparently);
        return $this->transparent->extractIdentity($request);
    }

    public function exists(string $userId): bool
    {
        $this->require(Capability::CanCheckUserExists);
        return $this->lookup->exists($userId);
    }

    public function list(int $offset = 0, ?int $limit = null): iterable
    {
        $this->require($limit === null && $offset === 0 ? Capability::CanListAll : Capability::CanListPaged);
        return $this->list->list($offset, $limit);
    }

    public function search(string $query, int $offset = 0, ?int $limit = null): iterable
    {
        $this->require($limit === null && $offset === 0 ? Capability::CanSearchAll : Capability::CanSearchPaged);
        return $this->search->search($query, $offset, $limit);
    }

    public function addUser(string $userId, array $attributes = []): UserEntry
    {
        $this->require(Capability::CanCreateUsers);
        return $this->create->addUser($userId, $attributes);
    }

    public function removeUser(string $userId): void
    {
        $this->require(Capability::CanDeleteUsers);
        $this->delete->removeUser($userId);
    }

    public function renameUser(string $oldId, string $newId): void
    {
        $this->require(Capability::CanRenameUsers);
        $this->rename->renameUser($oldId, $newId);
    }

    public function updateUser(string $userId, array $attributes): void
    {
        $this->require(Capability::CanUpdateUsers);
        $this->update->updateUser($userId, $attributes);
    }

    public function changePassword(string $userId, string $oldPassword, string $newPassword): void
    {
        $this->require(Capability::CanChangePassword);
        $this->changePassword->changePassword($userId, $oldPassword, $newPassword);
    }

    public function resetPassword(string $userId): string
    {
        $this->require(Capability::CanResetPassword);
        return $this->resetPassword->resetPassword($userId);
    }

    public function receivePasswordHash(string $userId, string $passwordHash): void
    {
        $this->require(Capability::CanReceivePasswordHash);
        $this->receivePasswordHash->receivePasswordHash($userId, $passwordHash);
    }

    public function exposePasswordHash(string $userId): string
    {
        $this->require(Capability::CanExposePasswordHash);
        return $this->exposePasswordHash->exposePasswordHash($userId);
    }

    public function getCapabilities(): CapabilitySet
    {
        return $this->capabilities;
    }

    private function require(Capability $capability): void
    {
        if (!$this->capabilities->has($capability)) {
            throw new UnsupportedCapabilityException("Capability '{$capability->value}' is not exposed");
        }
    }

    private function isNullImplementation(object $implementation): bool
    {
        return $implementation instanceof
            NullCredential
            || $implementation instanceof NullTransparent
            || $implementation instanceof NullUserLookup
            || $implementation instanceof NullUserList
            || $implementation instanceof NullUserSearch
            || $implementation instanceof NullUserCreate
            || $implementation instanceof NullUserDelete
            || $implementation instanceof NullUserRename
            || $implementation instanceof NullUserUpdate
            || $implementation instanceof NullPasswordChange
            || $implementation instanceof NullPasswordReset
            || $implementation instanceof NullPasswordHashReceive
            || $implementation instanceof NullPasswordHashExpose;
    }
}
