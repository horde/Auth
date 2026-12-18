<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @author   Jon Parise <jon@horde.org>
 * @author   Marco Ferrante, University of Genova (I)
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

use DateTimeImmutable;
use Horde\Ldap\LdapBindContext;
use Horde\Ldap\LdapClient;
use Horde\Ldap\LdapDn;
use Horde\Ldap\LdapEntry;
use Horde\Ldap\LdapFilter;
use Horde\Ldap\LdapPasswordBind;
use Horde\Ldap\LdapQuery;
use Horde\Ldap\LdapException;
use RuntimeException;

/**
 * LDAP authentication and directory driver using the Horde 6 LDAP client.
 *
 * The client carries the connection and paging implementation. This class
 * supplies the Auth backend specific identity, capability and UserEntry mapping.
 */
class Ldap implements
    CredentialValidator,
    UserLookup,
    UserList,
    UserSearch,
    CapabilityAware,
    UserDirectory
{
    /**
     * @param string|LdapDn $baseDn Base DN for user searches
     * @param list<string> $objectClass objectClass filter for user entries
     * @param string|LdapFilter|null $filter Custom LDAP filter
     */
    public function __construct(
        protected readonly LdapClient $ldap,
        protected readonly string|LdapDn $baseDn,
        protected readonly LdapBindContext $serviceBind,
        protected readonly string $uidAttribute = 'uid',
        protected readonly array $objectClass = ['posixAccount'],
        protected readonly string|LdapFilter|null $filter = null,
        protected readonly string $backend = 'ldap',
        protected readonly bool $sorted = true,
        protected readonly int $pageSize = 500,
    ) {
        if ($this->pageSize < 1) {
            throw new \InvalidArgumentException('LDAP page size must be positive');
        }
    }

    public function validate(string $userId, array $credentials): AuthResultSuccess|AuthResultFail
    {
        $timestamp = new DateTimeImmutable();
        $password = $credentials['password'] ?? '';
        if (!is_string($password) || $password === '') {
            return new AuthResultFail($this->backend, $timestamp, ['reason' => 'empty_password']);
        }

        $entry = $this->findUser($userId);
        if ($entry === null) {
            return new AuthResultFail($this->backend, $timestamp, ['reason' => 'unknown_user']);
        }

        try {
            $this->ldap->find(
                $entry->dn(),
                LdapPasswordBind::forDn((string) $entry->dn(), $password),
                [$this->uidAttribute],
            );
        } catch (LdapException $e) {
            return new AuthResultFail($this->backend, $timestamp, [
                'reason' => 'bad_credentials',
                'ldap_error' => $e->getMessage(),
            ]);
        }

        return new AuthResultSuccess(
            $this->backend,
            $timestamp,
            (string) $entry->dn(),
            $this->metadata($entry),
        );
    }

    public function exists(string $userId): bool
    {
        return $this->findUser($userId) !== null;
    }

    public function list(int $offset = 0, ?int $limit = null): iterable
    {
        $this->validateRange($offset, $limit);
        yield from $this->entries($this->userFilter(), $offset, $limit);
    }

    public function search(string $query, int $offset = 0, ?int $limit = null): iterable
    {
        $this->validateRange($offset, $limit);
        yield from $this->entries(
            LdapFilter::allOf($this->userFilter(), LdapFilter::contains($this->uidAttribute, $query)),
            $offset,
            $limit,
        );
    }

    public function getCapabilities(): CapabilitySet
    {
        return CapabilitySet::from([
            Capability::CanAuthenticate,
            Capability::CanCheckUserExists,
            Capability::CanListAll,
            Capability::CanListPaged,
            Capability::CanSearchAll,
            Capability::CanSearchPaged,
        ]);
    }

    /**
     * @return \Generator<int, UserEntry>
     */
    protected function entries(LdapFilter $filter, int $offset, ?int $limit): \Generator
    {
        $query = LdapQuery::in($this->base())->where($filter)
            ->select($this->uidAttribute, 'mail', 'cn', 'shadowLastChange', 'shadowMax', 'shadowWarning')
            ->paged($this->pageSize);
        if ($this->sorted) {
            $query = $query->sortBy($this->uidAttribute);
        }

        $skipped = 0;
        $yielded = 0;
        foreach ($this->ldap->entries($query, $this->serviceBind) as $entry) {
            $userId = $entry->first($this->uidAttribute);
            if ($userId === null || $userId === '') {
                continue;
            }
            if ($skipped < $offset) {
                $skipped++;
                continue;
            }
            if ($limit !== null && $yielded >= $limit) {
                return;
            }
            $yielded++;
            yield new UserEntry($userId, $this->backend, $this->directoryAttributes($entry));
        }
    }

    protected function findUser(string $userId): ?LdapEntry
    {
        $query = LdapQuery::in($this->base())
            ->where(LdapFilter::allOf($this->userFilter(), LdapFilter::equals($this->uidAttribute, $userId)))
            ->select($this->uidAttribute, 'mail', 'cn', 'shadowLastChange', 'shadowMax', 'shadowWarning');

        return $this->ldap->search($query, $this->serviceBind)->first();
    }

    protected function base(): LdapDn
    {
        return $this->baseDn instanceof LdapDn ? $this->baseDn : LdapDn::fromString($this->baseDn);
    }

    protected function userFilter(): LdapFilter
    {
        if ($this->filter instanceof LdapFilter) {
            return $this->filter;
        }
        if (is_string($this->filter)) {
            return LdapFilter::raw($this->filter);
        }
        if ($this->objectClass === []) {
            return LdapFilter::any();
        }

        return LdapFilter::allOf(
            ...array_map(
                static fn(string $class): LdapFilter => LdapFilter::objectClass($class),
                $this->objectClass,
            ),
        );
    }

    /**
     * @return array<string, mixed>
     */
    protected function metadata(LdapEntry $entry): array
    {
        return [
            'dn' => (string) $entry->dn(),
            ...$this->directoryAttributes($entry),
        ];
    }

    /**
     * @return array<string, string>
     */
    protected function directoryAttributes(LdapEntry $entry): array
    {
        $attributes = [];
        foreach (['mail', 'cn', 'shadowLastChange', 'shadowMax', 'shadowWarning'] as $name) {
            $value = $entry->first($name);
            if ($value !== null && ($name === 'mail' || is_numeric($value))) {
                $attributes[$name] = $value;
            } elseif ($value !== null && $name === 'cn') {
                $attributes[$name] = $value;
            }
        }

        return $attributes;
    }

    private function validateRange(int $offset, ?int $limit): void
    {
        if ($offset < 0 || ($limit !== null && $limit < 0)) {
            throw new \InvalidArgumentException('Offset and limit must not be negative');
        }
    }
}
