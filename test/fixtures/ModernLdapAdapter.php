<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * Simulate the H6 LDAP API for unit tests.
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth\Test\Fixtures;

use Horde\Ldap\LdapAdapter;
use Horde\Ldap\LdapAddRequest;
use Horde\Ldap\LdapBindContext;
use Horde\Ldap\LdapConnectionConfig;
use Horde\Ldap\LdapDeleteRequest;
use Horde\Ldap\LdapDn;
use Horde\Ldap\LdapHandle;
use Horde\Ldap\LdapModifyDNRequest;
use Horde\Ldap\LdapModifyRequest;
use Horde\Ldap\LdapQuery;
use Horde\Ldap\LdapSearchResult;
use Horde\Ldap\LdapModification;
use Horde\Ldap\ModifyOperation;
use Horde\Ldap\SearchScope;
use Horde\Ldap\LdapEntry;
use Horde\Ldap\LdapPasswordBind;

final class ModernLdapAdapter implements LdapAdapter
{
    /** @var list<LdapEntry> */
    public array $entries;

    /** @var list<string> */
    public array $calls = [];

    private int $connectionNumber = 0;

    /**
     * @param list<LdapEntry> $entries
     */
    public function __construct(array $entries = [])
    {
        $this->entries = $entries;
    }

    public function connect(LdapConnectionConfig $config, string $host): LdapHandle
    {
        $id = 'test' . ++$this->connectionNumber;
        return new class ($id, $host) implements LdapHandle {
            public function __construct(private string $id, private string $host) {}
            public function id(): string { return $this->id; }
            public function host(): string { return $this->host; }
            public function protocolVersion(): int { return 3; }
            public function isTlsActive(): bool { return false; }
        };
    }

    public function disconnect(LdapHandle $handle): void {}

    public function bind(LdapHandle $handle, LdapBindContext $context): void
    {
        $this->calls[] = 'bind ' . (string) $context;
        if ($context instanceof LdapPasswordBind && $context->secret() === 'wrong') {
            throw new \Horde\Ldap\LdapBindException('Invalid credentials', 49);
        }
    }

    public function search(LdapHandle $handle, LdapQuery $query): LdapSearchResult
    {
        $this->calls[] = 'search';
        $filter = (string) $query->filter;
        $entries = array_values(array_filter(
            $this->entries,
            static function (LdapEntry $entry) use ($query, $filter): bool {
                if (!$entry->dn()->isDescendantOf($query->base) && !$entry->dn()->parent()->equals($query->base)) {
                    return false;
                }
                if (preg_match('/\(uid=([^*()]*)\)/', $filter, $match)) {
                    return $entry->first('uid') === $match[1];
                }
                if (preg_match('/\(uid=\*([^*()]*)\*\)/', $filter, $match)) {
                    return str_contains((string) $entry->first('uid'), $match[1]);
                }
                return true;
            },
        ));

        if ($query->scope === SearchScope::Base) {
            $entries = array_values(array_filter(
                $entries,
                static fn(LdapEntry $entry): bool => $entry->dn()->equals($query->base),
            ));
        }
        if ($query->sort !== []) {
            usort($entries, static fn(LdapEntry $a, LdapEntry $b): int => strcmp(
                (string) $a->first('uid'),
                (string) $b->first('uid'),
            ));
        }

        $nextCookie = '';
        if ($query->pageSize !== null) {
            $offset = $query->page->pagesTurned * $query->pageSize;
            $page = array_slice($entries, $offset, $query->pageSize);
            if ($offset + count($page) < count($entries)) {
                $nextCookie = (string) ($offset + count($page));
            }
            $entries = $page;
        }

        return new LdapSearchResult(
            $query,
            $entries,
            nextCookie: $nextCookie,
            sortResult: $query->sort === [] ? null : 0,
        );
    }

    public function add(LdapHandle $handle, LdapAddRequest $request): void
    {
        $this->entries[] = $request->entry();
    }

    public function modify(LdapHandle $handle, LdapModifyRequest $request): void
    {
        foreach ($this->entries as $index => $entry) {
            if (!$entry->dn()->equals($request->dn)) {
                continue;
            }
            $attributes = $entry->attributes();
            foreach ($request->modifications as $modification) {
                $name = $modification->attribute;
                if ($modification->operation === ModifyOperation::Delete) {
                    unset($attributes[$name]);
                } else {
                    $attributes[$name] = $modification->values;
                }
            }
            $this->entries[$index] = new LdapEntry($entry->dn(), $attributes);
        }
    }

    public function delete(LdapHandle $handle, LdapDeleteRequest $request): void
    {
        $this->entries = array_values(array_filter(
            $this->entries,
            static fn(LdapEntry $entry): bool => !$entry->dn()->equals($request->dn),
        ));
    }

    public function modifyDn(LdapHandle $handle, LdapModifyDNRequest $request): void
    {
        foreach ($this->entries as $index => $entry) {
            if ($entry->dn()->equals($request->oldDn)) {
                $attributes = $entry->attributes();
                [$attribute, $value] = explode('=', $request->newRdn, 2);
                if ($request->deleteOldRdn) {
                    unset($attributes[$attribute]);
                }
                $attributes[$attribute] = [$value];
                $this->entries[$index] = new LdapEntry($request->newDn, $attributes);
            }
        }
    }
}
