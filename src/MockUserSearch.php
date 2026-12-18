<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

final class MockUserSearch implements UserSearch, CapabilityAware
{
    public function __construct(
        private readonly MockUserStore $store,
        private readonly bool $sorted = true,
    ) {
    }

    public function search(string $query, int $offset = 0, ?int $limit = null): iterable
    {
        if ($offset < 0 || ($limit !== null && $limit < 0)) {
            throw new \InvalidArgumentException('Offset and limit must not be negative');
        }
        $userIds = array_keys($this->store->all());
        if ($this->sorted) {
            sort($userIds, SORT_STRING);
        }
        $userIds = array_values(array_filter(
            $userIds,
            static fn (string $userId): bool => str_contains(strtolower($userId), strtolower($query)),
        ));
        foreach (array_slice($userIds, $offset, $limit) as $userId) {
            yield $this->store->entry($userId);
        }
    }

    public function getCapabilities(): CapabilitySet
    {
        return CapabilitySet::from([
            Capability::CanSearchAll,
            Capability::CanSearchPaged,
        ]);
    }
}
