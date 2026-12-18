<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

final class MockUserList implements UserList, CapabilityAware
{
    public function __construct(
        private readonly MockUserStore $store,
        private readonly bool $sorted = true,
    ) {
    }

    public function list(int $offset = 0, ?int $limit = null): iterable
    {
        if ($offset < 0 || ($limit !== null && $limit < 0)) {
            throw new \InvalidArgumentException('Offset and limit must not be negative');
        }
        $users = $this->store->all();
        if ($this->sorted) {
            ksort($users, SORT_STRING);
        }
        $users = array_slice($users, $offset, $limit);
        foreach (array_keys($users) as $userId) {
            yield $this->store->entry($userId);
        }
    }

    public function getCapabilities(): CapabilitySet
    {
        return CapabilitySet::from([
            Capability::CanListAll,
            Capability::CanListPaged,
        ]);
    }
}
