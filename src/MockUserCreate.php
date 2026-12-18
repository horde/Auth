<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

final class MockUserCreate implements UserCreate, CapabilityAware
{
    public function __construct(private readonly MockUserStore $store)
    {
    }

    public function addUser(string $userId, array $attributes = []): UserEntry
    {
        return $this->store->add($userId, $attributes);
    }

    public function getCapabilities(): CapabilitySet
    {
        return CapabilitySet::from([Capability::CanCreateUsers]);
    }
}
