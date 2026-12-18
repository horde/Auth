<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

final class MockUserUpdate implements UserUpdate, CapabilityAware
{
    public function __construct(private readonly MockUserStore $store)
    {
    }

    public function updateUser(string $userId, array $attributes): void
    {
        $this->store->update($userId, $attributes);
    }

    public function getCapabilities(): CapabilitySet
    {
        return CapabilitySet::from([Capability::CanUpdateUsers]);
    }
}
