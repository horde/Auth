<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

final class NullUserSearch implements UserSearch, CapabilityAware
{
    public function search(string $query, int $offset = 0, ?int $limit = null): iterable
    {
        throw new UnsupportedCapabilityException('User searching is not supported');
    }

    public function getCapabilities(): CapabilitySet
    {
        return new CapabilitySet();
    }
}
