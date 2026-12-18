<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

final class NullPasswordChange implements PasswordChange, CapabilityAware
{
    public function changePassword(string $userId, string $oldPassword, string $newPassword): void
    {
        throw new UnsupportedCapabilityException('Password changes are not supported');
    }

    public function getCapabilities(): CapabilitySet
    {
        return new CapabilitySet();
    }
}
