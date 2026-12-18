<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

use RuntimeException;

final class MockPasswordChange implements PasswordChange, CapabilityAware
{
    public function __construct(private readonly MockUserStore $store)
    {
    }

    public function changePassword(string $userId, string $oldPassword, string $newPassword): void
    {
        if ($this->store->get($userId)['password'] !== $oldPassword) {
            throw new RuntimeException('Old password is incorrect');
        }
        $this->store->update($userId, ['password' => $newPassword]);
    }

    public function getCapabilities(): CapabilitySet
    {
        return CapabilitySet::from([Capability::CanChangePassword]);
    }
}
