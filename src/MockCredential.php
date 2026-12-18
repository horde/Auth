<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

use DateTimeImmutable;

final class MockCredential implements CredentialValidator, CapabilityAware
{
    public function __construct(private readonly MockUserStore $store)
    {
    }

    public function validate(string $userId, array $credentials): AuthResultSuccess|AuthResultFail
    {
        $timestamp = new DateTimeImmutable();
        $password = (string) ($credentials['password'] ?? '');
        if (!$this->store->has($userId)) {
            return new AuthResultFail('mock', $timestamp, ['reason' => 'unknown_user']);
        }
        if ($this->store->get($userId)['password'] !== $password) {
            return new AuthResultFail('mock', $timestamp, ['reason' => 'bad_password']);
        }
        return new AuthResultSuccess('mock', $timestamp, $userId, $this->store->get($userId)['attributes']);
    }

    public function getCapabilities(): CapabilitySet
    {
        return CapabilitySet::from([Capability::CanAuthenticate]);
    }
}
