<?php

declare(strict_types=1);

/**
 * Copyright 1999-2026 The Horde Project (http://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL). If you
 * did not receive this file, see http://www.horde.org/licenses/lgpl21.
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

use DateTimeImmutable;

/**
 * Failed credential validation result.
 *
 * Carries whatever the backend chooses to disclose about why
 * validation failed. For composite/federated providers the metadata
 * may include sub-results from each attempted backend.
 */
class AuthResultFail extends AuthResult
{
    /**
     * @param string $backend Identifier of the backend which produced this result
     * @param DateTimeImmutable $timestamp Validation timestamp
     * @param array<string, mixed> $metadata Backend failure details similar to PSR Log attribute bags
     */
    public function __construct(
        string $backend,
        DateTimeImmutable $timestamp,
        private readonly array $metadata = [],
    ) {
        parent::__construct($backend, $timestamp);
    }

    /**
     * @return array<string, mixed>
     */
    public function getMetadata(): array
    {
        return $this->metadata;
    }

    public function get(string $key, mixed $default = null): mixed
    {
        return $this->metadata[$key] ?? $default;
    }
}
