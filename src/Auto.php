<?php

declare(strict_types=1);

/**
 * Copyright 1999-2026 The Horde Project (http://www.horde.org/)
 *
 * See the enclosed file LICENSE for license information (LGPL). If you
 * did not receive this file, see http://www.horde.org/licenses/lgpl21.
 *
 * @author   Chuck Hagenbuch <chuck@horde.org>
 * @license  http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;
use InvalidArgumentException;
use DateTimeImmutable;
use Psr\Http\Message\ServerRequestInterface;

/**
 * Automatic transparent authentication driver.
 *
 * Asserts a configured identity for every request. Useful for
 * development/testing on externally protected environments.
 */
class Auto implements
    Transparent,
    UserLookup,
    UserList,
    UserSearch,
    CapabilityAware
{
    public function __construct(
        private readonly string $username = 'horde_user',
        private readonly bool $allowRequestUser = false,
        array $otherUsers = [],
    ) {
        $users = [$this->username, ...$otherUsers];
        foreach ($users as $userId) {
            if (!is_string($userId) || $userId === '') {
                throw new InvalidArgumentException('Auto users must be non-empty strings');
            }
        }

        $users = array_values(array_unique($users));
        sort($users, SORT_STRING);
        $this->users = $users;
    }

    /**
     * @var list<string>
     */
    private readonly array $users;

    public function extractIdentity(ServerRequestInterface $request): ?AuthResultSuccess
    {
        $userId = $this->username;

        if ($this->allowRequestUser) {
            $params = $request->getQueryParams();
            $body = $request->getParsedBody();
            $cookies = $request->getCookieParams();

            $hint = $params['username']
                ?? (is_array($body) ? ($body['username'] ?? null) : null)
                ?? ($cookies['username'] ?? null);
            if (is_string($hint) && in_array($hint, $this->users, true)) {
                $userId = $hint;
            }
        }

        return new AuthResultSuccess(
            backend: 'auto',
            timestamp: new DateTimeImmutable(),
            nativeKey: $userId,
        );
    }

    public function exists(string $userId): bool
    {
        return in_array($userId, $this->users, true);
    }

    public function list(int $offset = 0, ?int $limit = null): iterable
    {
        $this->validateRange($offset, $limit);
        foreach (array_slice($this->users, $offset, $limit) as $userId) {
            yield new UserEntry($userId, 'auto');
        }
    }

    public function search(string $query, int $offset = 0, ?int $limit = null): iterable
    {
        $this->validateRange($offset, $limit);
        $users = array_filter(
            $this->users,
            static fn (string $userId): bool => str_contains(
                strtolower($userId),
                strtolower($query),
            ),
        );
        foreach (array_slice($users, $offset, $limit) as $userId) {
            yield new UserEntry($userId, 'auto');
        }
    }

    public function getCapabilities(): CapabilitySet
    {
        return CapabilitySet::from([
            Capability::CanAuthenticateTransparently,
            Capability::CanCheckUserExists,
            Capability::CanListAll,
            Capability::CanListPaged,
            Capability::CanSearchAll,
            Capability::CanSearchPaged,
        ]);
    }

    private function validateRange(int $offset, ?int $limit): void
    {
        if ($offset < 0 || ($limit !== null && $limit < 0)) {
            throw new InvalidArgumentException('Offset and limit must not be negative');
        }
    }
}
