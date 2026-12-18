<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Chuck Hagenbuch <chuck@horde.org>
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth;

use DateTimeImmutable;
use Psr\Http\Message\ServerRequestInterface;
use RuntimeException;

/**
 * HTTP Basic authentication backed by an htpasswd file.
 *
 * The file is also a complete user directory, so list and search paging can
 * be implemented without relying on an upstream result limit.
 */
class HtpasswdFile implements
    CredentialValidator,
    Transparent,
    UserLookup,
    UserList,
    UserSearch,
    CapabilityAware
{
    /** @var array<string, string> */
    private array $users = [];

    public function __construct(
        private readonly string $filename = '',
        private readonly string $encryption = 'crypt-des',
        private readonly string $backend = 'htpasswd',
    ) {
        if ($filename === '') {
            return;
        }
        if (!is_readable($filename)) {
            throw new RuntimeException("Cannot read htpasswd file: {$filename}");
        }

        foreach (file($filename, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [] as $line) {
            if (str_starts_with($line, '#')) {
                continue;
            }
            $parts = explode(':', $line, 2);
            if (count($parts) === 2 && $parts[0] !== '') {
                $this->users[trim($parts[0])] = trim($parts[1]);
            }
        }
    }

    public function extractIdentity(ServerRequestInterface $request): ?AuthResultSuccess
    {
        $serverParams = $request->getServerParams();
        $userId = (string) ($serverParams['PHP_AUTH_USER'] ?? '');
        $password = (string) ($serverParams['PHP_AUTH_PW'] ?? '');

        if ($userId === '') {
            return null;
        }
        if ($this->users !== [] && $password !== '') {
            $result = $this->validate($userId, ['password' => $password]);
            return $result instanceof AuthResultSuccess ? $result : null;
        }

        return new AuthResultSuccess($this->backend, new DateTimeImmutable(), $userId);
    }

    public function validate(string $userId, array $credentials): AuthResultSuccess|AuthResultFail
    {
        $timestamp = new DateTimeImmutable();
        $password = (string) ($credentials['password'] ?? '');
        if ($password === '') {
            return new AuthResultFail($this->backend, $timestamp, ['reason' => 'empty_password']);
        }
        if (!isset($this->users[$userId])) {
            return new AuthResultFail($this->backend, $timestamp, ['reason' => 'unknown_user']);
        }

        $encrypted = PasswordUtility::crypt($password, $this->encryption, $this->users[$userId]);
        if (!hash_equals($this->users[$userId], $encrypted)) {
            return new AuthResultFail($this->backend, $timestamp, ['reason' => 'bad_password']);
        }

        return new AuthResultSuccess($this->backend, $timestamp, $userId);
    }

    public function exists(string $userId): bool
    {
        return isset($this->users[$userId]);
    }

    public function list(int $offset = 0, ?int $limit = null): iterable
    {
        $this->validatePage($offset, $limit);
        $userIds = array_keys($this->users);
        sort($userIds, SORT_STRING);
        foreach (array_slice($userIds, $offset, $limit) as $userId) {
            yield new UserEntry($userId, $this->backend);
        }
    }

    public function search(string $query, int $offset = 0, ?int $limit = null): iterable
    {
        $this->validatePage($offset, $limit);
        $query = strtolower($query);
        $userIds = array_filter(
            array_keys($this->users),
            static fn (string $userId): bool => str_contains(strtolower($userId), $query),
        );
        sort($userIds, SORT_STRING);
        foreach (array_slice($userIds, $offset, $limit) as $userId) {
            yield new UserEntry($userId, $this->backend);
        }
    }

    public function getCapabilities(): CapabilitySet
    {
        return CapabilitySet::from([
            Capability::CanAuthenticate,
            Capability::CanAuthenticateTransparently,
            Capability::CanCheckUserExists,
            Capability::CanListAll,
            Capability::CanListPaged,
            Capability::CanSearchAll,
            Capability::CanSearchPaged,
        ]);
    }

    private function validatePage(int $offset, ?int $limit): void
    {
        if ($offset < 0 || ($limit !== null && $limit < 0)) {
            throw new \InvalidArgumentException('Offset and limit must not be negative');
        }
    }
}
