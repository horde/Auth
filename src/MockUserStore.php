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

/**
 * Shared mutable state for atomic in memory mock implementations.
 */
final class MockUserStore
{
    /** @var array<string, array{password: string, hash: string, attributes: array<string, mixed>}> */
    private array $users = [];

    /**
     * @param array<string, array{password?: string, hash?: string, attributes?: array<string, mixed>}> $users
     */
    public function __construct(array $users = [])
    {
        foreach ($users as $userId => $data) {
            $this->users[$userId] = [
                'password' => $data['password'] ?? '',
                'hash' => $data['hash'] ?? '',
                'attributes' => $data['attributes'] ?? [],
            ];
        }
    }

    public function has(string $userId): bool
    {
        return isset($this->users[$userId]);
    }

    /**
     * @return array{password: string, hash: string, attributes: array<string, mixed>}
     */
    public function get(string $userId): array
    {
        if (!$this->has($userId)) {
            throw new RuntimeException("User '$userId' not found");
        }

        return $this->users[$userId];
    }

    /**
     * @return array<string, array{password: string, hash: string, attributes: array<string, mixed>}>
     */
    public function all(): array
    {
        return $this->users;
    }

    public function add(string $userId, array $attributes = []): UserEntry
    {
        if ($this->has($userId)) {
            throw new RuntimeException("User '$userId' already exists");
        }

        $password = (string) ($attributes['password'] ?? '');
        $hash = (string) ($attributes['password_hash'] ?? '');
        unset($attributes['password'], $attributes['password_hash']);
        $this->users[$userId] = [
            'password' => $password,
            'hash' => $hash,
            'attributes' => $attributes,
        ];

        return $this->entry($userId);
    }

    public function remove(string $userId): void
    {
        $this->get($userId);
        unset($this->users[$userId]);
    }

    public function rename(string $oldId, string $newId): void
    {
        $user = $this->get($oldId);
        if ($this->has($newId)) {
            throw new RuntimeException("User '$newId' already exists");
        }
        $this->users[$newId] = $user;
        unset($this->users[$oldId]);
    }

    public function update(string $userId, array $attributes): void
    {
        $user = $this->get($userId);
        if (array_key_exists('password', $attributes)) {
            $user['password'] = (string) $attributes['password'];
            unset($attributes['password']);
        }
        if (array_key_exists('password_hash', $attributes)) {
            $user['hash'] = (string) $attributes['password_hash'];
            unset($attributes['password_hash']);
        }
        $user['attributes'] = array_merge($user['attributes'], $attributes);
        $this->users[$userId] = $user;
    }

    public function entry(string $userId): UserEntry
    {
        $user = $this->get($userId);
        return new UserEntry($userId, 'mock', $user['attributes']);
    }
}
