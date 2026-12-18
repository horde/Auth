<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth\Test\Unit;

use Horde\Auth\Auto;
use Horde\Auth\Capability;
use Horde\Auth\Test\BaseTestCase;
use Psr\Http\Message\ServerRequestInterface;
use PHPUnit\Framework\Attributes\CoversClass;

#[CoversClass(Auto::class)]
class ModernAutoTest extends BaseTestCase
{
    public function testConfiguredUsersAreListedAndSearchable(): void
    {
        $driver = new Auto('default', false, ['alice', 'bob']);

        self::assertTrue($driver->exists('default'));
        self::assertTrue($driver->exists('alice'));
        self::assertFalse($driver->exists('missing'));
        self::assertSame(['alice', 'bob', 'default'], $this->userIds($driver->list()));
        self::assertSame(['alice', 'default'], $this->userIds($driver->search('a')));
        self::assertSame(['bob'], $this->userIds($driver->search('', 1, 1)));
    }

    public function testRequestHintsCanOnlySelectConfiguredUsers(): void
    {
        $driver = new Auto('default', true, ['alice']);

        $request = $this->createMock(ServerRequestInterface::class);
        $request->method('getQueryParams')->willReturn(['username' => 'alice']);
        $result = $driver->extractIdentity($request);
        self::assertSame('alice', $result?->getNativeKey());

        $request = $this->createMock(ServerRequestInterface::class);
        $request->method('getQueryParams')->willReturn(['username' => 'unknown']);
        $request->method('getParsedBody')->willReturn(null);
        $request->method('getCookieParams')->willReturn([]);
        $result = $driver->extractIdentity($request);
        self::assertSame('default', $result?->getNativeKey());
    }

    public function testCapabilitiesAreReadOnlyDirectoryCapabilities(): void
    {
        $capabilities = (new Auto())->getCapabilities();

        self::assertTrue($capabilities->has(Capability::CanListAll));
        self::assertTrue($capabilities->has(Capability::CanListPaged));
        self::assertFalse($capabilities->has(Capability::CanCreateUsers));
        self::assertFalse($capabilities->has(Capability::CanDeleteUsers));
        self::assertFalse($capabilities->has(Capability::CanRenameUsers));
    }

    /**
     * @param iterable<\Horde\Auth\UserEntry> $entries
     * @return list<string>
     */
    private function userIds(iterable $entries): array
    {
        $ids = [];
        foreach ($entries as $entry) {
            $ids[] = $entry->getUserId();
        }
        return $ids;
    }
}
