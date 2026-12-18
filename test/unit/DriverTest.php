<?php

declare(strict_types=1);

/**
 * Copyright 2026 The Horde Project (http://www.horde.org/)
 *
 * @author   Ralf Lang <ralf.lang@horde.org>
 * @license http://www.horde.org/licenses/lgpl21 LGPL-2.1
 */

namespace Horde\Auth\Test\Unit;

use Horde\Auth\Capability;
use Horde\Auth\Driver;
use Horde\Auth\Mock;
use Horde\Auth\NullCredential;
use Horde\Auth\NullUserList;
use Horde\Auth\Test\BaseTestCase;
use Horde\Auth\UnsupportedCapabilityException;

class DriverTest extends BaseTestCase
{
    public function testMockCanComposeReferenceDriver(): void
    {
        $driver = new Driver([
            new Mock([
                'alice' => ['password' => 'secret'],
            ]),
        ]);

        self::assertTrue($driver->getCapabilities()->has(Capability::CanAuthenticate));
        self::assertTrue($driver->getCapabilities()->has(Capability::CanListPaged));
        self::assertTrue($driver->exists('alice'));
        self::assertSame(['alice'], array_map(
            static fn ($entry): string => $entry->getUserId(),
            iterator_to_array($driver->list()),
        ));
    }

    public function testExposedCapabilitiesCanBeMasked(): void
    {
        $driver = new Driver(
            [new Mock()],
            new \Horde\Auth\CapabilitySet([Capability::CanAuthenticate]),
        );

        self::assertTrue($driver->getCapabilities()->has(Capability::CanAuthenticate));
        self::assertFalse($driver->getCapabilities()->has(Capability::CanListAll));
    }

    public function testNullImplementationsReportUnsupportedOperations(): void
    {
        self::assertEmpty((new NullCredential())->getCapabilities()->all());
        self::assertEmpty((new NullUserList())->getCapabilities()->all());

        $driver = new Driver();
        $this->expectException(UnsupportedCapabilityException::class);
        $driver->exists('alice');
    }
}
